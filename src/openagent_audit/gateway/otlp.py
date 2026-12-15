"""OTLP span tree: recursive masking for nested content-bearing fields.

The original implementation only masked ``span.attributes``' ``stringValue``
scalars whose key starts with one of the configured prefixes. That left
these paths unmasked and forwarded in the clear to Langfuse:

* span ``name``                           — may contain PII in the metric name
* span ``status.message``                 — error descriptions
* ``events[*].attributes``                — span events with their own attributes
* ``events[*].name``                      — event names
* ``resource.attributes``                 — service-level metadata
* ``scope.name`` / ``scope.version``      — instrumentation scope
* nested attribute values (arrays/objects) — any structured content

This module now applies the same detection pipeline recursively, and any
field that the PII engine does not flag passes through unchanged — the
engine is still the sole determinant of what is sensitive.

Batch atomicity: every entity in a payload is collected by one
:func:`~openagent_audit.pii.masking.protect_batch` and written to the vault in
a single transaction. A failure anywhere in the batch therefore leaves no
ciphertext behind, matching the fail-closed rule that such a batch is never
forwarded.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
from collections.abc import Callable, Iterable
from typing import Any

AttrValue = int | float | bool | str
JsonDict = dict[str, Any]

# Attachments published by the OpenAgent engine on the turn span, one
# attribute per file: ``openagent.attachment.0``, ``.1``, ... Each value is
# JSON: {"fileName": ..., "mediaType": ..., "bytes": ..., "dataB64": ...}.
# The gateway extracts the bytes, seals them into the media object store and
# REMOVES the attribute, so raw media bytes never reach Langfuse.
ATTACHMENT_ATTR_PREFIX = "openagent.attachment."

# What the console renders as an attachment chip. Same bracket shape as the
# PII placeholders (⟦TYPE#id|mask⟧) but a distinct type field so the frontend
# parser can tell them apart. ``-`` in the url field means metadata-only.
MEDIA_MARKER_TYPE = "MEDIA"

# OTLP/HTTP binary protobuf media type, and the gRPC framing used when an SDK
# is configured with protocol=grpc but talks to an HTTP endpoint.
_PROTOBUF_CONTENT_TYPES = (
    "application/x-protobuf",
    "application/protobuf",
    "application/vnd.google.protobuf",
    "application/grpc",
    "application/grpc+proto",
)


class GatewayPayloadError(ValueError):
    """The request body is not a decodable OTLP export payload.

    ``user_message`` is the operator-facing text returned to the caller; it is
    the raise-site message unless the message embeds parser/exception
    internals, in which case a curated replacement must be passed.
    """

    def __init__(self, message: str, *, user_message: str | None = None) -> None:
        super().__init__(message)
        self.user_message = user_message if user_message is not None else message

# Attribute keys that are known to carry identifiers, not free-form text.
# These are NOT masked even when their key starts with a content prefix
# because they carry audit correlation identifiers, not user content.
_ID_ATTRIBUTE_KEYS: frozenset[str] = frozenset({
    "openagent.conversation_id",
    "openagent.user_id",
    "openagent.agent_id",
    "openagent.tenant_id",
    "openagent.trace_id",
    "user.id",
    "session.id",
    "agent.id",
    "langfuse.session.id",
    "langfuse.user.id",
    "langfuse.tag.agent",
})


def _is_content_key(key, prefixes: tuple[str, ...]) -> bool:
    """True when *key* names a content-bearing attribute.

    *key* comes from the network and may be any JSON type; only string keys
    can match a prefix.
    """
    return isinstance(key, str) and key.startswith(prefixes)


def _mask_any_value(value, *, key: str, protect, prefixes: tuple[str, ...], depth: int = 0):
    """Mask an OTLP AnyValue, recursing into arrays and key/value lists.

    A content-bearing attribute does not have to be a plain string: OTLP
    encodes multi-part prompts as ``arrayValue`` / ``kvlistValue``, and those
    nested strings were previously forwarded in the clear (a real PII leak).
    Returns the rewritten value (or the original when nothing matched).
    """
    if depth > 10 or not isinstance(value, dict):
        return value

    if "stringValue" in value:
        text = value["stringValue"]
        if isinstance(text, str) and text:
            if key not in _ID_ATTRIBUTE_KEYS and _is_content_key(key, prefixes):
                result = protect(text)
                if result.entities:
                    return {"stringValue": result.masked_text}
        return value

    if "arrayValue" in value:
        array = value["arrayValue"]
        if isinstance(array, dict):
            items = array.get("values")
            if isinstance(items, list):
                array["values"] = [
                    _mask_any_value(item, key=key, protect=protect, prefixes=prefixes, depth=depth + 1)
                    for item in items
                ]
        return value

    if "kvlistValue" in value:
        kv = value["kvlistValue"]
        if isinstance(kv, dict):
            entries = kv.get("values")
            if isinstance(entries, list):
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    # A nested key refines the match ("prompt.chat" inside a
                    # content attribute); when it does not look like an
                    # attribute name at all ("note", "role") the entry
                    # inherits the parent's content semantics, because the
                    # parent already matched a content prefix.
                    entry_key = entry.get("key")
                    nested_key = (
                        entry_key
                        if isinstance(entry_key, str) and "." in entry_key
                        else key
                    )
                    if "value" in entry:
                        entry["value"] = _mask_any_value(
                            entry["value"], key=nested_key, protect=protect,
                            prefixes=prefixes, depth=depth + 1
                        )
        return value

    return value


def _attr_value(raw: JsonDict) -> AttrValue | None:
    value = raw.get("value")
    if not isinstance(value, dict):
        return None
    for key, cast in (
        ("stringValue", str),
        ("intValue", int),
        ("doubleValue", float),
        ("boolValue", bool),
    ):
        if key in value:
            try:
                return cast(value[key])
            except (TypeError, ValueError):
                return None
    return None


def _set_attr(span: JsonDict, key: str, value: str) -> None:
    attrs = span.setdefault("attributes", [])
    for attr in attrs:
        if attr.get("key") == key:
            attr["value"] = {"stringValue": value}
            return
    attrs.append({"key": key, "value": {"stringValue": value}})


def _attachment_sort_key(key: str) -> tuple[int, str]:
    """Order openagent.attachment.0, .1, ... numerically (string order would
    put .10 before .2)."""
    suffix = key[len(ATTACHMENT_ATTR_PREFIX):]
    return (0, suffix) if not suffix.isdigit() else (int(suffix), suffix)


def extract_span_attachments(
    span: JsonDict,
    *,
    media,
    protect: Callable[[str], Any],
    deferred_markers: list[str] | None = None,
) -> int:
    """Extract attachment attributes from one span, in place.

    For every ``openagent.attachment.N`` attribute the base64 payload is
    sealed and uploaded through *media* (:class:`MediaService`), the
    attribute is removed from the span (media bytes must never be forwarded
    to Langfuse) and a ``⟦MEDIA#url|name|mime|bytes⟧`` marker is appended to
    the span's ``langfuse.observation.input`` attribute, where the console's
    attachment parser finds it. The filename runs through *protect* so PII in
    a filename is masked exactly like any other user content.

    An attachment without ``dataB64`` (file too large to publish, or the read
    failed on the engine side) becomes a metadata-only marker with ``-`` as
    the url: the console shows the file existed, without a view action.

    When *deferred_markers* is given, the marker lines are collected there
    instead of being written to the span yet. The gateway uses this to append
    them after PII masking, so the maskers cannot rewrite the random object
    keys inside the markers. Without it, the markers are written immediately.

    Raises on anything malformed — the caller treats that as fail-closed and
    drops the whole batch, never forwarding the raw bytes anywhere.

    Returns the number of attachments processed.
    """
    attrs = span.get("attributes")
    if not isinstance(attrs, list):
        return 0
    attachment_attrs = [
        attr for attr in attrs
        if isinstance(attr, dict)
        and isinstance(attr.get("key"), str)
        and attr["key"].startswith(ATTACHMENT_ATTR_PREFIX)
    ]
    if not attachment_attrs:
        return 0
    if media is None:
        raise RuntimeError(
            "span carries attachment attributes but the gateway has no media "
            "object store configured; refusing to forward raw media bytes"
        )
    attachment_attrs.sort(key=lambda attr: _attachment_sort_key(attr["key"]))

    markers: list[str] = []
    for attr in attachment_attrs:
        meta = _parse_attachment_meta(attr)
        name = str(meta.get("fileName") or "attachment")
        mime = str(meta.get("mediaType") or "application/octet-stream")
        data_b64 = meta.get("dataB64")
        if data_b64 is None:
            masked_name = _mask_display_name(name, protect)
            safe_mime = str(mime).replace("⟦", "").replace("⟧", "").replace("|", "")
            markers.append(
                f"⟦{MEDIA_MARKER_TYPE}#-|{masked_name}|{safe_mime}|{int(meta.get('bytes') or 0)}⟧"
            )
            continue

        try:
            data = base64.b64decode(str(data_b64), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise GatewayPayloadError(
                f"attachment attribute {attr['key']} carries invalid base64"
            ) from exc
        declared = meta.get("bytes")
        if isinstance(declared, int) and declared != len(data):
            raise GatewayPayloadError(
                f"attachment {name!r} declares {declared} bytes but the payload "
                f"holds {len(data)}"
            )

        masked_name = _mask_display_name(name, protect)
        safe_mime = str(mime).replace("⟦", "").replace("⟧", "").replace("|", "")
        ref = media.encrypt_and_upload(data, safe_mime)
        markers.append(
            f"⟦{MEDIA_MARKER_TYPE}#{ref.url}|{masked_name}|{safe_mime}|{len(data)}⟧"
        )

    # Strip the attachment attributes from the REAL attribute list (a filter
    # over a copy would leave the base64 in place — media bytes must never be
    # forwarded) now that every payload is either stored or has failed the
    # batch.
    doomed_ids = {id(attr) for attr in attachment_attrs}
    span["attributes"] = [attr for attr in attrs if id(attr) not in doomed_ids]

    if deferred_markers is not None:
        deferred_markers.extend(markers)
    else:
        _append_attachment_markers(span, markers)
    return len(markers)


def _append_attachment_markers(span: JsonDict, markers: list[str]) -> None:
    """Append ``⟦MEDIA#…⟧`` marker lines to the span's observation input."""
    existing = _first_attr(span, ("langfuse.observation.input",))
    line = "\n".join(markers)
    new_input = f"{existing}\n{line}" if existing else line
    _set_attr(span, "langfuse.observation.input", new_input)


def _parse_attachment_meta(attr: JsonDict) -> JsonDict:
    value = _attr_value(attr)
    if not isinstance(value, str) or not value:
        raise GatewayPayloadError(
            f"attachment attribute {attr.get('key')!r} has no string value"
        )
    try:
        meta = json.loads(value)
    except ValueError as exc:
        raise GatewayPayloadError(
            f"attachment attribute {attr.get('key')!r} is not valid JSON"
        ) from exc
    if not isinstance(meta, dict):
        raise GatewayPayloadError(
            f"attachment attribute {attr.get('key')!r} is not a JSON object"
        )
    return meta


def _mask_display_name(name: str, protect: Callable[[str], Any]) -> str:
    """Run a filename through the PII pipeline, then make it marker-safe.

    A masked name contains its own ``⟦TYPE#id|mask⟧`` placeholder, whose
    ``⟦⟧|#`` characters would break the ``⟦MEDIA#…⟧`` marker parsing in the
    console — the whole attachment chip would disappear. The placeholder is
    collapsed to its mask text (``回拨138****5678.png``) and any surviving
    marker metacharacters are stripped.
    """
    result = protect(name)
    masked = getattr(result, "masked_text", None)
    if masked and getattr(result, "entities", None):
        name = masked
    name = _PLACEHOLDER_RE.sub(r"\3", str(name))
    return name.replace("⟦", "").replace("⟧", "").replace("|", "").replace("#", "")


_PLACEHOLDER_RE = re.compile(r"⟦([^⟧|]*)#([0-9a-fA-F]{8,})\|([^⟧]*)⟧")



def _first_attr(span: JsonDict, candidates: Iterable[str]) -> str | None:
    attrs = {
        a.get("key"): _attr_value(a)
        for a in (_as_dicts(span.get("attributes")))
    }
    for key in candidates:
        value = attrs.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _resolve_protect(pipeline, *, trace_id, session_id):
    """Fallback masking callable for callers that supply no batch-aware one.

    Every masking entry point falls back to a per-call pipeline write when the
    caller passes ``protect=None``; this helper builds that callable once.
    """
    def protect(text: str):
        return pipeline.protect(text, trace_id=trace_id, session_id=session_id)

    return protect


def mask_span(
    span: JsonDict,
    *,
    pipeline,  # MaskingPipeline
    content_prefixes: tuple[str, ...],
    session_attrs: tuple[str, ...],
    user_attrs: tuple[str, ...],
    agent_attrs: tuple[str, ...],
    protect=None,
) -> None:
    """Mask content attributes of one span in place and stamp identifiers.

    Raises on pipeline failure — the caller treats any exception as
    fail-closed and drops the whole batch.

    *protect* is the batch-aware masking callable; when omitted a per-call
    pipeline write is used (the historical behaviour).
    """
    if protect is None:
        protect = _resolve_protect(
            pipeline,
            trace_id=_hex_trace_id(span.get("traceId")) or span.get("traceId"),
            session_id=_first_attr(span, session_attrs),
        )

    session_id = _first_attr(span, session_attrs)
    user_id = _first_attr(span, user_attrs)
    agent_id = _first_attr(span, agent_attrs)

    # 1. attributes — string, array and key/value list values alike
    for attr in _as_dicts(span.get("attributes")):
        key = attr.get("key", "")
        if not _is_content_key(key, tuple(content_prefixes)) or key in _ID_ATTRIBUTE_KEYS:
            continue
        attr["value"] = _mask_any_value(
            attr.get("value"), key=key, protect=protect, prefixes=tuple(content_prefixes)
        )

    # 2. span name (the metric name that usually mirrors the route)
    name = span.get("name")
    if isinstance(name, str) and name:
        name_result = protect(name)
        if name_result.entities:
            span["name"] = name_result.masked_text

    # 3. status.message
    status = span.get("status")
    if isinstance(status, dict):
        msg = status.get("message")
        if isinstance(msg, str) and msg:
            msg_result = protect(msg)
            if msg_result.entities:
                status["message"] = msg_result.masked_text

    # 4. span events (a list of {name, attributes, timeUnixNano, ...})
    events = span.get("events")
    if isinstance(events, list):
        for event in events:
            if isinstance(event, dict):
                event_name = event.get("name")
                if isinstance(event_name, str) and event_name:
                    ev_result = protect(event_name)
                    if ev_result.entities:
                        event["name"] = ev_result.masked_text
                for ev_attr in _as_dicts(event.get("attributes")):
                    ev_key = ev_attr.get("key", "")
                    if not _is_content_key(ev_key, tuple(content_prefixes)) or ev_key in _ID_ATTRIBUTE_KEYS:
                        continue
                    ev_attr["value"] = _mask_any_value(
                        ev_attr.get("value"),
                        key=ev_key,
                        protect=protect,
                        prefixes=tuple(content_prefixes),
                    )

    # 5. resource-level attributes (outer envelope)
    # Handled by mask_resource() below when iterating resourceSpans.

    # identifier mapping for Langfuse (session/user first-class, agent as tag)
    if session_id:
        _set_attr(span, "langfuse.session.id", session_id)
    if user_id:
        _set_attr(span, "langfuse.user.id", user_id)
    if agent_id:
        # 审计台按 "agent:" 前缀识别 agent 标签（trace_store 提取时会剥掉前缀）。
        tag_value = f"agent:{agent_id}"
        _set_attr(span, "langfuse.tag.agent", tag_value)
        # Langfuse v4 对 tag 的 OTLP 映射存在两种形态（langfuse.tag.<name> 与
        # langfuse.tags 数组），无法离线确认部署实例采用哪种——双写覆盖两种
        # 映射；trace_store 用 set 归集，重复标签不会重复渲染。
        attrs = span.setdefault("attributes", [])
        tags_attr = next((
            attr for attr in attrs if attr.get("key") == "langfuse.tags"
        ), None)
        if tags_attr is None:
            attrs.append({
                "key": "langfuse.tags",
                "value": {"arrayValue": {"values": [{"stringValue": tag_value}]}},
            })


def mask_resource_attrs(
    resource: JsonDict,
    *,
    pipeline,
    content_prefixes: tuple[str, ...],
    protect=None,
    trace_id: str | None = None,
    session_id: str | None = None,
) -> None:
    """Mask content attributes on the outer resource envelope."""
    if protect is None:
        protect = _resolve_protect(pipeline, trace_id=trace_id, session_id=session_id)

    for attr in _as_dicts(resource.get("attributes")):
        key = attr.get("key", "")
        if not _is_content_key(key, tuple(content_prefixes)):
            continue
        attr["value"] = _mask_any_value(
            attr.get("value"), key=key, protect=protect, prefixes=tuple(content_prefixes)
        )


def mask_scope(
    scope: JsonDict,
    *,
    pipeline,
    content_prefixes: tuple[str, ...],
    protect=None,
    trace_id: str | None = None,
    session_id: str | None = None,
) -> None:
    """Mask scope-level name/version if they match content prefixes."""
    if protect is None:
        protect = _resolve_protect(pipeline, trace_id=trace_id, session_id=session_id)

    for field in ("name", "version"):
        value = scope.get(field)
        if isinstance(value, str) and value and _is_content_key(field, content_prefixes):
            result = protect(value)
            if result.entities:
                scope[field] = result.masked_text


def _as_dicts(value) -> list[JsonDict]:
    """Return only the dict elements of *value*.

    OTLP payloads arrive from the network, so every level may be null, a
    string, a number or a list of mixed types. Coercing here means a malformed
    export produces an empty span list instead of an ``AttributeError`` that
    would surface as an unhandled 500.
    """
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def iter_spans(payload: JsonDict) -> Iterable[JsonDict]:
    """Yield every span in an OTLP/JSON export payload, ignoring malformed nodes."""
    if not isinstance(payload, dict):
        return
    for resource_spans in _as_dicts(payload.get("resourceSpans")):
        for scope_spans in _as_dicts(resource_spans.get("scopeSpans")):
            spans = scope_spans.get("spans")
            if isinstance(spans, list):
                for span in spans:
                    if isinstance(span, dict):
                        yield span


def _select_scope(batch, span, session_attrs, kind):
    trace = _hex_trace_id(span.get("traceId"))
    span_id = _hex_trace_id(span.get("spanId"), size=8)
    event = f"{trace}:{span_id}:{kind}" if trace and span_id else None
    batch.scope(trace, _first_attr(span, session_attrs), event)


def _restore_ids(node, ids):
    if isinstance(node, dict):
        for key, value in node.items():
            node[key] = _restore_ids(value, ids)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            node[i] = _restore_ids(value, ids)
    elif isinstance(node, str) and "⟦" in node:
        return re.sub(r"(⟦[A-Z_]+#)([a-f0-9]{16})(?=\|)",
                      lambda m: m[1] + ids.get(m[2], m[2]), node)
    return node


def process_otlp_payload(
    payload: JsonDict,
    *,
    pipeline,
    content_prefixes: tuple[str, ...],
    session_attrs: tuple[str, ...],
    user_attrs: tuple[str, ...],
    agent_attrs: tuple[str, ...],
    on_batch_masked: Callable[[int], None] | None = None,
    media=None,
) -> JsonDict:
    """Mask every span of the payload in place; returns the same payload.

    Also applies masking to resource-level and scope-level attributes so
    that content-bearing fields at every level of the OTLP tree are scanned
    before the payload is forwarded.

    All entities found in the payload are persisted through ONE
    ``protect_batch``: if any step raises, nothing is written, so a dropped
    (fail-closed) batch never leaves orphan ciphertext rows behind.

    *media* (:class:`~openagent_audit.media.service.MediaService`) extracts
    attachment attributes (``openagent.attachment.N``) before masking: the
    bytes are sealed into the media object store and replaced by a
    ``⟦MEDIA#…⟧`` marker on the observation input. The markers are appended
    only after masking so the PII recognizers cannot rewrite their object
    keys (a random UUID key can contain an 18-digit substring that passes the
    ID-card checksum). Any failure aborts the batch exactly like a masking
    failure.
    """
    first_span = next(iter_spans(payload), {})
    trace_id = _hex_trace_id(first_span.get("traceId"))
    session_id = _first_attr(first_span, session_attrs) if first_span else None

    with pipeline.batch(trace_id=trace_id, session_id=session_id) as batch:
        if not isinstance(payload, dict):
            return payload
        for resource_spans in _as_dicts(payload.get("resourceSpans")):
            resource = resource_spans.get("resource")
            if isinstance(resource, dict):
                first = next(iter_spans({"resourceSpans": [resource_spans]}), {})
                _select_scope(batch, first, session_attrs, "resource")
                mask_resource_attrs(
                    resource,
                    pipeline=pipeline,
                    content_prefixes=content_prefixes,
                    protect=batch.protect,
                )
            for scope_spans in _as_dicts(resource_spans.get("scopeSpans")):
                scope = scope_spans.get("scope")
                if isinstance(scope, dict):
                    first = next(iter(_as_dicts(scope_spans.get("spans"))), {})
                    _select_scope(batch, first, session_attrs, "scope")
                    mask_scope(
                        scope,
                        pipeline=pipeline,
                        content_prefixes=content_prefixes,
                        protect=batch.protect,
                    )
                for span in _as_dicts(scope_spans.get("spans")):
                    _select_scope(batch, span, session_attrs, "span")
                    pending_markers: list[str] = []
                    extract_span_attachments(
                        span,
                        media=media,
                        protect=batch.protect,
                        deferred_markers=pending_markers,
                    )
                    mask_span(
                        span,
                        pipeline=pipeline,
                        content_prefixes=content_prefixes,
                        session_attrs=session_attrs,
                        user_attrs=user_attrs,
                        agent_attrs=agent_attrs,
                        protect=batch.protect,
                    )
                    if pending_markers:
                        _append_attachment_markers(span, pending_markers)

    if batch.replayed_ids:
        _restore_ids(payload, batch.replayed_ids)
    span_count = sum(1 for _ in iter_spans(payload))
    if on_batch_masked is not None:
        on_batch_masked(span_count)
    return payload


# ---------------------------------------------------------------------------
# Trace id normalisation
# ---------------------------------------------------------------------------


def _hex_trace_id(raw, size=16) -> str | None:
    """Normalise an OTLP trace id to the 32-char lowercase hex form.

    OTLP/JSON carries ids base64-encoded while OTLP/Protobuf carries raw
    bytes, so the same trace arrives in three shapes. The vault stores the
    id that retention matches on and that humans correlate with the
    platform's logs, which is hex — otherwise a protobuf-ingested batch
    would be un-deletable when its retention window closes.
    """
    if not isinstance(raw, str) or not raw:
        return None

    stripped = raw.strip()
    if len(stripped) == size * 2 and all(c in "0123456789abcdefABCDEF" for c in stripped):
        return stripped.lower()
    try:
        decoded = base64.b64decode(stripped, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(decoded) == size:
        return decoded.hex()
    return None


# ---------------------------------------------------------------------------
# Transport decoding (protobuf / gRPC framing) and re-encoding to JSON
# ---------------------------------------------------------------------------


def _is_protobuf_content_type(content_type: str) -> bool:
    lowered = (content_type or "").lower()
    return any(lowered.startswith(media_type) for media_type in _PROTOBUF_CONTENT_TYPES)


def _looks_like_protobuf(body: bytes) -> bool:
    """OTLP JSON bodies always start with ``{``; protobuf ones almost never do."""
    return bool(body) and not body.lstrip()[:1] == b"{"


def _unwrap_grpc_frame(body: bytes) -> bytes:
    """Strip the 5-byte gRPC message frame (compression flag + length).

    Compressed messages are refused rather than passed through: decompressing
    arbitrary client data on the masking path would put the plaintext
    guarantee behind a decompressor we do not audit.
    """
    if len(body) < 5:
        raise GatewayPayloadError("OTLP/gRPC 消息帧不完整")
    compressed = body[0]
    if compressed != 0:
        raise GatewayPayloadError(
            "不支持压缩的 OTLP/gRPC 消息（compressed-flag=1）；"
            "请在 Agent 侧使用 http/json 或 http/protobuf"
        )
    length = int.from_bytes(body[1:5], "big")
    message = body[5 : 5 + length]
    if len(message) != length:
        raise GatewayPayloadError("OTLP/gRPC 消息帧长度与实际内容不符")
    return message


def _decode_protobuf(message: bytes) -> JsonDict:
    """Decode an OTLP/Protobuf ``ExportTraceServiceRequest`` into JSON form.

    Uses ``opentelemetry-proto`` (the canonical generated bindings, also used
    by the OpenTelemetry Python exporter) and converts it with
    ``MessageToDict``, which yields exactly the OTLP/JSON structure the rest
    of this module and Langfuse's OTLP endpoint expect: base64 trace/span ids,
    camelCase attribute values.
    """
    try:
        from google.protobuf.json_format import MessageToDict
        from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
            ExportTraceServiceRequest,
        )
    except ImportError as exc:  # pragma: no cover - depends on extras
        raise GatewayPayloadError(
            "网关收到 OTLP/Protobuf 请求，但未安装 protobuf 支持；"
            "请安装 openagent-audit[otlp]，或在 Agent 侧设置 "
            "OTEL_EXPORTER_OTLP_PROTOCOL=http/json"
        ) from exc

    request = ExportTraceServiceRequest()
    try:
        request.ParseFromString(message)
    except Exception as exc:
        # Parser internals stay server-side; the caller gets a fixed hint.
        logging.getLogger(__name__).warning("OTLP/Protobuf parse failed: %s", exc)
        raise GatewayPayloadError(
            "无法解析 OTLP/Protobuf 请求体",
            user_message="无法解析 OTLP/Protobuf 请求体（原因见服务端日志）",
        ) from exc

    payload = MessageToDict(
        request,
        preserving_proto_field_name=False,
        use_integers_for_enums=False,
    )
    if not isinstance(payload, dict):
        raise GatewayPayloadError("OTLP/Protobuf 请求体不是资源跨度的对象")
    payload.setdefault("resourceSpans", [])
    return payload


def decode_otlp_body(body: bytes, *, content_type: str = "") -> JsonDict:
    """Decode an OTLP export request body in any transport into JSON form.

    Order of detection: explicit protobuf/gRPC content type first, then the
    body's first non-space byte. A JSON body that fails to parse raises
    :class:`GatewayPayloadError` rather than silently becoming an empty batch —
    an unparsed batch must never look like a successful export.
    """
    if not body or not body.strip():
        raise GatewayPayloadError("请求体为空")

    if _is_protobuf_content_type(content_type):
        if content_type.lower().startswith("application/grpc"):
            return _decode_protobuf(_unwrap_grpc_frame(body))
        return _decode_protobuf(body)

    if _looks_like_protobuf(body):
        return _decode_protobuf(body)

    try:
        payload = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GatewayPayloadError("请求体不是合法 JSON") from exc
    if not isinstance(payload, dict):
        raise GatewayPayloadError("请求体不是 OTLP JSON 对象（缺少 resourceSpans）")
    return payload


def encode_otlp_json(payload: JsonDict) -> bytes:
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")
