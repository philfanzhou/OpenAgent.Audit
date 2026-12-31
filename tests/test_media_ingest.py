"""Attachment ingest: OpenAgent attachments become encrypted media objects.

The engine publishes ``openagent.attachment.N`` span attributes (JSON with
fileName/mediaType/bytes/dataB64). The masking gateway must seal the bytes
into the media object store, strip the attribute before anything is
forwarded to Langfuse, and leave a ``⟦MEDIA#…⟧`` marker on the observation
input that the console renders as an attachment chip.
"""

from __future__ import annotations

import base64
import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from openagent_audit.bootstrap import build_db
from openagent_audit.config import Settings, UserEntry
from openagent_audit.crypto.envelope import RsaEnvelopeCipher
from openagent_audit.crypto.keys import LocalKeyProvider, load_public_key
from openagent_audit.gateway.app import GatewayDeps, create_gateway_app
from openagent_audit.gateway.otlp import (
    GatewayPayloadError,
    extract_span_attachments,
)
from openagent_audit.media.objectstore import LocalObjectStore
from openagent_audit.media.service import MediaService
from openagent_audit.pii.masking import MaskingPipeline, VaultWriter
from openagent_audit.services.audit_api import build_container, create_audit_app
from openagent_audit.tracing.trace_store import LangfuseTraceStore
from tests.conftest import PASSPHRASE

PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
)


def _attachment_attr(index: int, meta: dict) -> dict:
    return {
        "key": f"openagent.attachment.{index}",
        "value": {"stringValue": json.dumps(meta, ensure_ascii=False)},
    }


def _payload_with_attachments(*metas: dict) -> dict:
    return {
        "resourceSpans": [
            {
                "resource": {"attributes": []},
                "scopeSpans": [
                    {
                        "scope": {"name": "openagent-engine"},
                        "spans": [
                            {
                                "traceId": "b" * 32,
                                "spanId": "2" * 16,
                                "name": "llm.call",
                                "attributes": [
                                    {"key": "langfuse.session.id",
                                     "value": {"stringValue": "conv-media-1"}},
                                    {"key": "langfuse.observation.input",
                                     "value": {"stringValue": "帮我看看这两份附件"}},
                                    *(_attachment_attr(i, m) for i, m in enumerate(metas)),
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }


def _media_meta(data: bytes, mime: str = "image/png", name: str = "chart.png") -> dict:
    return {
        "fileName": name,
        "mediaType": mime,
        "bytes": len(data),
        "dataB64": base64.b64encode(data).decode("ascii"),
    }


class _NoPiiProtect:
    """Protect stub: nothing is sensitive."""

    def __call__(self, text: str):
        return SimpleNamespace(masked_text=text, entities=[])


# ---------------------------------------------------------------------------
# unit: attribute extraction
# ---------------------------------------------------------------------------


def _unit_media(tmp_path, cipher):
    return MediaService(cipher, LocalObjectStore(tmp_path / "objects"), bucket="agent-media")


class TestExtractSpanAttachments:
    @pytest.fixture()
    def media(self, tmp_path, cipher):
        return _unit_media(tmp_path, cipher)

    def _span(self, *metas: dict, input_text: str = "看图") -> dict:
        return {
            "traceId": "b" * 32,
            "name": "llm.call",
            "attributes": [
                {"key": "langfuse.observation.input", "value": {"stringValue": input_text}},
                *(_attachment_attr(i, m) for i, m in enumerate(metas)),
            ],
        }

    def _attrs(self, span) -> dict:
        return {a["key"]: a.get("value", {}).get("stringValue") for a in span["attributes"]}

    def test_attachment_is_sealed_and_the_attribute_removed(self, media):
        span = self._span(_media_meta(PNG))

        count = extract_span_attachments(span, media=media, protect=_NoPiiProtect())

        assert count == 1
        attrs = self._attrs(span)
        assert "openagent.attachment.0" not in attrs, "base64 must never be forwarded"
        marker = attrs["langfuse.observation.input"]
        assert marker.startswith("看图\n")
        assert "⟦MEDIA#s3://agent-media/" in marker
        assert "|chart.png|image/png|70⟧" in marker
        # stored object is ciphertext and decrypts back to the original bytes
        key = marker.split("s3://agent-media/")[1].split("|")[0].rstrip("⟧")
        assert media.decrypt(key) == PNG

    def test_metadata_only_attachment_has_no_url(self, media):
        span = self._span({"fileName": "big.iso", "mediaType": "application/octet-stream",
                           "bytes": 9_000_000_000})

        extract_span_attachments(span, media=media, protect=_NoPiiProtect())

        marker = self._attrs(span)["langfuse.observation.input"]
        assert "⟦MEDIA#-|big.iso|application/octet-stream|9000000000⟧" in marker

    @pytest.mark.parametrize(
        "file_name, mime",
        [
            ("report.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            ("report.doc", "application/msword"),
            ("report.xls", "application/vnd.ms-excel"),
            ("deck.pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation"),
            ("sheet.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        ],
    )
    def test_office_attachments_are_sealed_and_marked_like_any_other_type(self, media, file_name, mime):
        """The gateway must not special-case media types: OpenAgent now admits these Office
        extensions on upload, and the console renders them as downloadable attachment chips."""
        payload = b"PK\x03\x04" + bytes(range(64))
        span = self._span({**_media_meta(payload, mime, file_name)})

        extract_span_attachments(span, media=media, protect=_NoPiiProtect())

        attrs = self._attrs(span)
        assert "openagent.attachment.0" not in attrs
        marker = attrs["langfuse.observation.input"]
        assert f"|{file_name}|{mime}|{len(payload)}⟧" in marker
        key = marker.split("s3://agent-media/")[1].split("|")[0].rstrip("⟧")
        assert media.decrypt(key) == payload

    def test_multiple_attachments_keep_numeric_order(self, media):
        metas = [_media_meta(bytes([i]), "text/plain", f"file-{i}.txt") for i in range(11)]
        span = self._span(*metas)

        extract_span_attachments(span, media=media, protect=_NoPiiProtect())

        marker = self._attrs(span)["langfuse.observation.input"]
        names = [line.split("|")[1] for line in marker.splitlines() if "⟦MEDIA#" in line]
        assert names == [f"file-{i}.txt" for i in range(11)], "must be 0,1,...,10 not 0,1,10,2"

    def test_input_attribute_is_created_when_absent(self, media):
        span = {"traceId": "b" * 32, "name": "llm.call",
                "attributes": [_attachment_attr(0, _media_meta(PNG))]}

        extract_span_attachments(span, media=media, protect=_NoPiiProtect())

        assert self._attrs(span)["langfuse.observation.input"].startswith("⟦MEDIA#")

    def test_filename_pii_is_masked_and_marker_safe(self, media):
        class PhoneNameProtect:
            def __call__(self, text: str):
                if "13812345678" not in text:
                    return SimpleNamespace(masked_text=text, entities=[])
                return SimpleNamespace(
                    masked_text=text.replace(
                        "13812345678", "⟦PHONE_NUMBER#ab12cd34ef567890|138****5678⟧"
                    ),
                    entities=["phone"],
                )

        span = self._span(_media_meta(PNG, name="回拨13812345678.png"))

        extract_span_attachments(span, media=media, protect=PhoneNameProtect())

        marker = self._attrs(span)["langfuse.observation.input"]
        assert "13812345678" not in marker
        # the placeholder's ⟦⟧| would break the console's marker parser:
        # the name must be sanitized, the mask text stays visible
        assert "|回拨138****5678.png|" in marker

    def test_invalid_base64_fails_closed(self, media):
        span = self._span({**_media_meta(PNG), "dataB64": "not!!base64**"})

        with pytest.raises(GatewayPayloadError, match="invalid base64"):
            extract_span_attachments(span, media=media, protect=_NoPiiProtect())
        # the attribute (and its raw bytes) survived only in the dropped span
        assert "openagent.attachment.0" in self._attrs(span)

    def test_declared_size_mismatch_fails_closed(self, media):
        span = self._span({**_media_meta(PNG), "bytes": 12345})

        with pytest.raises(GatewayPayloadError, match="declares 12345"):
            extract_span_attachments(span, media=media, protect=_NoPiiProtect())

    def test_non_json_attribute_fails_closed(self, media):
        span = {"traceId": "b" * 32, "name": "x",
                "attributes": [{"key": "openagent.attachment.0",
                                "value": {"stringValue": "plain text"}}]}

        with pytest.raises(GatewayPayloadError, match="not valid JSON"):
            extract_span_attachments(span, media=media, protect=_NoPiiProtect())

    def test_missing_media_service_refuses_to_forward(self):
        span = self._span(_media_meta(PNG))

        with pytest.raises(RuntimeError, match="no media"):
            extract_span_attachments(span, media=None, protect=_NoPiiProtect())

    def test_span_without_attachments_is_untouched(self, media):
        span = self._span()

        assert extract_span_attachments(span, media=media, protect=_NoPiiProtect()) == 0
        assert self._attrs(span)["langfuse.observation.input"] == "看图"


# ---------------------------------------------------------------------------
# gateway end-to-end over HTTP
# ---------------------------------------------------------------------------


@pytest.fixture()
def media_gateway(tmp_path, keypair):
    public_pem, private_pem = keypair
    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    (key_dir / "audit_private_key.pem").write_bytes(private_pem)
    (key_dir / "audit_public_key.pem").write_bytes(public_pem)
    settings = Settings(
        audit_db_url=f"sqlite:///{(tmp_path / 'audit.db')}",
        service_token="svc",
        users=(UserEntry("tok-a", "alice", "auditor"),),
        public_key_path=str(key_dir / "audit_public_key.pem"),
        object_store="local",
        object_store_root=str(tmp_path / "objects"),
        gateway_ingest_token="gw-secret",
    )

    from openagent_audit.bootstrap import build_db, build_write_cipher

    db = build_db(settings)
    cipher = build_write_cipher(settings)
    media = MediaService(cipher, LocalObjectStore(tmp_path / "objects"), bucket="agent-media")
    # Read side (what decrypt-svc holds): same keypair, private key bound.
    read_cipher = RsaEnvelopeCipher(load_public_key(public_pem))
    read_cipher.bind_key_provider(LocalKeyProvider(private_pem, PASSPHRASE))
    forwarded: list[dict] = []
    deps = GatewayDeps(
        settings=settings,
        pipeline=MaskingPipeline(cipher=cipher, vault_writer=VaultWriter(db)),
        forwarder=lambda payload: forwarded.append(json.loads(payload)),
        media=media,
    )
    return {
        "client": TestClient(create_gateway_app(deps)),
        "forwarded": forwarded,
        "media": media,
        "reader": MediaService(read_cipher, LocalObjectStore(tmp_path / "objects")),
        "objects_root": tmp_path / "objects",
    }


class TestGatewayAttachmentIngest:
    def test_attachment_round_trip_over_otlp(self, media_gateway):
        notes = "# 标题\n正文".encode()
        payload = _payload_with_attachments(
            _media_meta(PNG),
            {"fileName": "notes.md", "mediaType": "text/markdown", "bytes": len(notes),
             "dataB64": base64.b64encode(notes).decode("ascii")},
        )

        resp = media_gateway["client"].post(
            "/v1/traces", json=payload, headers={"Authorization": "Bearer gw-secret"}
        )

        assert resp.status_code == 200, resp.text
        (forwarded,) = media_gateway["forwarded"]
        serialized = json.dumps(forwarded, ensure_ascii=False)
        # raw bytes never leave the gateway
        assert "openagent.attachment" not in serialized
        assert base64.b64encode(PNG).decode() not in serialized

        span = forwarded["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
        attrs = {a["key"]: a.get("value", {}).get("stringValue") for a in span["attributes"]}
        marker_line = attrs["langfuse.observation.input"]
        assert "帮我看看这两份附件" in marker_line
        markers = [l for l in marker_line.splitlines() if "⟦MEDIA#" in l]
        assert len(markers) == 2
        assert "|chart.png|image/png|70⟧" in markers[0]
        assert f"|notes.md|text/markdown|{len(notes)}⟧" in markers[1]

        # sealed ciphertext in the store, decryptable with the private key
        key = markers[0].split("s3://agent-media/")[1].split("|")[0]
        assert media_gateway["reader"].decrypt(key) == PNG

    def test_id_card_in_generated_key_is_not_masked(self, media_gateway, monkeypatch):
        """A random media key can contain 18 digits that pass the ID-card
        checksum. Masking must leave the marker's object key intact while
        still masking genuine PII in the observation text."""
        id_card = "110105194912310003"
        media_key_hex = "aa" + id_card + "ff" + "0123456789"
        monkeypatch.setattr(
            "openagent_audit.media.service.uuid.uuid4",
            lambda: SimpleNamespace(hex=media_key_hex),
        )
        payload = _payload_with_attachments(_media_meta(PNG))
        span = payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
        input_attr = next(
            attr for attr in span["attributes"]
            if attr["key"] == "langfuse.observation.input"
        )
        input_attr["value"]["stringValue"] = f"帮我看看附件，身份证号{id_card}"

        resp = media_gateway["client"].post(
            "/v1/traces", json=payload, headers={"Authorization": "Bearer gw-secret"}
        )

        assert resp.status_code == 200, resp.text
        (forwarded,) = media_gateway["forwarded"]
        forwarded_span = forwarded["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
        attrs = {
            a["key"]: a.get("value", {}).get("stringValue")
            for a in forwarded_span["attributes"]
        }
        lines = attrs["langfuse.observation.input"].splitlines()
        marker = next(line for line in lines if "⟦MEDIA#" in line)
        text = "\n".join(line for line in lines if "⟦MEDIA#" not in line)

        # the generated object key survives masking and still decrypts
        assert "⟦ID_CARD#" not in marker
        assert f"{media_key_hex}.enc" in marker
        assert "|chart.png|image/png|70⟧" in marker
        key = marker.split("s3://agent-media/")[1].split("|")[0]
        assert key.endswith(f"{media_key_hex}.enc")
        assert media_gateway["reader"].decrypt(key) == PNG

        # genuine PII in the user text is still masked
        assert id_card not in text
        assert "⟦ID_CARD#" in text

    def test_bad_attachment_fails_the_whole_batch(self, media_gateway):
        payload = _payload_with_attachments(
            {**_media_meta(PNG), "bytes": 999},  # size mismatch -> fail closed
        )

        resp = media_gateway["client"].post(
            "/v1/traces", json=payload, headers={"Authorization": "Bearer gw-secret"}
        )

        assert resp.status_code == 500
        assert "fail-closed" in resp.json()["detail"]
        assert media_gateway["forwarded"] == [], "nothing may be forwarded"


# ---------------------------------------------------------------------------
# cross-component: gateway -> Langfuse -> console -> admin decrypts
# ---------------------------------------------------------------------------


class TestAttachmentEndToEnd:
    def test_attachment_flows_from_otlp_ingest_to_admin_preview(self, tmp_path, keypair):
        """One attachment, the whole plane: the engine's OTLP export enters
        the masking gateway, Langfuse (mocked at its OTLP and v2 observation
        endpoints) ends up holding only the marker, the console session
        detail shows it, and an administrator decrypts the original bytes
        through /v1/media."""
        public_pem, private_pem = keypair
        key_dir = tmp_path / "keys"
        key_dir.mkdir()
        (key_dir / "audit_private_key.pem").write_bytes(private_pem)
        (key_dir / "audit_public_key.pem").write_bytes(public_pem)
        objects = tmp_path / "objects"

        # -- the masking gateway, with a capturing forwarder --------------
        gateway_settings = Settings(
            audit_db_url=f"sqlite:///{(tmp_path / 'gateway.db')}",
            public_key_path=str(key_dir / "audit_public_key.pem"),
            object_store="local",
            object_store_root=str(objects),
            gateway_ingest_token="gw-secret",
        )
        forwarded: list[dict] = []

        def forwarder(payload: bytes) -> None:
            forwarded.append(json.loads(payload))

        gateway_deps = GatewayDeps(
            settings=gateway_settings,
            pipeline=MaskingPipeline(
                cipher=RsaEnvelopeCipher(load_public_key(public_pem)),
                vault_writer=VaultWriter(build_db(gateway_settings)),
            ),
            forwarder=forwarder,
            media=MediaService(
                RsaEnvelopeCipher(load_public_key(public_pem)),
                LocalObjectStore(objects),
            ),
        )
        gateway = TestClient(create_gateway_app(gateway_deps))

        resp = gateway.post(
            "/v1/traces",
            json=_payload_with_attachments(_media_meta(PNG)),
            headers={"Authorization": "Bearer gw-secret"},
        )
        assert resp.status_code == 200, resp.text

        # -- "Langfuse": the OTLP payload it received, served back as v2
        # observation rows (the mapping the real OTLP endpoint performs) ----
        def otlp_to_observations(payload: dict) -> list[dict]:
            rows = []
            for span in payload["resourceSpans"][0]["scopeSpans"][0]["spans"]:
                attrs = {
                    a["key"]: a.get("value", {}).get("stringValue")
                    for a in span.get("attributes", [])
                }
                rows.append({
                    "id": span.get("spanId", "obs-1"),
                    "traceId": span.get("traceId"),
                    "sessionId": attrs.get("langfuse.session.id", ""),
                    "startTime": "2026-12-04T09:00:00Z",
                    "name": span.get("name", ""),
                    "input": attrs.get("langfuse.observation.input", ""),
                    "tags": [],
                })
            return rows

        rows = otlp_to_observations(forwarded[0])

        def langfuse_handler(request: httpx.Request) -> httpx.Response:
            cursor = request.url.params.get("cursor")
            offset = 0 if not cursor else int(cursor.split("-")[-1])
            data = rows[offset : offset + 100]
            meta = {"cursor": f"off-{offset + 100}"} if offset + 100 < len(rows) else {}
            return httpx.Response(200, json={"data": data, "meta": meta})

        langfuse = httpx.Client(
            transport=httpx.MockTransport(langfuse_handler),
            base_url="https://lf", auth=("pk", "sk"),
        )
        trace_store = LangfuseTraceStore("https://lf", "pk", "sk", client=langfuse)

        # -- the console app, sharing the same object store as the gateway --
        console_settings = Settings(
            audit_db_url=f"sqlite:///{(tmp_path / 'console.db')}",
            service_token="svc",
            users=(UserEntry("tok-a", "alice", "user"),),
            admin_password="admin@123456",
            local_private_key_path=str(key_dir / "audit_private_key.pem"),
            local_private_key_passphrase=PASSPHRASE.decode(),
            public_key_path=str(key_dir / "audit_public_key.pem"),
            object_store="local",
            object_store_root=str(objects),
        )
        container = build_container(console_settings)
        container.trace_store = trace_store
        console = TestClient(create_audit_app(container))
        console.post("/ui/login", data={"token": "tok-a"}, follow_redirects=False)

        detail = console.get("/v1/sessions/conv-media-1")
        assert detail.status_code == 200, detail.text
        observation = detail.json()["traces"][0]["observations"][0]
        assert "⟦MEDIA#s3://agent-media/" in (observation.get("input") or "")

        # -- the administrator decrypts and previews the same bytes --------
        console.post("/v1/admin/login", json={"username": "admin", "password": "admin@123456"})
        marker = next(
            line for line in (observation.get("input") or "").splitlines() if "⟦MEDIA#" in line
        )
        # 与前端一致：直接把完整 s3:// 引用作为 key 传入。
        media = console.get(
            "/v1/media", params={"key": marker.split("⟦MEDIA#")[1].split("|")[0], "mime": "image/png"}
        )

        assert media.status_code == 200, media.text
        assert media.content == PNG

        actions = [e.action for e in container.db.iter_audit()]
        assert "MEDIA_DECRYPT_PERFORMED" in actions


@pytest.fixture()
def media_console(tmp_path, keypair, container, api_client, as_admin, as_user):
    public_pem, _ = keypair
    cipher = RsaEnvelopeCipher(load_public_key(public_pem))
    store = LocalObjectStore(container.settings.object_store_root)
    media = MediaService(cipher, store, bucket="agent-media")
    ref = media.encrypt_and_upload(PNG, "image/png")
    return {
        "client": api_client,
        "as_admin": as_admin,
        "as_user": as_user,
        "container": container,
        "media": media,
        "ref": ref,
    }


class TestMediaEndpoint:
    def test_admin_can_view_and_the_reveal_is_logged(self, media_console):
        media_console["as_admin"]()
        resp = media_console["client"].get(
            "/v1/media", params={"key": media_console["ref"].key, "mime": "image/png"}
        )

        assert resp.status_code == 200
        assert resp.content == PNG
        assert resp.headers["content-type"].startswith("image/png")
        assert resp.headers.get("x-content-type-options") == "nosniff"
        actions = [e.action for e in media_console["container"].db.iter_audit()]
        assert "MEDIA_DECRYPT_PERFORMED" in actions

    def test_ordinary_user_is_refused(self, media_console):
        media_console["as_user"]()
        resp = media_console["client"].get(
            "/v1/media", params={"key": media_console["ref"].key, "mime": "image/png"}
        )
        assert resp.status_code == 403

    def test_key_outside_the_media_prefix_is_rejected(self, media_console):
        media_console["as_admin"]()
        for bad in ("../escape", "audit-archive/2026/x.enc", "/etc/passwd", ""):
            resp = media_console["client"].get(
                "/v1/media", params={"key": bad, "mime": "image/png"}
            )
            assert resp.status_code in (400, 422), bad

    def test_full_s3_reference_url_is_accepted(self, media_console):
        """The console sends the marker's ``s3://agent-media/…`` URL verbatim
        as the key; without normalisation every attachment click 400s."""
        media_console["as_admin"]()
        resp = media_console["client"].get(
            "/v1/media",
            params={"key": media_console["ref"].url, "mime": "image/png"},
        )
        assert resp.status_code == 200
        assert resp.content == PNG

    def test_unknown_object_is_404(self, media_console):
        media_console["as_admin"]()
        resp = media_console["client"].get(
            "/v1/media",
            params={"key": "agent-media/2026/12/nonexistent.enc", "mime": "image/png"},
        )
        assert resp.status_code == 404

    def test_mime_cannot_smuggle_headers(self, media_console):
        media_console["as_admin"]()
        resp = media_console["client"].get(
            "/v1/media",
            params={"key": media_console["ref"].key, "mime": "image/png\r\nX-Evil: 1"},
        )
        assert resp.status_code == 422

    def test_active_content_mimes_are_downloaded_not_rendered(self, media_console):
        """The mime comes from the untrusted attachment marker: text/html (or
        SVG) must never be served inline in the console origin, or a crafted
        attachment runs attacker JS with the admin session attached."""
        media_console["as_admin"]()
        for active in ("text/html", "image/svg+xml", "application/xhtml+xml"):
            resp = media_console["client"].get(
                "/v1/media", params={"key": media_console["ref"].key, "mime": active}
            )
            assert resp.status_code == 200, active
            assert resp.headers["content-disposition"] == "attachment", active
            assert resp.headers["content-type"].startswith("application/octet-stream")

    def test_passive_mimes_still_render_inline(self, media_console):
        media_console["as_admin"]()
        for passive in ("image/png", "application/pdf", "text/plain"):
            resp = media_console["client"].get(
                "/v1/media", params={"key": media_console["ref"].key, "mime": passive}
            )
            assert resp.headers["content-disposition"] == "inline", passive
            assert resp.headers["content-type"].startswith(passive), passive

    def test_wrong_key_is_reported_as_key_rotation_not_corruption(self, media_console):
        """生产反馈：附件解密一律报“密文损坏或密钥不匹配”，运维无法判断该配旧私钥
        还是该查数据。用另一把密钥对加密的对象必须被明确报成“密钥已轮换”。"""
        from openagent_audit.crypto.envelope import RsaEnvelopeCipher
        from openagent_audit.crypto.keys import generate_keypair, load_public_key
        from openagent_audit.media.objectstore import LocalObjectStore
        from openagent_audit.media.service import MediaService

        other_public, _ = generate_keypair(b"a-different-passphrase")
        other = MediaService(
            RsaEnvelopeCipher(load_public_key(other_public)),
            LocalObjectStore(media_console["container"].settings.object_store_root),
            bucket="agent-media",
        )
        ref = other.encrypt_and_upload(b"sealed by another key", "text/plain")

        media_console["as_admin"]()
        resp = media_console["client"].get("/v1/media", params={"key": ref.key, "mime": "text/plain"})

        assert resp.status_code == 422
        assert "另一把密钥" in resp.json()["detail"]
        assert "AUDIT_RETIRED_PRIVATE_KEY_PATHS" in resp.json()["detail"]
        # 审计日志同样记下可区分的原因
        failed = [e for e in media_console["container"].db.iter_audit() if e.action == "DECRYPT_FAILED"]
        assert failed and failed[-1].detail["reason"] == "wrong_key"

    def test_damaged_ciphertext_is_reported_as_corruption(self, media_console):
        """对象内容被改写（DEK 仍能解开，但 AES-GCM 校验失败）应报“校验不通过”，
        与密钥轮换区分开。"""
        from openagent_audit.media.objectstore import LocalObjectStore

        container = media_console["container"]
        store = LocalObjectStore(container.settings.object_store_root)
        sealed = store.get(media_console["ref"].key)
        # 翻转密文体末尾若干字节：信封头与 wrapped DEK 保持完好，只有 AES-GCM 校验失败
        store.put(media_console["ref"].key, sealed[:-8] + bytes(b ^ 0xFF for b in sealed[-8:]))

        media_console["as_admin"]()
        resp = media_console["client"].get("/v1/media", params={"key": media_console["ref"].key, "mime": "text/plain"})

        assert resp.status_code == 422
        assert "校验不通过" in resp.json()["detail"]
        assert "另一把密钥" not in resp.json()["detail"]
