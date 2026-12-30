"""Regression tests for the audit-hardening fixes.

Each test pins a behaviour that was previously wrong:
  * a non-ASCII bearer token must be a 401, never a 500 (TypeError in compare_digest)
  * the OTLP masking recursion cap must fail CLOSED (drop content, not forward it)
  * IdentityResolver's token cache must be bounded (token spam must not grow memory)
  * admin step-up failure throttle must key on the admin account, not the session user
  * retention must still write its RETENTION_RUN audit entry when archiving raises
"""
from __future__ import annotations

import json

import httpx

from openagent_audit.config import Settings
from openagent_audit.gateway.otlp import _mask_any_value
from openagent_audit.pii.masking import ProtectResult
from openagent_audit.services.auth import IdentityResolver

# ---------------------------------------------------------------------------
# 1. non-ASCII bearer -> 401, not 500
# ---------------------------------------------------------------------------


class _NeverCalledClient:
    def get(self, url, headers):  # pragma: no cover - must not be reached
        raise AssertionError("upstream must not be called for a non-ASCII token")


def test_identity_resolver_non_ascii_token_is_rejected_not_crash():
    """The platform-token path must treat a non-ASCII bearer as invalid, not raise."""
    settings = Settings(auth_provider="http", auth_introspect_url="https://x/me")
    resolver = IdentityResolver(settings, client=_NeverCalledClient())
    # ``resolve`` is the public entry; a non-ASCII token must simply fail.
    assert resolver.resolve("tökén-ñ") is None


def test_gateway_non_ascii_bearer_is_unauthorized():
    """A non-ASCII bearer must fail authorization, not raise.

    ``hmac.compare_digest`` on str raises TypeError for non-ASCII input; before the
    fix this surfaced as HTTP 500 from the gateway (and from decrypt-svc). httpx
    refuses to even *encode* such a header, so the regression is pinned at the
    function boundary with the raw bytes a hostile client puts on the wire.
    """
    from starlette.requests import Request

    from openagent_audit.gateway.app import _authorize

    settings = Settings(gateway_ingest_token="gw-secret", gateway_require_auth=True)

    def request_with(raw_header: bytes) -> Request:
        scope = {
            "type": "http",
            "method": "POST",
            "path": "/v1/traces",
            "headers": [(b"authorization", raw_header)],
            "query_string": b"",
        }
        return Request(scope)

    # sanity: the valid token still authorises
    assert _authorize(settings, request_with(b"Bearer gw-secret")) is True
    # the regression: this used to raise TypeError
    assert _authorize(settings, request_with("Bearer é".encode("utf-8"))) is False
    # x-api-key path goes through the same comparison
    scope = {"type": "http", "method": "POST", "path": "/v1/traces",
             "headers": [(b"x-api-key", "é".encode("utf-8"))], "query_string": b""}
    assert _authorize(settings, Request(scope)) is False


# ---------------------------------------------------------------------------
# 2. masking recursion cap fails closed
# ---------------------------------------------------------------------------


def _nest(depth: int) -> dict:
    """Build an AnyValue nested `depth` levels via arrayValue."""
    value: dict = {"stringValue": "secret"}
    for _ in range(depth):
        value = {"arrayValue": {"values": [value]}}
    return value


def test_masking_depth_cap_drops_content_instead_of_forwarding():
    called = []

    def protect(text: str):
        called.append(text)
        # Real shape: gateway checks `.entities` to decide whether a rewrite happened.
        return ProtectResult(masked_text="X", entities=(object(),))

    # 11 nested arrayValue wrappers -> depth exceeds the cap of 10.
    out = _mask_any_value(_nest(11), key="gen_ai.prompt", protect=protect, prefixes=("gen_ai",))
    # The content was NOT passed to protect (it never reached a stringValue) ...
    assert called == []
    # ... and the returned tree contains no passthrough of the original string.
    assert "secret" not in json.dumps(out)
    # Within the cap, masking still happens as before.
    out_ok = _mask_any_value(_nest(3), key="gen_ai.prompt", protect=protect, prefixes=("gen_ai",))
    assert called == ["secret"]
    assert "secret" not in json.dumps(out_ok)


# ---------------------------------------------------------------------------
# 3. token cache is bounded
# ---------------------------------------------------------------------------


class _Rejecting:
    def get(self, url, headers):
        return httpx.Response(401)


def test_identity_cache_is_bounded():
    settings = Settings(auth_provider="http", auth_introspect_url="https://x/me", auth_cache_seconds=60)
    resolver = IdentityResolver(settings, client=_Rejecting())
    cap = resolver._cache_max
    assert cap >= 1
    # Spam 3x the cap with distinct bogus tokens (each would otherwise insert an entry).
    for i in range(cap * 3):
        assert resolver.resolve(f"bogus-{i}") is None
    assert len(resolver._cache) <= cap, "cache must never exceed its configured bound"


# ---------------------------------------------------------------------------
# 4. admin step-up throttle keyed on the admin account
# ---------------------------------------------------------------------------


def test_admin_throttle_key_is_the_admin_account():
    """Both the JSON and the form step-up endpoints must throttle on the admin username.

    We assert on the source rather than spinning the whole app: the key is built
    inline, and a test that drives the endpoint would need a full container.
    """
    import inspect

    from openagent_audit.services import audit_api

    src = inspect.getsource(audit_api)
    assert 'akey = f"admin:{settings.admin_username}"' in src
    assert 'akey = f"admin:{session.principal.username}"' not in src, (
        "failure throttle must not be keyed on the session user (N accounts = N guess budgets)"
    )


# ---------------------------------------------------------------------------
# 5. retention still audits when archive raises
# ---------------------------------------------------------------------------


def test_retention_writes_audit_entry_when_archive_raises():
    from datetime import datetime, timezone

    from openagent_audit.services.retention import RetentionJob

    appended: list[dict] = []

    class Audit:
        def append(self, **kw):
            appended.append(kw)

    class Db:
        # trace/vault phases succeed with nothing to do ...
        def delete_older_than(self, cutoff):
            return 0

        def expired_entity_ids(self, cutoff):
            return []

        # ... but the archive phase (max_audit_seq) blows up.
        def max_audit_seq(self):
            raise RuntimeError("db down")

    class Store:
        pass

    job = RetentionJob(
        trace_store=None,
        db=Db(),
        audit=Audit(),
        object_store=Store(),
        clock=lambda: datetime(2026, 12, 29, tzinfo=timezone.utc),
    )

    summary = job.run()

    assert summary["status"] == "partial"
    assert summary["incomplete"]["archive_backlog"] is None
    assert any(f["side"] == "archive" for f in summary["incomplete"]["failures"])
    assert [e["action"] for e in appended] == ["RETENTION_RUN"], (
        "a failed archive previously raised past the audit append - this is the regression"
    )
