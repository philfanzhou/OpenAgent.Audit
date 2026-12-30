"""Masking Gateway: OTLP ingest -> mask/seal -> forward, fail-closed semantics."""

from __future__ import annotations

import copy
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from openagent_audit.config import Settings, UserEntry
from openagent_audit.gateway.app import GatewayDeps, create_gateway_app
from openagent_audit.pii.masking import MaskingPipeline, VaultWriter

PASSPHRASE = b"unit-test-passphrase"


def _otlp_payload() -> dict:
    return {
        "resourceSpans": [
            {
                "resource": {"attributes": []},
                "scopeSpans": [
                    {
                        "scope": {"name": "openagent-engine"},
                        "spans": [
                            {
                                "traceId": "a" * 32,
                                "spanId": "1" * 16,
                                "name": "llm.call",
                                "attributes": [
                                    {"key": "openagent.conversation_id",
                                     "value": {"stringValue": "conv-1001"}},
                                    {"key": "openagent.user_id",
                                     "value": {"stringValue": "usr_20077120"}},
                                    {"key": "agent.id",
                                     "value": {"stringValue": "cs-bot"}},
                                    {"key": "gen_ai.prompt.0.content",
                                     "value": {"stringValue": "帮我联系张伟，电话 13812345678"}},
                                    {"key": "gen_ai.completion.1.content",
                                     "value": {"stringValue": "已联系 zhangwei@example.com"}},
                                    {"key": "http.method", "value": {"stringValue": "POST"}},
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }


@pytest.fixture()
def gateway(tmp_path, keypair, monkeypatch):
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
        local_private_key_passphrase=PASSPHRASE.decode(),
    )

    db_path = tmp_path / "audit.db"
    forwarded: list[dict] = []

    def forwarder(payload: bytes) -> None:
        forwarded.append(json.loads(payload))

    deps = build_test_deps(settings, forwarder)
    return {
        "settings": settings,
        "client": TestClient(create_gateway_app(deps)),
        "db_path": db_path,
        "forwarded": forwarded,
        "deps": deps,
    }


def build_test_deps(settings: Settings, forwarder) -> GatewayDeps:
    from openagent_audit.bootstrap import build_db, build_write_cipher

    db = build_db(settings)
    pipeline = MaskingPipeline(
        cipher=build_write_cipher(settings), vault_writer=VaultWriter(db)
    )
    return GatewayDeps(settings=settings, pipeline=pipeline, forwarder=forwarder)


@pytest.mark.parametrize("lost_ack", [False, True])
def test_retry_after_restart_reuses_original_entities_and_accepts_new_span(gateway, lost_ack):
    observed = {}
    seen = []
    def receive(data):
        for span in json.loads(data)["resourceSpans"][0]["scopeSpans"][0]["spans"]:
            key = (span["traceId"], span["spanId"])
            if key in observed:
                assert observed[key] == span
            observed[key] = span
            seen.append(key)

    def interrupted(data):
        if lost_ack:
            receive(data)
        raise OSError("no acknowledgement")

    gateway["deps"].forwarder = interrupted
    headers = {"Authorization": "Bearer gw-secret"}
    payload = _otlp_payload()
    assert gateway["client"].post("/v1/traces", json=payload, headers=headers).status_code == 502
    def rows():
        with sqlite3.connect(gateway["db_path"]) as db:
            return set(db.execute("SELECT entity_id, ciphertext, trace_id FROM entity_ciphertext"))
    original = rows()
    assert len(original) == 3
    restarted = TestClient(create_gateway_app(build_test_deps(gateway["settings"], receive)))
    assert restarted.post("/v1/traces", json=payload, headers=headers).status_code == 200
    assert rows() == original
    spans = payload["resourceSpans"][0]["scopeSpans"][0]["spans"]
    spans.insert(0, {**copy.deepcopy(spans[0]), "traceId": "b" * 32, "spanId": "2" * 16})
    assert restarted.post("/v1/traces", json=payload, headers=headers).status_code == 200
    assert len(observed) == 2
    assert len(rows() - original) == 3
    for entity_id, _, trace_id in rows():
        matching = [json.dumps(span) for (trace, _), span in observed.items() if trace == trace_id]
        assert len(matching) == 1 and entity_id in matching[0]
    assert seen.count(("a" * 32, "1" * 16)) == (3 if lost_ack else 2)


def test_ingest_requires_bearer_token(gateway):
    r = gateway["client"].post("/v1/traces", json=_otlp_payload())
    assert r.status_code == 401
    r = gateway["client"].post("/v1/traces", json=_otlp_payload(),
                               headers={"Authorization": "Bearer wrong"})
    assert r.status_code == 401


def test_mask_seal_forward(gateway):
    r = gateway["client"].post("/v1/traces", json=_otlp_payload(),
                               headers={"Authorization": "Bearer gw-secret"})
    assert r.status_code == 200

    # forwarded payload is fully masked and identifier-tagged
    assert len(gateway["forwarded"]) == 1
    spans = (gateway["forwarded"][0]["resourceSpans"][0]["scopeSpans"][0]["spans"])
    span = spans[0]
    serialized = json.dumps(span, ensure_ascii=False)
    assert "13812345678" not in serialized
    assert "zhangwei@example.com" not in serialized
    assert "138****5678" in serialized
    keys = {a["key"]: a.get("value", {}).get("stringValue") for a in span["attributes"]}
    assert keys["langfuse.session.id"] == "conv-1001"
    assert keys["langfuse.user.id"] == "usr_20077120"
    assert keys["langfuse.tag.agent"] == "agent:cs-bot"
    # non-content attribute untouched
    assert keys["http.method"] == "POST"

    # ciphertext sealed into the audit-domain vault with trace ownership
    import sqlite3

    conn = sqlite3.connect(gateway["db_path"])
    try:
        rows = conn.execute(
            "SELECT entity_id, trace_id, session_id FROM entity_ciphertext"
        ).fetchall()
    finally:
        conn.close()
    assert rows and all(row[1] == "a" * 32 and row[2] == "conv-1001" for row in rows)

    snap = gateway["deps"].counters.snapshot()
    assert snap["forwarded_batches"] == 1 and snap["spans_masked"] == 1


def test_child_span_inherits_identity_from_parent(gateway):
    """Instrumentation-created child spans carry no identity of their own.

    The outbound HttpClient span for a tool call (`POST /runtime-tools/`) is parented under
    the engine's turn span but has no conversation attribute; without inheritance it reached
    Langfuse without a session and the console could not show tool calls under the
    conversation ("original text but no process"). The gateway must resolve identity up the
    parent chain. A child that appears *before* its parent in the payload must also work.
    """
    parent = {
        "traceId": "b" * 32, "spanId": "a" * 16, "name": "OpenAgent.ConversationTurn",
        "attributes": [
            {"key": "openagent.conversation_id", "value": {"stringValue": "conv-inherit"}},
            {"key": "openagent.user_id", "value": {"stringValue": "usr-child"}},
            {"key": "agent.id", "value": {"stringValue": "ry-solve"}},
        ],
    }
    child = {
        "traceId": "b" * 32, "spanId": "c" * 16, "parentSpanId": "a" * 16,
        "name": "POST /runtime-tools/", "attributes": [
            {"key": "http.method", "value": {"stringValue": "POST"}},
        ],
    }
    grandchild = {
        "traceId": "b" * 32, "spanId": "d" * 16, "parentSpanId": "c" * 16,
        "name": "OpenAgent.RuntimeTool.Invoke", "attributes": [],
    }
    payload = {"resourceSpans": [{"resource": {"attributes": []}, "scopeSpans": [
        {"scope": {"name": "openagent-engine"}, "spans": [grandchild, child, parent]}  # children first
    ]}]}
    r = gateway["client"].post("/v1/traces", json=payload, headers={"Authorization": "Bearer gw-secret"})
    assert r.status_code == 200

    spans = gateway["forwarded"][0]["resourceSpans"][0]["scopeSpans"][0]["spans"]
    by_id = {s["spanId"]: s for s in spans}
    for span_id in ("c" * 16, "d" * 16):
        keys = {a["key"]: a.get("value", {}).get("stringValue") for a in by_id[span_id]["attributes"]}
        assert keys["langfuse.session.id"] == "conv-inherit", span_id
        assert keys["langfuse.user.id"] == "usr-child", span_id
        assert keys["langfuse.tag.agent"] == "agent:ry-solve", span_id


def test_child_span_with_unrelated_parent_does_not_invent_identity(gateway):
    """A child whose parent is not in the batch (exported separately) must not guess."""
    orphan = {
        "traceId": "e" * 32, "spanId": "f" * 16, "parentSpanId": "9" * 16,
        "name": "POST /runtime-tools/", "attributes": [],
    }
    payload = {"resourceSpans": [{"resource": {"attributes": []}, "scopeSpans": [
        {"scope": {"name": "openagent-engine"}, "spans": [orphan]}]}]}
    r = gateway["client"].post("/v1/traces", json=payload, headers={"Authorization": "Bearer gw-secret"})
    assert r.status_code == 200
    span = gateway["forwarded"][0]["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    keys = {a["key"] for a in span["attributes"]}
    assert "langfuse.session.id" not in keys


def test_fail_closed_on_vault_failure(tmp_path, keypair):
    """Masking/vault failure -> batch dropped, nothing forwarded, 500."""
    class FailingVault:
        def insert_entities(self, rows):
            raise RuntimeError("db down")

    public_pem, _ = keypair
    key_dir = tmp_path / "keys"
    key_dir.mkdir(exist_ok=True)
    (key_dir / "audit_public_key.pem").write_bytes(public_pem)
    settings = Settings(
        public_key_path=str(key_dir / "audit_public_key.pem"),
        gateway_ingest_token="gw",
    )
    forwarded: list[dict] = []
    from openagent_audit.bootstrap import build_write_cipher

    deps = GatewayDeps(
        settings=settings,
        pipeline=MaskingPipeline(
            cipher=build_write_cipher(settings),
            vault_writer=VaultWriter(FailingVault(), attempts=1),
        ),
        forwarder=lambda payload: forwarded.append(payload),
    )
    client = TestClient(create_gateway_app(deps))
    r = client.post("/v1/traces", json=_otlp_payload(),
                    headers={"Authorization": "Bearer gw"})
    assert r.status_code == 500
    assert forwarded == []
    assert deps.counters.snapshot()["batches_dropped"] == 1
    assert deps.drop_monitor.has_drops()


def test_forward_failure_counted_not_leaked(tmp_path, keypair):
    """Forward failure after successful masking -> 502, masked data dropped,
    counter incremented (observability loss, never a plaintext leak)."""
    public_pem, _ = keypair
    key_dir = tmp_path / "keys"
    key_dir.mkdir(exist_ok=True)
    (key_dir / "audit_public_key.pem").write_bytes(public_pem)
    settings = Settings(
        audit_db_url=f"sqlite:///{(tmp_path / 'audit.db')}",
        public_key_path=str(key_dir / "audit_public_key.pem"),
        gateway_ingest_token="gw",
        local_private_key_passphrase=PASSPHRASE.decode(),
    )

    def failing_forwarder(payload: bytes) -> None:
        raise RuntimeError("langfuse down")

    deps = build_test_deps(settings, failing_forwarder)
    client = TestClient(create_gateway_app(deps))
    r = client.post("/v1/traces", json=_otlp_payload(),
                    headers={"Authorization": "Bearer gw"})
    assert r.status_code == 502
    snap = deps.counters.snapshot()
    assert snap["forward_failures"] == 1 and snap["forwarded_batches"] == 0
    # the vault still holds the sealed entities (restorable), nothing forwarded
    assert snap["batches_dropped"] == 0


def test_metrics_endpoint(gateway):
    gateway["client"].post("/v1/traces", json=_otlp_payload(),
                           headers={"Authorization": "Bearer gw-secret"})
    m = gateway["client"].get("/internal/metrics").json()
    assert m["gateway"]["batches_received"] == 1
    assert m["gateway"]["forwarded_batches"] == 1
