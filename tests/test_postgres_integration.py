"""Integration test against a real Postgres (proposal §01 audit lane).

Use the disposable Postgres setup in README.md. The fixture truncates test tables.
Skipped automatically when the database is unreachable. Verifies:
- PostgresAuditDatabase parity with the SQLite implementation
- the deployment privilege split from deploy/10_audit_schema.sql
  (agent INSERT-only, audit-api no ciphertext read, decrypt-svc sole reader)
"""

from __future__ import annotations

import os

import pytest

PG_DSN = os.environ.get(
    "AUDIT_TEST_PG_DSN",
    "postgresql://audit_owner:testpw@localhost:15432/openagent_audit",
)


def _postgres_available() -> bool:
    try:
        import psycopg

        with psycopg.connect(PG_DSN, connect_timeout=3):
            return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _postgres_available(), reason="postgres test container not reachable on :15432"
)


@pytest.fixture()
def pg_db():
    from openagent_audit.vault.postgres_store import PostgresAuditDatabase

    db = PostgresAuditDatabase(PG_DSN)
    # PostgreSQL requires the referencing replay table in the same TRUNCATE.
    with db._connect() as conn:
        conn.execute("TRUNCATE otlp_entity_replay, entity_ciphertext, audit_log, restore_request")
    return db


def _role_dsn(role: str, password: str) -> str:
    return f"postgresql://{role}:{password}@localhost:15432/openagent_audit"


def test_vault_and_audit_flow(pg_db):
    from openagent_audit.vault.hashchain import verify_chain

    pg_db.insert_entities([
        {"entity_id": "e" * 16, "entity_type": "PHONE_NUMBER", "ciphertext": "CT",
         "trace_id": "t1", "session_id": "s1"},
    ])
    assert pg_db.get_entity("e" * 16).ciphertext == "CT"

    from datetime import datetime, timezone

    e1 = pg_db.append_audit(ts=datetime.now(timezone.utc), actor="bob", role="compliance_lead",
                            action="RESTORE_REQUESTED", object_type="entity", object_id="e" * 16,
                            detail={"request_id": "r1"})
    e2 = pg_db.append_audit(ts=datetime.now(timezone.utc), actor="carol", role="compliance_lead",
                            action="RESTORE_APPROVED", object_type="entity", object_id="e" * 16,
                            detail={"request_id": "r1"})
    assert e2.prev_hash == e1.entry_hash
    filters = dict(q="compliance", role="compliance_lead", action="RESTORE", from_ts=e1.ts)
    assert pg_db.count_audit_entries(**filters) == 2
    assert pg_db.list_audit(limit=1, offset=1, **filters) == [e1]
    assert pg_db.list_audit(before_seq=e2.seq, **filters) == [e1]
    rows = [
        {"seq": e.seq, "ts": e.ts, "actor": e.actor, "role": e.role, "action": e.action,
         "object_type": e.object_type, "object_id": e.object_id, "detail": e.detail,
         "prev_hash": e.prev_hash, "entry_hash": e.entry_hash}
        for e in pg_db.iter_audit()
    ]
    ok, bad = verify_chain(rows)
    assert ok and bad is None

    assert pg_db.delete_for_traces(["t1"]) == 1
    assert pg_db.get_entity("e" * 16) is None


def test_schema_check_preserves_legacy_approvals(pg_db):
    with pg_db._connect() as conn:
        conn.execute(
            "INSERT INTO restore_request "
            "(id, object_type, object_id, reason, requested_by, status) "
            "VALUES ('old', 'entity', 'e', 'legacy', 'alice', 'approved')"
        )

    pg_db.init_schema()

    with pg_db._connect() as conn:
        assert conn.execute("SELECT id, status FROM restore_request").fetchall() == [
            ("old", "approved")
        ]


def test_privilege_split(pg_db):
    """The grant matrix from deploy/10_audit_schema.sql, verified live."""
    import psycopg

    # agent_writer: INSERT-only on entity_ciphertext
    with psycopg.connect(_role_dsn("agent_writer", "change-me-agent")) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO entity_ciphertext (entity_id, entity_type, ciphertext) "
                "VALUES (%s, %s, %s)",
                ("a" * 16, "PHONE_NUMBER", "CT-AGENT"),
            )
        conn.commit()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM entity_ciphertext").fetchall()
        conn.rollback()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with conn.cursor() as cur:
                cur.execute("INSERT INTO audit_log (actor, role, action) VALUES ('x','y','z')")
        conn.rollback()

    # audit_api: no ciphertext access whatsoever (structural no-bypass)
    with psycopg.connect(_role_dsn("audit_api", "change-me-api")) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM entity_ciphertext").fetchall()
        conn.rollback()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with conn.cursor() as cur:
                cur.execute("INSERT INTO entity_ciphertext VALUES ('b','T','C')")
        conn.rollback()
        # Existing deployments retain the legacy table grant and allow audit appends.
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO restore_request (id, object_type, object_id, reason, requested_by, status) "
                "VALUES (%s, 'entity', 'e', 'r', 'bob', 'pending')",
                ("c" * 16,),
            )
            cur.execute(
                "INSERT INTO audit_log (actor, role, action, prev_hash, entry_hash) "
                "VALUES ('api','service','BOOT', %s, %s)",
                ("0" * 64, "f" * 64),
            )
        conn.commit()

    # decrypt_svc: the only role that reads ciphertext
    with psycopg.connect(_role_dsn("decrypt_svc", "change-me-decrypt")) as conn:
        with conn.cursor() as cur:
            assert cur.execute("SELECT ciphertext FROM entity_ciphertext LIMIT 1").fetchone() is not None
            cur.execute(
                "INSERT INTO audit_log (actor, role, action, prev_hash, entry_hash) "
                "VALUES ('svc','service','BOOT', %s, %s)",
                ("0" * 64, "e" * 64),
            )
        conn.commit()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with conn.cursor() as cur:
                cur.execute("INSERT INTO entity_ciphertext VALUES ('d','T','C')")
        conn.rollback()
