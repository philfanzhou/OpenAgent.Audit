"""Postgres twin of :class:`openagent_audit.vault.store.SQLiteAuditDatabase`.

Deployment target for the audit domain (``audit-db`` in docker-compose).
Grants in ``deploy/10_audit_schema.sql`` enforce the proposal's privilege
split: the Agent account holds INSERT-only on ``entity_ciphertext``;
audit-api holds no SELECT on ``entity_ciphertext`` at all; decrypt-svc is
the only role that reads ciphertext.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

from openagent_audit.vault.hashchain import GENESIS_HASH, canonical_entry, entry_hash
from openagent_audit.vault.models import AuditEntry, EntityCiphertextRow

# The audit_log columns every read below selects, in the order the rows are
# mapped back into AuditEntry by _audit_entries().
_AUDIT_SELECT = (
    "SELECT seq, ts, actor, role, action, object_type, object_id, detail, "
    "prev_hash, entry_hash FROM audit_log"
)

def _audit_entries(rows) -> list[AuditEntry]:
    """Map audit_log rows (see _AUDIT_SELECT) into audit entries."""
    return [
        AuditEntry(
            seq=r[0], ts=r[1], actor=r[2], role=r[3], action=r[4],
            object_type=r[5], object_id=r[6],
            detail=r[7] if isinstance(r[7], dict) else json.loads(r[7]),
            prev_hash=r[8], entry_hash=r[9],
        )
        for r in rows
    ]


class PostgresAuditDatabase:
    def __init__(self, dsn: str, *, now=None, verify_schema: bool = True) -> None:
        try:
            import psycopg  # noqa: F401
        except ImportError as exc:  # pragma: no cover - depends on extras
            raise RuntimeError(
                "psycopg is not installed; pip install 'openagent-audit[postgres]'"
            ) from exc
        self._dsn = dsn
        # UTC timestamps: the hash chain canonicalises ts.isoformat(), so the
        # value written and the value read back must render identically.
        self._now = now or (lambda: datetime.now(UTC))
        if verify_schema:
            # Schema and grants are created by deploy/10_audit_schema.sql at
            # provisioning time. Application roles have no CREATE privilege,
            # so executing DDL here would fail — and widening those grants to
            # make startup work would defeat the entire privilege split.
            self._verify_schema()

    def _connect(self):
        import psycopg

        conn = psycopg.connect(self._dsn)
        # The hash chain hashes ts.isoformat() of a UTC-aware datetime. If the
        # server's TimeZone is not UTC, psycopg hands back timestamptz values
        # in that zone and verify_chain() would re-hash a different canonical
        # string, reporting the very first entry as tampered.
        conn.execute("SET TimeZone = 'UTC'")
        return conn

    def _verify_schema(self) -> None:
        """Fail fast when the database has not been provisioned.

        A service that starts against an empty database would appear healthy
        while silently dropping every write, so a missing schema is treated as
        a startup error with an actionable message.
        """
        # Provisioning still includes the legacy restore_request table for existing installations.
        required = ("entity_ciphertext", "audit_log", "restore_request", "otlp_entity_replay")
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
            ).fetchall()
        present = {row[0] for row in rows}
        missing = [t for t in required if t not in present]

        if missing:
            raise RuntimeError(
                "audit database schema is missing: "
                + ", ".join(missing)
                + ". Apply deploy/10_audit_schema.sql as the schema owner "
                "(audit_owner) before starting the application services; "
                "application roles intentionally have no DDL privileges."
            )

    def init_schema(self) -> None:
        """No-op: DDL is performed by the provisioning script, not at runtime.

        Retained so callers written against the SQLite twin still work; it
        validates rather than creates.
        """
        self._verify_schema()

    # -- ciphertext vault ---------------------------------------------------
    def insert_entities(self, rows: Sequence[Mapping[str, object]]) -> dict[str, str]:
        replayed = {}
        with self._connect() as conn:
            fresh = []
            # Acquire unique replay keys in a consistent order across overlapping exports.
            for row in sorted(rows, key=lambda r: r.get("replay_key") or ""):
                key = row.get("replay_key")
                if key:
                    inserted = conn.execute(
                        "INSERT INTO otlp_entity_replay (replay_key, entity_id) VALUES (%s, %s) "
                        "ON CONFLICT (replay_key) DO NOTHING", (key, row["entity_id"]),
                    )
                    if not inserted.rowcount:
                        existing = conn.execute(
                            "SELECT entity_id FROM otlp_entity_replay WHERE replay_key = %s", (key,)
                        ).fetchone()
                        replayed[row["entity_id"]] = existing[0]
                        continue
                fresh.append(row)
            with conn.cursor() as cur:
                cur.executemany(
                    "INSERT INTO entity_ciphertext "
                    "(entity_id, entity_type, ciphertext, trace_id, session_id) "
                    "VALUES (%(entity_id)s, %(entity_type)s, %(ciphertext)s, %(trace_id)s, %(session_id)s)",
                    [
                        {
                            "entity_id": r["entity_id"],
                            "entity_type": r["entity_type"],
                            "ciphertext": r["ciphertext"],
                            "trace_id": r.get("trace_id"),
                            "session_id": r.get("session_id"),
                        }
                        for r in fresh
                    ],
                )
        return replayed

    def get_entity(self, entity_id: str) -> EntityCiphertextRow | None:
        with self._connect() as conn:
            cur = conn.execute(
                "SELECT entity_id, entity_type, ciphertext, trace_id, session_id, created_at "
                "FROM entity_ciphertext WHERE entity_id = %s",
                (entity_id,),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return EntityCiphertextRow(
            entity_id=row[0], entity_type=row[1], ciphertext=row[2],
            trace_id=row[3], session_id=row[4], created_at=row[5],
        )

    def delete_for_traces(self, trace_ids) -> int:
        ids = list(trace_ids)
        if not ids:
            return 0
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM entity_ciphertext WHERE trace_id = ANY(%s)", (ids,)
            )
            return cur.rowcount

    def expired_entity_ids(self, cutoff: datetime) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT entity_id FROM entity_ciphertext WHERE created_at < %s", (cutoff,))
            return [row[0] for row in rows]

    def delete_expired_entity(self, entity_id: str, cutoff: datetime) -> int:
        with self._connect() as conn:
            return conn.execute(
                "DELETE FROM entity_ciphertext WHERE entity_id = %s AND created_at < %s",
                (entity_id, cutoff),
            ).rowcount

    def delete_older_than(self, cutoff: datetime) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM entity_ciphertext WHERE created_at < %s", (cutoff,)
            )
            return cur.rowcount

    # -- audit log ------------------------------------------------------------
    def append_audit(
        self,
        *,
        ts: datetime,
        actor: str,
        role: str,
        action: str,
        object_type: str | None = None,
        object_id: str | None = None,
        detail: Mapping[str, object] | None = None,
    ) -> AuditEntry:
        detail = dict(detail or {})
        with self._connect() as conn:
            # Serialize writers so the hash chain is race-free (proposal §08:
            # append-only; deletion/edit must be detectable).
            conn.execute("SELECT pg_advisory_xact_lock(hashtext('openagent_audit_log'))")
            last = conn.execute(
                "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = last[0] if last else GENESIS_HASH
            canonical = canonical_entry(
                ts=ts, actor=actor, role=role, action=action,
                object_type=object_type, object_id=object_id, detail=detail,
            )
            eh = entry_hash(prev_hash, canonical)
            cur = conn.execute(
                "INSERT INTO audit_log (ts, actor, role, action, object_type, object_id, detail, "
                "prev_hash, entry_hash) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING seq",
                (ts, actor, role, action, object_type, object_id,
                 json.dumps(detail, ensure_ascii=False), prev_hash, eh),
            )
            seq = cur.fetchone()[0]
        return AuditEntry(
            seq=seq, ts=ts, actor=actor, role=role, action=action,
            object_type=object_type, object_id=object_id, detail=detail,
            prev_hash=prev_hash, entry_hash=eh,
        )

    def _audit_filters(
        self,
        *,
        q: str | None = None,
        from_ts: datetime | None = None,
        to_ts: datetime | None = None,
        role: str | None = None,
        action: str | None = None,
        before_seq: int | None = None,
    ) -> tuple[str, list[object]]:
        """Build the shared WHERE clause so listing and counting agree."""
        clauses: list[str] = []
        params: list[object] = []
        if before_seq is not None:
            clauses.append("seq < %s")
            params.append(before_seq)
        if from_ts is not None:
            clauses.append("ts >= %s")
            params.append(from_ts)
        if to_ts is not None:
            clauses.append("ts < %s")
            params.append(to_ts)
        if role:
            clauses.append("role = %s")
            params.append(role)
        if action:
            clauses.append("action LIKE %s")
            params.append(f"%{action}%")
        if q:
            clauses.append(
                "(actor LIKE %s OR action LIKE %s OR object_type LIKE %s "
                "OR object_id LIKE %s OR role LIKE %s)"
            )
            like = f"%{q}%"
            params += [like, like, like, like, like]
        return (" WHERE " + " AND ".join(clauses)) if clauses else "", params

    def list_audit(
        self,
        limit: int = 200,
        before_seq: int | None = None,
        q: str | None = None,
        offset: int = 0,
        *,
        from_ts: datetime | None = None,
        to_ts: datetime | None = None,
        role: str | None = None,
        action: str | None = None,
    ) -> list[AuditEntry]:
        where, params = self._audit_filters(
            q=q, from_ts=from_ts, to_ts=to_ts, role=role, action=action, before_seq=before_seq
        )
        query = (
            _AUDIT_SELECT
            + where
            + " ORDER BY seq DESC LIMIT %s OFFSET %s"
        )
        params += [limit, offset]
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return _audit_entries(rows)

    def iter_audit(self) -> list[AuditEntry]:
        with self._connect() as conn:
            rows = conn.execute(
                _AUDIT_SELECT + " ORDER BY seq ASC"
            ).fetchall()
        return _audit_entries(rows)

    def count_entities(self, q: str | None = None) -> int:
        query = "SELECT COUNT(*) FROM entity_ciphertext"
        params: list[object] = []
        if q:
            query += (
                " WHERE entity_id LIKE %s OR entity_type LIKE %s"
                " OR trace_id LIKE %s OR session_id LIKE %s"
            )
            like = f"%{q}%"
            params = [like, like, like, like]
        with self._connect() as conn:
            (n,) = conn.execute(query, params).fetchone()
        return int(n)

    def count_audit_entries(
        self,
        q: str | None = None,
        *,
        from_ts: datetime | None = None,
        to_ts: datetime | None = None,
        role: str | None = None,
        action: str | None = None,
    ) -> int:
        where, params = self._audit_filters(
            q=q, from_ts=from_ts, to_ts=to_ts, role=role, action=action
        )
        query = "SELECT COUNT(*) FROM audit_log" + where
        with self._connect() as conn:
            (n,) = conn.execute(query, params).fetchone()
        return int(n)

    def list_audit_older_than(self, cutoff: datetime) -> list[AuditEntry]:
        with self._connect() as conn:
            rows = conn.execute(
                _AUDIT_SELECT + " WHERE ts < %s ORDER BY seq ASC",
                (cutoff,),
            ).fetchall()
        return _audit_entries(rows)

    def list_audit_pending_archive(
        self, run_cutoff: datetime, since: datetime, max_seq: int
    ) -> list[AuditEntry]:
        """Bounded due-window query mirroring the SQLite store (see there)."""
        with self._connect() as conn:
            rows = conn.execute(
                _AUDIT_SELECT
                + " WHERE ts < %s AND (ts >= %s OR seq > %s) ORDER BY seq ASC",
                (run_cutoff, since, max_seq),
            ).fetchall()
        return _audit_entries(rows)

    def max_audit_seq(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM audit_log").fetchone()
        return int(row[0])
