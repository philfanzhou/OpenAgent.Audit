"""SQLite audit log and ciphertext vault for development and tests.

Production uses postgres_store with grants defined in deploy/10_audit_schema.sql.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable, Mapping, Sequence
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from openagent_audit.vault.hashchain import GENESIS_HASH, canonical_entry, entry_hash
from openagent_audit.vault.models import AuditEntry, EntityCiphertextRow


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None

# Seconds to wait for a SQLite lock before raising "database is locked".
_SQLITE_TIMEOUT_SECONDS = 30


class SQLiteAuditDatabase:
    """Store ciphertext, replay keys and audit events in a single SQLite database."""

    def __init__(self, path: str | Path, *, now=None) -> None:
        self._memory = str(path) == ":memory:"
        if not self._memory:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._path = ":memory:" if self._memory else str(path)
        self._now = now or _utcnow
        self._lock = threading.RLock()
        self._mem_conn: sqlite3.Connection | None = None
        if self._memory:
            self._mem_conn = sqlite3.connect(self._path, timeout=_SQLITE_TIMEOUT_SECONDS, check_same_thread=False)
            self._mem_conn.row_factory = sqlite3.Row
            self._mem_conn.execute("PRAGMA foreign_keys = ON")
        self.init_schema()

    # -- plumbing ----------------------------------------------------------
    @contextmanager
    def _connect(self):
        if self._mem_conn is not None:
            # All callers share this connection, including readers.
            with self._lock, self._mem_conn:
                yield self._mem_conn
            return
        with closing(sqlite3.connect(self._path, timeout=_SQLITE_TIMEOUT_SECONDS)) as conn, conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            yield conn

    def init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS entity_ciphertext (
                    entity_id   TEXT PRIMARY KEY,
                    entity_type TEXT NOT NULL,
                    ciphertext  TEXT NOT NULL,
                    trace_id    TEXT,
                    session_id  TEXT,
                    created_at  TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ix_entity_session ON entity_ciphertext(session_id);
                CREATE INDEX IF NOT EXISTS ix_entity_trace ON entity_ciphertext(trace_id);
                CREATE INDEX IF NOT EXISTS ix_entity_created ON entity_ciphertext(created_at);

                CREATE TABLE IF NOT EXISTS otlp_entity_replay (
                    replay_key TEXT PRIMARY KEY,
                    entity_id TEXT NOT NULL REFERENCES entity_ciphertext(entity_id)
                        ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
                );
                CREATE INDEX IF NOT EXISTS ix_otlp_replay_entity ON otlp_entity_replay(entity_id);

                CREATE TABLE IF NOT EXISTS audit_log (
                    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts          TEXT NOT NULL,
                    actor       TEXT NOT NULL,
                    role        TEXT NOT NULL,
                    action      TEXT NOT NULL,
                    object_type TEXT,
                    object_id   TEXT,
                    detail      TEXT NOT NULL,
                    prev_hash   TEXT NOT NULL,
                    entry_hash  TEXT NOT NULL
                );

                -- Keep existing databases compatible with earlier deployments.
                CREATE TABLE IF NOT EXISTS restore_request (
                    id                TEXT PRIMARY KEY,
                    object_type       TEXT NOT NULL,
                    object_id         TEXT NOT NULL,
                    reason            TEXT NOT NULL,
                    requested_by      TEXT NOT NULL,
                    trace_id          TEXT,
                    session_id        TEXT,
                    status            TEXT NOT NULL,
                    approver          TEXT,
                    decision_comment  TEXT,
                    created_at        TEXT NOT NULL,
                    decided_at        TEXT,
                    reveal_expires_at TEXT
                );
                """
            )

    # -- ciphertext vault ---------------------------------------------------
    def insert_entities(self, rows: Sequence[Mapping[str, object]]) -> dict[str, str]:
        now = _iso(self._now())
        replayed = {}
        with self._lock, self._connect() as conn:
            fresh = []
            # Acquire unique replay keys in a consistent order across overlapping exports.
            for row in sorted(rows, key=lambda r: r.get("replay_key") or ""):
                key = row.get("replay_key")
                if key:
                    inserted = conn.execute(
                        "INSERT INTO otlp_entity_replay (replay_key, entity_id) VALUES (?, ?) "
                        "ON CONFLICT (replay_key) DO NOTHING", (key, row["entity_id"]),
                    )
                    if not inserted.rowcount:
                        existing = conn.execute(
                            "SELECT entity_id FROM otlp_entity_replay WHERE replay_key = ?", (key,)
                        ).fetchone()
                        replayed[row["entity_id"]] = existing[0]
                        continue
                fresh.append(row)
            conn.executemany(
                "INSERT INTO entity_ciphertext "
                "(entity_id, entity_type, ciphertext, trace_id, session_id, created_at) "
                "VALUES (:entity_id, :entity_type, :ciphertext, :trace_id, :session_id, :created_at)",
                [
                    {
                        "entity_id": r["entity_id"],
                        "entity_type": r["entity_type"],
                        "ciphertext": r["ciphertext"],
                        "trace_id": r.get("trace_id"),
                        "session_id": r.get("session_id"),
                        "created_at": now,
                    }
                    for r in fresh
                ],
            )
        return replayed

    def get_entity(self, entity_id: str) -> EntityCiphertextRow | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM entity_ciphertext WHERE entity_id = ?", (entity_id,)
            ).fetchone()
        return self._entity_row(row)

    @staticmethod
    def _entity_row(row: sqlite3.Row | None) -> EntityCiphertextRow | None:
        if row is None:
            return None
        return EntityCiphertextRow(
            entity_id=row["entity_id"],
            entity_type=row["entity_type"],
            ciphertext=row["ciphertext"],
            trace_id=row["trace_id"],
            session_id=row["session_id"],
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    def delete_for_traces(self, trace_ids: Iterable[str]) -> int:
        ids = list(trace_ids)
        if not ids:
            return 0
        with self._lock, self._connect() as conn:
            marks = ",".join("?" for _ in ids)
            cur = conn.execute(
                f"DELETE FROM entity_ciphertext WHERE trace_id IN ({marks})", ids
            )
            return cur.rowcount

    def expired_entity_ids(self, cutoff: datetime) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT entity_id FROM entity_ciphertext WHERE created_at < ?", (cutoff.isoformat(),))
            return [row[0] for row in rows]

    def delete_expired_entity(self, entity_id: str, cutoff: datetime) -> int:
        with self._lock, self._connect() as conn:
            return conn.execute(
                "DELETE FROM entity_ciphertext WHERE entity_id = ? AND created_at < ?",
                (entity_id, cutoff.isoformat()),
            ).rowcount

    def delete_older_than(self, cutoff: datetime) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM entity_ciphertext WHERE created_at < ?", (cutoff.isoformat(),)
            )
            return cur.rowcount

    # -- audit log (append-only + hash chain) --------------------------------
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
        with self._lock, self._connect() as conn:
            # The chain is read-then-write: the in-process lock only guards
            # threads, so another worker process could read the same
            # prev_hash and fork the chain. BEGIN IMMEDIATE takes the write
            # lock before the read, serialising appenders across processes.
            if not conn.in_transaction:
                conn.execute("BEGIN IMMEDIATE")
            last = conn.execute(
                "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = last["entry_hash"] if last else GENESIS_HASH
            canonical = canonical_entry(
                ts=ts, actor=actor, role=role, action=action,
                object_type=object_type, object_id=object_id, detail=detail,
            )
            eh = entry_hash(prev_hash, canonical)
            cur = conn.execute(
                "INSERT INTO audit_log (ts, actor, role, action, object_type, object_id, "
                "detail, prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?,?,?)",
                (ts.isoformat(), actor, role, action, object_type, object_id,
                 json.dumps(detail, ensure_ascii=False), prev_hash, eh),
            )
            seq = cur.lastrowid
        return AuditEntry(
            seq=seq, ts=ts, actor=actor, role=role, action=action,
            object_type=object_type, object_id=object_id, detail=detail,
            prev_hash=prev_hash, entry_hash=eh,
        )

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
        """Paged audit read.

        ``from_ts``/``to_ts`` filter on the stored UTC timestamp (inclusive
        start, exclusive end), ``role`` and ``action`` filter on exact values,
        and ``q`` is a substring search across actor/action/object/role.
        """
        where, params = self._audit_filters(
            q=q, from_ts=from_ts, to_ts=to_ts, role=role, action=action, before_seq=before_seq
        )
        query = "SELECT * FROM audit_log"
        if where:
            query += " WHERE " + " AND ".join(where)
        query += " ORDER BY seq DESC LIMIT ? OFFSET ?"
        params += [limit, offset]
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._audit_row(r) for r in rows]

    def _audit_filters(
        self,
        *,
        q: str | None = None,
        from_ts: datetime | None = None,
        to_ts: datetime | None = None,
        role: str | None = None,
        action: str | None = None,
        before_seq: int | None = None,
    ) -> tuple[list[str], list[object]]:
        clauses: list[str] = []
        params: list[object] = []
        if before_seq is not None:
            clauses.append("seq < ?")
            params.append(before_seq)
        if from_ts is not None:
            clauses.append("ts >= ?")
            params.append(_iso(from_ts))
        if to_ts is not None:
            clauses.append("ts < ?")
            params.append(_iso(to_ts))
        if role:
            clauses.append("role = ?")
            params.append(role)
        if action:
            clauses.append("action LIKE ?")
            params.append(f"%{action}%")
        if q:
            clauses.append(
                "(actor LIKE ? OR action LIKE ? OR object_type LIKE ? OR object_id LIKE ? OR role LIKE ?)"
            )
            like = f"%{q}%"
            params += [like, like, like, like, like]
        return clauses, params

    def iter_audit(self) -> list[AuditEntry]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_log ORDER BY seq ASC").fetchall()
        return [self._audit_row(r) for r in rows]

    def count_entities(self, q: str | None = None) -> int:
        """Count ciphertext rows; ``q`` mirrors the Postgres twin's filter.

        audit-api always calls this without ``q`` (its role holds no SELECT on
        the vault), but keeping the two implementations signature-compatible
        stops a caller from silently breaking under one backend only.
        """
        query = "SELECT COUNT(*) FROM entity_ciphertext"
        params: list[object] = []
        if q:
            query += (
                " WHERE entity_id LIKE ? OR entity_type LIKE ?"
                " OR trace_id LIKE ? OR session_id LIKE ?"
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
        """Count entries matching the same filters as ``list_audit``.

        The count must use identical filters, otherwise pagination reports a
        total that does not match the pages it is paging through.
        """
        where, params = self._audit_filters(
            q=q, from_ts=from_ts, to_ts=to_ts, role=role, action=action
        )
        query = "SELECT COUNT(*) FROM audit_log"
        if where:
            query += " WHERE " + " AND ".join(where)
        with self._connect() as conn:
            (n,) = conn.execute(query, params).fetchone()
        return int(n)

    def list_audit_older_than(self, cutoff: datetime) -> list[AuditEntry]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE ts < ? ORDER BY seq ASC", (cutoff.isoformat(),)
            ).fetchall()
        return [self._audit_row(r) for r in rows]

    def list_audit_pending_archive(
        self, run_cutoff: datetime, since: datetime, max_seq: int
    ) -> list[AuditEntry]:
        """Entries still to archive, for the retention job.

        An entry is due when it is older than *run_cutoff* and not already
        covered by the last completed archive run: either its ``ts`` is at or
        after the state cutoff *since* (so it was not yet due back then), or
        it was appended afterwards with a higher ``seq`` (backdated insert).
        The window stays bounded instead of rescanning the whole history.
        """
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE ts < ? AND (ts >= ? OR seq > ?) "
                "ORDER BY seq ASC",
                (run_cutoff.isoformat(), since.isoformat(), max_seq),
            ).fetchall()
        return [self._audit_row(r) for r in rows]

    def max_audit_seq(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM audit_log").fetchone()
        return int(row[0])

    @staticmethod
    def _audit_row(row: sqlite3.Row) -> AuditEntry:
        return AuditEntry(
            seq=row["seq"],
            ts=datetime.fromisoformat(row["ts"]),
            actor=row["actor"],
            role=row["role"],
            action=row["action"],
            object_type=row["object_type"],
            object_id=row["object_id"],
            detail=json.loads(row["detail"]),
            prev_hash=row["prev_hash"],
            entry_hash=row["entry_hash"],
        )


class FrozenClock:
    """Test helper: a clock that only moves when you advance it."""

    def __init__(self, start: datetime | None = None) -> None:
        self._now = start or _utcnow()

    def __call__(self) -> datetime:
        return self._now

    def advance(self, **kwargs) -> None:
        self._now = self._now + timedelta(**kwargs)
