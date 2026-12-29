"""Retention & archiving (proposal §10 step 8, §11 读取侧配套).

- Deletes expired traces (via the trace store / Langfuse API) and the matching
  ciphertext rows so nothing remains restorable after its retention window.
- Copies audit-log entries older than the archive threshold into a
  **dedicated Object-Lock bucket** (write-once storage) and records a
  resumable watermark; the append-only table itself is never trimmed here.
- Every run is logged into the audit log, including partial failures.

Three reports drove the shape of this module:

1. *Partial cleanup*: a run deleted the first page of traces (50) and left 75
   expired ones behind while still reporting success, and deleted every vault
   row in the same pass — so the two stores disagreed about what still existed.
2. *Wrong archive target*: objects went to ``agent-media/audit-archive/...``
   instead of the dedicated ``audit-archive`` bucket, so bucket-level Object
   Lock never applied to them.
3. *Watermark skipping*: when ``seq`` and event time were not monotonic, a
   high-``seq`` entry that expired first advanced the watermark past lower
   ``seq`` entries that expired later — those were then never archived.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta
from typing import Protocol

from openagent_audit.vault.models import AuditEntry, _audit_entry_row

_WATERMARK_KEY = "_watermark.json"
# Archive bookkeeping: (cutoff of the last completed run, max seq before reading entries).
# An entry is already archived iff ts < cutoff and seq <= max_seq — every
# run archives *all* entries that are due, a later insert always gets a
# higher seq, and a backdated insert is covered by the seq half. Replacing
# the former per-seq set keeps both the stored state and the due query
# bounded (issue #29: the set grew with the whole audit history).
_ARCHIVE_STATE_KEY = "_archive_state.json"
# Legacy set of seq values already archived, written by older versions.
# Consumed once for migration, then deleted.
_ARCHIVED_SEQS_KEY = "_archived_seqs.json"

# Object-Lock retention applied to every archived batch (compliance window).
DEFAULT_ARCHIVE_RETENTION_DAYS = 3650


class TraceStoreLike(Protocol):
    def expired_trace_ids(self, cutoff: datetime) -> list[str]: ...

    def delete_trace(self, trace_id: str) -> None: ...


class RetentionJob:
    def __init__(
        self,
        *,
        trace_store: TraceStoreLike | None,
        db,                     # audit-domain database
        audit,                  # AuditLogService
        object_store=None,      # archive target (dedicated bucket in prod)
        trace_retention_days: int = 90,
        audit_archive_after_days: int = 30,
        clock=None,
        archive_retention_days: int = DEFAULT_ARCHIVE_RETENTION_DAYS,
    ) -> None:
        self._traces = trace_store
        self._db = db
        self._audit = audit
        self._store = object_store
        self._trace_days = trace_retention_days
        self._archive_days = audit_archive_after_days
        self._clock = clock  # returns tz-aware datetime
        self._archive_retention_days = archive_retention_days

    def _now(self):
        if self._clock is not None:
            return self._clock()
        from openagent_audit.services.audit_log_service import utcnow

        return utcnow()

    def run(self) -> dict:
        now = self._now()
        trace_cutoff = now - timedelta(days=self._trace_days)

        failures: list[dict] = []
        traces_deleted = vault_rows = 0
        if self._traces is not None:
            try:
                expired = self._traces.expired_trace_ids(trace_cutoff)
            except Exception:
                expired = []
                failures.append({"side": "trace", "operation": "list"})
            for trace_id in expired:
                # Keep the trace discoverable until even its late-arriving
                # ciphertext is removed. A retry of the vault delete is harmless.
                try:
                    vault_rows += self._db.delete_for_traces([trace_id])
                except Exception:
                    failures.append({"side": "vault", "trace_id": trace_id})
                    continue
                try:
                    self._traces.delete_trace(trace_id)
                    traces_deleted += 1
                except Exception:
                    failures.append({"side": "trace", "trace_id": trace_id})

        # Sweep orphaned ciphertext as well. On a batch failure, isolate
        # individual failures and continue deleting the remaining expired rows.
        try:
            vault_rows += self._db.delete_older_than(trace_cutoff)
        except Exception:
            try:
                orphan_ids = self._db.expired_entity_ids(trace_cutoff)
            except Exception:
                orphan_ids = []
                failures.append({"side": "vault", "operation": "list"})
            for entity_id in orphan_ids:
                try:
                    vault_rows += self._db.delete_expired_entity(entity_id, trace_cutoff)
                except Exception:
                    failures.append({"side": "vault", "entity_id": entity_id})

        archive_backlog: int | None = 0
        if self._store is not None:
            try:
                archived = self._archive(now)
            except Exception as exc:
                # Previously this raised past the RETENTION_RUN audit append, so a
                # failed archive left no audit trace at all. Record it as partial
                # with an unknown backlog and keep going.
                archived = 0
                archive_backlog = None
                failures.append(
                    {"side": "archive", "operation": "archive", "error": type(exc).__name__}
                )
        else:
            archived = 0

        summary = {
            "traces_deleted": traces_deleted,
            "vault_rows_deleted": vault_rows,
            "audit_entries_archived": archived,
            # Explicit status so alerting can distinguish "nothing to do" from
            # "we could not finish" — previously both looked like success.
            "status": "partial" if failures else "ok",
            "incomplete": {
                "trace_deletion": any(f["side"] == "trace" for f in failures),
                "vault_deletion": any(f["side"] == "vault" for f in failures),
                "failures": failures,
                # None = archive raised, backlog unknown (see the archive failure above).
                "archive_backlog": archive_backlog,
            },
        }
        self._audit.append(
            actor="retention-job", role="service", action="RETENTION_RUN",
            object_type="retention", object_id=now.date().isoformat(),
            detail=summary,
        )
        return summary

    def _archive(self, now: datetime) -> int:
        """Archive every due entry, then advance the bounded archive state.

        The cutoff handles entries that age into the window. The sequence
        bound catches later inserts with backdated timestamps. Capture it
        before reading rows so an append during upload cannot be skipped.
        """
        archive_cutoff = now - timedelta(days=self._archive_days)
        upper_seq = self._db.max_audit_seq()
        state = self._read_archive_state()
        if state is not None:
            since, previous_seq = state
            due = self._db.list_audit_pending_archive(archive_cutoff, since, previous_seq)
        else:
            # No state yet: either a fresh deployment, or one migrating from
            # the legacy archived-seq set. Entries the legacy set already
            # archived are excluded; everything else due is archived now, so
            # the state written below subsumes the set and it is deleted.
            legacy = self._read_archived_seqs()
            all_old = self._db.list_audit_older_than(archive_cutoff)
            due = [e for e in all_old if e.seq not in legacy]

        # An insert between the two reads belongs to the next run.
        due = [entry for entry in due if entry.seq <= upper_seq]
        if due:
            self._write_manifest(now, due)
        self._commit_archive_state(archive_cutoff, upper_seq)
        return len(due)

    def _write_manifest(self, now: datetime, due: list[AuditEntry]) -> None:
        due.sort(key=lambda e: e.seq)
        lines = "\n".join(
            json.dumps(
                # Same fields and order as the archive row; only the timestamp
                # is rendered as ISO text in the manifest.
                {**_audit_entry_row(e), "ts": e.ts.isoformat()},
                ensure_ascii=False,
            )
            for e in due
        )
        key = f"{now:%Y/%m/%d}/{now:%H%M%S}-{uuid.uuid4().hex[:8]}.jsonl"

        self._store.put(
            key,
            lines.encode("utf-8"),
            retention_days=self._archive_retention_days,
        )

        # Advance to the highest archived seq for observability only.
        self._write_watermark(due[-1].seq)

    def _write_json(self, key: str, payload) -> None:
        """Store ``payload`` as a UTF-8 JSON object under ``key``."""
        self._store.put(key, json.dumps(payload).encode("utf-8"))

    def _read_json(self, key: str):
        """Load the UTF-8 JSON object stored under ``key``."""
        return json.loads(self._store.get(key).decode("utf-8"))

    def _commit_archive_state(self, archive_cutoff: datetime, upper_seq: int) -> None:
        """Record the completed run; only called after the manifest write
        succeeded, so a failure here at worst re-archives the same entries
        on the retry (the archive target is write-once)."""
        self._write_json(
            _ARCHIVE_STATE_KEY,
            {"cutoff": archive_cutoff.isoformat(), "max_seq": upper_seq},
        )
        # Legacy per-seq set is subsumed by the state now.
        try:
            self._store.delete(_ARCHIVED_SEQS_KEY)
        except Exception:
            pass

    def _read_archive_state(self) -> tuple[datetime, int] | None:
        try:
            payload = self._read_json(_ARCHIVE_STATE_KEY)
            return datetime.fromisoformat(payload["cutoff"]), int(payload["max_seq"])
        except Exception:
            return None

    def _write_watermark(self, last_seq: int) -> None:
        self._write_json(_WATERMARK_KEY, {"last_seq": last_seq})

    def _read_archived_seqs(self) -> set[int]:
        """Legacy set of seq values already archived (migration source)."""
        try:
            payload = self._read_json(_ARCHIVED_SEQS_KEY)
            return {int(seq) for seq in payload.get("seqs", [])}
        except Exception:
            return set()


def main() -> None:
    """CLI entry point: ``python -m openagent_audit.services.retention``.

    Runs one retention pass from environment settings; schedule it with cron
    or a k8s CronJob (proposal §10 step 8: 定时任务按期删除过期 trace 与密文表
    对应行、归档审计日志)."""
    from openagent_audit.bootstrap import build_retention_job
    from openagent_audit.config import Settings

    job = build_retention_job(Settings.from_env())
    print(json.dumps(job.run(), ensure_ascii=False))


if __name__ == "__main__":  # pragma: no cover
    main()
