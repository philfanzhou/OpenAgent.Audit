"""Audit log service: hash-chained append + best-effort Loki copy.

Every browsing, restore, decryption, and retention action lands here first —
the Loki copy exists purely for real-time alerting (e.g. decrypt bursts).
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime

from openagent_audit.alerts.loki import NullLokiClient
from openagent_audit.vault.models import AuditEntry, _audit_entry_row


def utcnow() -> datetime:
    return datetime.now(UTC)


class AuditLogService:
    """Append-only, hash-chained audit log with a best-effort Loki copy.

    The database entry is the system of record; the Loki push only mirrors
    ids and action for real-time alerting and never carries values.
    """

    def __init__(self, db, loki=None) -> None:
        self._db = db
        self._loki = loki if loki is not None else NullLokiClient()

    def append(
        self,
        *,
        actor: str,
        role: str,
        action: str,
        object_type: str | None = None,
        object_id: str | None = None,
        detail: Mapping[str, object] | None = None,
        ts: datetime | None = None,
    ) -> AuditEntry:
        """Append one hash-chained entry and mirror it to Loki.

        The stored entry is the system of record; the Loki copy carries ids
        and action only, never values.
        """
        entry = self._db.append_audit(
            ts=ts or utcnow(),
            actor=actor,
            role=role,
            action=action,
            object_type=object_type,
            object_id=object_id,
            detail=dict(detail or {}),
        )
        # Alerting copy: ids and action only — never values.
        self._loki.push_event(
            {
                "ts": entry.ts.isoformat(),
                "actor": entry.actor,
                "role": entry.role,
                "action": entry.action,
                "object_type": entry.object_type,
                "object_id": entry.object_id,
            },
            category=_category(entry.action),
        )
        return entry

    def list_entries(self, limit: int = 200, before_seq: int | None = None) -> list[AuditEntry]:
        """Return the newest audit entries, optionally ending before a sequence number.

        ``before_seq`` pages backwards through the log; ``limit`` caps the
        number of returned entries.
        """
        return self._db.list_audit(limit=limit, before_seq=before_seq)

    def verify(self) -> dict:
        """Verify the hash chain over every stored entry.

        Returns a dict with ``ok`` (whether the chain is intact),
        ``first_bad_seq`` (the sequence number of the first broken entry,
        or ``None``) and ``entries`` (the number of entries checked).
        """
        from openagent_audit.vault.hashchain import verify_chain

        entries = self._db.iter_audit()
        ok, bad_seq = verify_chain([_audit_entry_row(e) for e in entries])
        return {"ok": ok, "first_bad_seq": bad_seq, "entries": len(entries)}


def _category(action: str) -> str:
    if "DECRYPT" in action or "REVEAL" in action or "VIEW" in action:
        return "decrypt"
    if "RESTORE" in action:
        return "restore"
    return "audit"
