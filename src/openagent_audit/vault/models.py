"""Audit-domain row types (ciphertext vault and audit log)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class EntityCiphertextRow:
    entity_id: str
    entity_type: str
    ciphertext: str
    trace_id: str | None = None
    session_id: str | None = None
    created_at: datetime | None = None


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    ts: datetime
    actor: str
    role: str
    action: str
    object_type: str | None
    object_id: str | None
    detail: dict[str, Any] = field(default_factory=dict)
    prev_hash: str = ""
    entry_hash: str = ""


def _audit_entry_row(entry: AuditEntry) -> dict:
    """Project an audit entry onto the row shape shared across the audit plane.

    The hash-chain verifier and the retention archive manifest must agree on
    the field set *and* its order, so both build their row through here.
    """
    return {
        "seq": entry.seq, "ts": entry.ts, "actor": entry.actor,
        "role": entry.role, "action": entry.action,
        "object_type": entry.object_type, "object_id": entry.object_id,
        "detail": entry.detail, "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
    }
