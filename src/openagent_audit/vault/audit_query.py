"""Shared parameterized filters for SQLite and PostgreSQL audit reads."""

from datetime import datetime
from typing import Literal


def audit_where(
    *,
    placeholder: Literal["?", "%s"],
    q: str | None = None,
    from_ts: datetime | str | None = None,
    to_ts: datetime | str | None = None,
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
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    return where.replace("%s", placeholder), params
