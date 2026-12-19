"""Pagination, retention consistency and archive-watermark regressions.

All four reported defects were "the code silently did less than it claimed":
only the first API page was processed, the two stores ended up disagreeing
about what still expired, the archive went to the wrong bucket, and a
non-monotonic watermark skipped entries forever.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from openagent_audit.media.objectstore import LocalObjectStore
from openagent_audit.services.retention import RetentionJob
from openagent_audit.tracing.trace_store import LangfuseTraceStore

NOW = datetime(2026, 10, 20, tzinfo=timezone.utc)


def _client(handler) -> httpx.Client:
    return httpx.Client(
        transport=httpx.MockTransport(handler),
        base_url="https://lf.example",
        auth=("pk", "sk"),
    )


class _PagedLangfuse:
    """Minimal Langfuse v2 mock with real cursor-pagination semantics.

    Each row is one observation; the store groups them by ``traceId`` on the
    client side. We model the cursor as an integer offset into the row list so
    the test can assert how many requests were issued.
    """

    def __init__(self, total: int, page_limit: int = 50):
        # One observation per trace (good enough for the pagination tests,
        # which only care about counts and that every page is consumed).
        self.rows = [
            {"id": f"obs-{i:04d}", "traceId": f"t-{i:04d}", "sessionId": f"s-{i}",
             "userId": "u", "startTime": None}
            for i in range(total)
        ]
        self.page_limit = page_limit
        self.page_requests = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.method == "DELETE":
            target = request.url.path.rsplit("/", 1)[-1]
            self.rows = [r for r in self.rows if r["traceId"] != target]
            return httpx.Response(204)

        # v2 observations endpoint only.
        if request.url.path.rstrip("/") != "/api/public/v2/observations":
            return httpx.Response(404)

        self.page_requests += 1
        requested = int(request.url.params.get("limit", str(self.page_limit)))
        size = min(requested, self.page_limit)
        # Cursor is the offset into the row list (encoded as "off-<n>"); the
        # initial request has no cursor.
        cursor = request.url.params.get("cursor")
        offset = 0 if not cursor else int(cursor.split("-")[-1])
        data = self.rows[offset : offset + size]
        next_offset = offset + len(data)
        # Return a cursor only when more rows remain. An empty data page with
        # no cursor is the unambiguous end signal.
        meta: dict = {}
        if next_offset < len(self.rows):
            meta["cursor"] = f"off-{next_offset}"
        return httpx.Response(200, json={"data": data, "meta": meta})


class TestTracePagination:
    def test_list_pages_past_the_first_page(self):
        mock = _PagedLangfuse(total=125, page_limit=50)
        store = LangfuseTraceStore("https://x", "pk", "sk", client=_client(mock.handler))

        rows = store.list_trace_dicts(max_pages=None)

        assert len(rows) == 125, f"only retrieved {len(rows)} rows"
        # 50+50+25 rows across 3 requests; the last page returns no cursor.
        assert mock.page_requests == 3

    def test_list_traces_includes_every_page(self):
        mock = _PagedLangfuse(total=125, page_limit=50)
        # give the rows timestamps, otherwise they are not renderable as traces
        for i, row in enumerate(mock.rows):
            row["startTime"] = f"2026-10-20T10:{i // 60:02d}:{i % 60:02d}Z"
        store = LangfuseTraceStore("https://x", "pk", "sk", client=_client(mock.handler))

        records = store.list_traces(with_observations=False)

        assert len(records) == 125

    def test_delete_older_than_clears_every_page(self):
        mock = _PagedLangfuse(total=125, page_limit=50)
        store = LangfuseTraceStore("https://x", "pk", "sk", client=_client(mock.handler))

        deleted = store.delete_older_than(NOW)

        assert len(deleted) == 125, f"only deleted {len(deleted)} traces"
        assert mock.rows == [], f"{len(mock.rows)} traces left behind"

    def test_empty_result_stops_immediately(self):
        mock = _PagedLangfuse(total=0)
        store = LangfuseTraceStore("https://x", "pk", "sk", client=_client(mock.handler))

        assert store.list_trace_dicts() == []
        assert mock.page_requests == 1

    def test_session_crawl_is_not_silently_capped_at_10k(self):
        """A hard page cap used to hide sessions beyond it. v2 cursor
        pagination must follow the cursor to the end."""
        mock = _PagedLangfuse(total=10_050, page_limit=100)
        store = LangfuseTraceStore("https://x", "pk", "sk", client=_client(mock.handler))

        sessions = store.list_sessions()

        assert len(sessions) == 10_050, f"only {len(sessions)} sessions visible"


class TestObservationContract:
    def test_v2_returns_observation_bodies_inline(self):
        """v2 returns observation bodies inline (io/model/usage fields), so
        ``with_observations=True`` needs no per-trace detail round trip."""

        def handler(request: httpx.Request) -> httpx.Response:
            data = [
                {"id": "obs-1", "traceId": "t-1", "sessionId": "s-1", "userId": "u",
                 "startTime": "2026-10-20T10:00:00Z", "type": "span", "name": "接收请求",
                 "input": {"text": "⟦PHONE_NUMBER#ab|138****5678⟧"}},
                {"id": "obs-2", "traceId": "t-1", "sessionId": "s-1", "userId": "u",
                 "startTime": "2026-10-20T10:00:01Z", "type": "GENERATION", "name": "LLM",
                 "output": {"text": "好的"}},
            ]
            return httpx.Response(200, json={"data": data, "meta": {}})

        store = LangfuseTraceStore("https://x", "pk", "sk", client=_client(handler))
        (record,) = store.list_traces(with_observations=True)

        assert len(record.observations) == 2
        assert record.observations[0].id == "obs-1"
        assert "⟦PHONE_NUMBER#ab|138****5678⟧" in str(record.observations[0].input)

    def test_detail_failure_does_not_blank_the_page(self):
        """If the v2 endpoint errors mid-crawl, the store surfaces the error
        rather than silently returning partial data."""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500)

        store = LangfuseTraceStore("https://x", "pk", "sk", client=_client(handler))
        with pytest.raises(Exception):
            store.list_traces(with_observations=True)


# ---------------------------------------------------------------------------
# Retention consistency
# ---------------------------------------------------------------------------


class _FakeTraceStore:
    def __init__(self, total: int, *, fail: bool = False):
        self.deleted: list[str] = []
        self._remaining = [f"t-{i}" for i in range(total)]
        self.fail = fail

    def expired_trace_ids(self, cutoff):
        if self.fail:
            raise RuntimeError("langfuse unavailable")
        return list(self._remaining)

    def delete_trace(self, trace_id):
        self._remaining.remove(trace_id)
        self.deleted.append(trace_id)


def _job(tmp_path, trace_store, db, audit):
    return RetentionJob(
        trace_store=trace_store,
        db=db,
        audit=audit,
        object_store=LocalObjectStore(tmp_path / "archive"),
        trace_retention_days=90,
        audit_archive_after_days=30,
        clock=lambda: NOW,
    )


def test_retention_reports_partial_when_trace_deletion_fails(db, tmp_path):
    from openagent_audit.services.audit_log_service import AuditLogService

    audit = AuditLogService(db)
    summary = _job(tmp_path, _FakeTraceStore(10, fail=True), db, audit).run()

    assert summary["status"] == "partial"
    assert summary["incomplete"]["trace_deletion"] is True
    # the failure is recorded in the audit log, not swallowed
    entry = db.iter_audit()[-1]
    assert entry.action == "RETENTION_RUN"
    assert entry.detail["status"] == "partial"


@pytest.mark.parametrize("side", ["trace", "vault"])
def test_partial_batch_is_identifiable_and_retryable(side, db, audit, tmp_path, monkeypatch):
    mock = _PagedLangfuse(2)
    def handler(request):
        if side == "trace" and request.method == "DELETE" and request.url.path.endswith("t-0000"):
            return httpx.Response(503)
        return mock.handler(request)

    store = LangfuseTraceStore("https://x", "pk", "sk", client=_client(handler))
    job = _job(tmp_path, store, db, audit)
    delete = db.delete_for_traces
    def delete_vault(ids):
        if side == "vault" and "t-0000" in ids:
            raise OSError("temporarily unavailable")
        return delete(ids)

    monkeypatch.setattr(db, "delete_for_traces", delete_vault)
    for i in range(2):
        db.insert_entities([{"entity_id": str(i), "trace_id": f"t-{i:04d}",
                             "entity_type": "test", "ciphertext": "sealed"}])
    summary = job.run()
    assert summary["status"] == "partial"
    assert summary["incomplete"]["failures"] == [{"side": side, "trace_id": "t-0000"}]
    assert db.iter_audit()[-1].detail == summary
    assert db.get_entity("1") is None
    assert len(mock.rows) == 1

    side = None
    assert job.run()["status"] == "ok"
    assert mock.rows == []
    assert db.get_entity("0") is None


def test_retention_status_is_ok_when_everything_succeeds(db, tmp_path):
    from openagent_audit.services.audit_log_service import AuditLogService

    audit = AuditLogService(db)
    summary = _job(tmp_path, _FakeTraceStore(3), db, audit).run()

    assert summary["status"] == "ok"
    assert summary["traces_deleted"] == 3


# ---------------------------------------------------------------------------
# Archive watermark must not skip out-of-order entries
# ---------------------------------------------------------------------------


class _RecordingStore(LocalObjectStore):
    def __init__(self, root):
        super().__init__(root)
        self.retentions: list[int | None] = []

    def put(self, key, data, *, retention_days=None):
        self.retentions.append(retention_days)
        super().put(key, data, retention_days=retention_days)


def test_archive_requests_object_lock_retention(tmp_path, db):
    from openagent_audit.services.audit_log_service import AuditLogService

    audit = AuditLogService(db)
    store = _RecordingStore(tmp_path / "archive")
    old = NOW - timedelta(days=40)
    for i in range(3):
        audit.append(actor="bob", role="auditor", action="VIEW",
                     object_type="session", object_id=f"o-{i}", ts=old)

    job = RetentionJob(
        trace_store=None, db=db, audit=audit, object_store=store,
        trace_retention_days=90, audit_archive_after_days=30, clock=lambda: NOW,
        archive_retention_days=3650,
    )
    summary = job.run()

    assert summary["audit_entries_archived"] == 3
    # every archived object carries an Object-Lock retention request
    archived_puts = [r for r in store.retentions if r is not None]
    assert archived_puts and all(r == 3650 for r in archived_puts)


def test_watermark_does_not_advance_past_unarchived_entries(tmp_path, db):
    """Entries whose ``seq`` and ``ts`` disagree must still each be archived.

    The old code took ``entries[-1].seq`` of the *due* set. With a high-seq
    entry expiring before a low-seq one, the watermark jumped ahead and the
    later-expiring entry was skipped forever.
    """
    from openagent_audit.services.audit_log_service import AuditLogService

    audit = AuditLogService(db)
    store = _RecordingStore(tmp_path / "archive")

    # seq 1: recent (not yet due); seq 2: old (due)
    audit.append(actor="a", role="auditor", action="EARLY", object_type="session",
                 object_id="o1", ts=NOW - timedelta(days=1))
    audit.append(actor="a", role="auditor", action="LATE", object_type="session",
                 object_id="o2", ts=NOW - timedelta(days=40))

    job = RetentionJob(
        trace_store=None, db=db, audit=audit, object_store=store,
        trace_retention_days=90, audit_archive_after_days=30, clock=lambda: NOW,
    )
    first = job.run()
    assert first["audit_entries_archived"] == 1

    # now seq 1 also becomes due; it must still be archived despite the
    # watermark having already advanced past it conceptually
    job_later = RetentionJob(
        trace_store=None, db=db, audit=audit, object_store=store,
        trace_retention_days=90, audit_archive_after_days=30,
        clock=lambda: NOW + timedelta(days=60),
    )
    second = job_later.run()
    assert second["audit_entries_archived"] >= 1, "entry was skipped by the watermark"

    archived_actions = set()
    import pathlib

    for f in pathlib.Path(tmp_path / "archive").rglob("*.jsonl"):
        for line in f.read_text(encoding="utf-8").splitlines():
            archived_actions.add(json.loads(line)["action"])
    assert "EARLY" in archived_actions, f"EARLY never archived: {archived_actions}"


def test_archive_state_is_bounded_and_does_not_rescan_history(db, tmp_path, monkeypatch):
    """Issue #29: repeated runs must not reload and rewrite a growing set of
    every archived seq, nor rescan the whole pre-cutoff audit log."""
    from openagent_audit.services.audit_log_service import AuditLogService

    audit = AuditLogService(db)
    store = LocalObjectStore(tmp_path / "archive")
    old = NOW - timedelta(days=40)
    for i in range(5):
        audit.append(actor="bob", role="auditor", action="VIEW",
                     object_type="session", object_id=f"o-{i}", ts=old)

    calls = {"older_than": 0, "pending": 0}
    list_older = db.list_audit_older_than
    list_pending = db.list_audit_pending_archive

    def counting_older(cutoff):
        calls["older_than"] += 1
        return list_older(cutoff)

    def counting_pending(run_cutoff, since, max_seq):
        calls["pending"] += 1
        return list_pending(run_cutoff, since, max_seq)

    monkeypatch.setattr(db, "list_audit_older_than", counting_older)
    monkeypatch.setattr(db, "list_audit_pending_archive", counting_pending)

    job = RetentionJob(
        trace_store=None, db=db, audit=audit, object_store=store,
        trace_retention_days=90, audit_archive_after_days=30, clock=lambda: NOW,
    )
    assert job.run()["audit_entries_archived"] == 5
    # steady state: only the bounded window query runs
    for _ in range(3):
        assert job.run()["audit_entries_archived"] == 0
    assert calls["older_than"] == 1  # migration run only
    assert calls["pending"] == 3

    # the legacy per-seq manifest is consumed and removed by migration
    assert (tmp_path / "archive" / "_archived_seqs.json").exists() is False
    assert (tmp_path / "archive" / "_archive_state.json").exists()


def test_archive_state_migration_from_legacy_seq_set(db, tmp_path):
    """A deployment upgrading from the old bookkeeping keeps its already
    archived entries archived and archives the rest exactly once."""
    from openagent_audit.services.audit_log_service import AuditLogService

    audit = AuditLogService(db)
    store = LocalObjectStore(tmp_path / "archive")
    old = NOW - timedelta(days=40)
    for i in range(4):
        audit.append(actor="bob", role="auditor", action="VIEW",
                     object_type="session", object_id=f"o-{i}", ts=old)

    job = RetentionJob(
        trace_store=None, db=db, audit=audit, object_store=store,
        trace_retention_days=90, audit_archive_after_days=30, clock=lambda: NOW,
    )
    # simulate the legacy state: seqs 1-2 already archived by the old code
    store.put("_archived_seqs.json", json.dumps({"seqs": [1, 2]}).encode("utf-8"))

    assert job.run()["audit_entries_archived"] == 2  # only the not-yet-archived pair
    assert job.run()["audit_entries_archived"] == 0
    assert (tmp_path / "archive" / "_archived_seqs.json").exists() is False


def test_backdated_entry_is_still_archived(db, tmp_path):
    """An entry appended after the state advanced, with an old ts, must still
    be archived (the seq half of the state covers it)."""
    from openagent_audit.services.audit_log_service import AuditLogService

    audit = AuditLogService(db)
    store = LocalObjectStore(tmp_path / "archive")
    audit.append(actor="a", role="auditor", action="FIRST", object_type="session",
                 object_id="o1", ts=NOW - timedelta(days=40))

    job = RetentionJob(
        trace_store=None, db=db, audit=audit, object_store=store,
        trace_retention_days=90, audit_archive_after_days=30, clock=lambda: NOW,
    )
    assert job.run()["audit_entries_archived"] == 1

    # a later insert carrying a backdated timestamp
    audit.append(actor="a", role="auditor", action="BACKDATED", object_type="session",
                 object_id="o2", ts=NOW - timedelta(days=50))

    second = RetentionJob(
        trace_store=None, db=db, audit=audit, object_store=store,
        trace_retention_days=90, audit_archive_after_days=30, clock=lambda: NOW,
    )
    assert second.run()["audit_entries_archived"] == 1


@pytest.mark.parametrize("before_query", [False, True])
@pytest.mark.parametrize("incremental", [False, True])
@pytest.mark.parametrize("existing", [False, True])
def test_archive_does_not_skip_entries_appended_during_scan(
    db, tmp_path, monkeypatch, incremental, existing, before_query
):
    from openagent_audit.services.audit_log_service import AuditLogService

    audit = AuditLogService(db)
    store = LocalObjectStore(tmp_path / "archive")
    job = RetentionJob(trace_store=None, db=db, audit=audit, object_store=store, clock=lambda: NOW)

    def append_old(action):
        audit.append(actor="a", role="auditor", action=action, object_type="session",
                     object_id="o", ts=NOW - timedelta(days=40))

    if incremental:
        assert job.run()["audit_entries_archived"] == 0
    if existing:
        append_old("EXISTING")

    query = "list_audit_pending_archive" if incremental else "list_audit_older_than"
    original = getattr(db, query)

    def scan(*args):
        if before_query:
            append_old("LATE")
        rows = original(*args)
        if not before_query:
            append_old("LATE")
        return rows

    with monkeypatch.context() as patch:
        patch.setattr(db, query, scan)
        assert job.run()["audit_entries_archived"] == int(existing)

    assert job.run()["audit_entries_archived"] == 1
    assert job.run()["audit_entries_archived"] == 0
    actions = [
        json.loads(line)["action"]
        for manifest in (tmp_path / "archive").rglob("*.jsonl")
        for line in manifest.read_text(encoding="utf-8").splitlines()
    ]
    assert sorted(actions) == (["EXISTING", "LATE"] if existing else ["LATE"])
