"""Job store unit tests against fakeredis (Req 2.1-2.3, 3.2-3.8, 14.3)."""

import json
import logging
from datetime import datetime, timezone

import fakeredis
import pytest

from scanner_worker import jobstore
from scanner_worker.jobstore import (
    JOB_TTL_SECONDS,
    MAX_WATCH_RETRIES,
    Claim,
    Completed,
    Failed,
    claim_job,
    finish_job,
)

JOB_ID = "11111111-1111-1111-1111-111111111111"
KEY = f"job:{JOB_ID}"
T1 = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
T2 = datetime(2026, 1, 2, 3, 9, 9, tzinfo=timezone.utc)


def clock(dt):
    return lambda: dt


@pytest.fixture
def r():
    return fakeredis.FakeRedis(decode_responses=True)


def stage1(**over):
    d = {
        "job_id": JOB_ID,
        "repo_url": "https://github.com/o/r",
        "status": "queued",
        "created_at": "2026-01-02T00:00:00Z",
    }
    d.update(over)
    return d


def put(r, rec, ttl=None):
    r.set(KEY, json.dumps(rec))
    if ttl:
        r.expire(KEY, ttl)


def get(r):
    return json.loads(r.get(KEY))


def running(r, **over):
    put(r, stage1(status="running", attempts=1, started_at="2026-01-02T03:04:05Z", **over), 500)
    return Claim(attempts=1, started_at="2026-01-02T03:04:05Z")


def status_logs(caplog):
    return [x for x in caplog.records if x.getMessage() == "job status changed"]


# ---- claim ----

def test_claim_queued_to_running(r, caplog):
    put(r, stage1())
    with caplog.at_level(logging.INFO, logger="scanner_worker.jobstore"):
        claim = claim_job(r, JOB_ID, clock(T1))
    assert claim == Claim(attempts=1, started_at="2026-01-02T03:04:05Z")
    rec = get(r)
    assert rec["status"] == "running"
    assert rec["started_at"] == "2026-01-02T03:04:05Z"
    assert rec["attempts"] == 1
    (rec_log,) = status_logs(caplog)
    assert rec_log.job_id == JOB_ID
    assert rec_log.prev_status == "queued"
    assert rec_log.new_status == "running"


def test_claim_increments_existing_attempts(r):
    put(r, stage1(attempts=1))
    claim = claim_job(r, JOB_ID, clock(T1))
    assert claim.attempts == 2
    assert get(r)["attempts"] == 2


def test_claim_missing_key_returns_none_creates_nothing(r, caplog):
    with caplog.at_level(logging.INFO, logger="scanner_worker.jobstore"):
        assert claim_job(r, JOB_ID, clock(T1)) is None
    assert r.exists(KEY) == 0
    assert any(x.levelno == logging.INFO and "missing" in x.getMessage() for x in caplog.records)


@pytest.mark.parametrize("raw", ["not json", "[1, 2]", '{"job_id": "x"}', ""])
def test_claim_unparseable_left_unmodified(r, caplog, raw):
    r.set(KEY, raw)
    with caplog.at_level(logging.INFO, logger="scanner_worker.jobstore"):
        assert claim_job(r, JOB_ID, clock(T1)) is None
    assert r.get(KEY) == raw
    assert any(x.levelno == logging.ERROR for x in caplog.records)


@pytest.mark.parametrize("status", ["running", "completed", "failed"])
def test_claim_skips_non_queued(r, status):
    rec = stage1(status=status)
    put(r, rec)
    before = r.get(KEY)
    assert claim_job(r, JOB_ID, clock(T1)) is None
    assert r.get(KEY) == before
    assert get(r)["status"] == status


def test_claim_stage1_record_defaults_and_unknown_fields_preserved(r):
    put(r, stage1(future_field={"a": [1, 2]}, other="x"))
    assert claim_job(r, JOB_ID, clock(T1)) is not None
    rec = get(r)
    assert rec["future_field"] == {"a": [1, 2]}
    assert rec["other"] == "x"
    assert rec["findings"] == []
    assert rec["findings_truncated"] is False
    assert rec["findings_summary"] == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert rec["error"] is None
    assert rec["finished_at"] is None


def test_claim_preserves_ttl(r):
    put(r, stage1(), ttl=500)
    assert claim_job(r, JOB_ID, clock(T1)) is not None
    ttl = r.ttl(KEY)
    assert 0 < ttl <= 500


def test_claim_no_ttl_stays_no_ttl(r):
    put(r, stage1())
    assert claim_job(r, JOB_ID, clock(T1)) is not None
    assert r.ttl(KEY) == -1


def test_claim_no_resurrection_when_deleted_before_write(r, monkeypatch):
    put(r, stage1(), ttl=500)
    hook_pipeline(r, monkeypatch, lambda: r.delete(KEY), times=1, before_execute=True)
    assert claim_job(r, JOB_ID, clock(T1)) is None
    assert r.exists(KEY) == 0


# ---- finish ----

def test_finish_completed(r, caplog):
    claim = running(r)
    findings = [{"tool": "semgrep", "severity": "high", "file": "a.py", "line": 3, "rule": "r", "message": "m"}]
    summary = {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0}
    with caplog.at_level(logging.INFO, logger="scanner_worker.jobstore"):
        ok = finish_job(r, JOB_ID, claim, Completed(findings, True, summary), clock(T2))
    assert ok is True
    rec = get(r)
    assert rec["status"] == "completed"
    assert rec["findings"] == findings
    assert rec["findings_truncated"] is True
    assert rec["findings_summary"] == summary
    assert rec["error"] is None
    assert rec["finished_at"] == "2026-01-02T03:09:09Z"
    (lg,) = status_logs(caplog)
    assert (lg.prev_status, lg.new_status) == ("running", "completed")


def test_finish_failed(r):
    claim = running(r)
    ok = finish_job(r, JOB_ID, claim, Failed("clone_failed: boom", "clone_failed"), clock(T2))
    assert ok is True
    rec = get(r)
    assert rec["status"] == "failed"
    assert rec["error"] == "clone_failed: boom"
    assert rec["findings"] == []
    assert rec["finished_at"] == "2026-01-02T03:09:09Z"


def test_finish_refreshes_ttl_to_24h(r):
    claim = running(r)
    assert r.ttl(KEY) <= 500
    assert finish_job(r, JOB_ID, claim, Failed("x: y"), clock(T2))
    assert JOB_TTL_SECONDS == 86400
    assert 86400 - 5 <= r.ttl(KEY) <= 86400


def test_finish_preserves_unknown_fields(r):
    claim = running(r, extra_thing=7)
    assert finish_job(r, JOB_ID, claim, Failed("x: y"), clock(T2))
    assert get(r)["extra_thing"] == 7


def test_finish_no_resurrection_when_deleted_before_write(r, monkeypatch):
    claim = running(r)
    hook_pipeline(r, monkeypatch, lambda: r.delete(KEY), times=1, before_execute=True)
    assert finish_job(r, JOB_ID, claim, Failed("x: y"), clock(T2)) is False
    assert r.exists(KEY) == 0


def test_finish_key_missing(r):
    assert finish_job(r, JOB_ID, Claim(1, "t"), Failed("x: y"), clock(T2)) is False
    assert r.exists(KEY) == 0


@pytest.mark.parametrize(
    "changes",
    [{"attempts": 2}, {"started_at": "2026-01-02T05:00:00Z"}, {"attempts": 2, "started_at": None}],
)
def test_finish_stale_after_recovery_discarded(r, changes):
    claim = running(r)
    rec = get(r)
    rec.update(changes)
    r.set(KEY, json.dumps(rec))
    before = r.get(KEY)
    assert finish_job(r, JOB_ID, claim, Failed("x: y"), clock(T2)) is False
    assert r.get(KEY) == before


@pytest.mark.parametrize("status", ["queued", "completed", "failed"])
def test_finish_discarded_when_not_running(r, status):
    claim = running(r)
    rec = get(r)
    rec["status"] = status
    r.set(KEY, json.dumps(rec))
    before = r.get(KEY)
    assert finish_job(r, JOB_ID, claim, Failed("x: y"), clock(T2)) is False
    assert r.get(KEY) == before


def test_finish_unparseable_discarded(r):
    r.set(KEY, "garbage")
    assert finish_job(r, JOB_ID, Claim(1, "t"), Failed("x: y"), clock(T2)) is False
    assert r.get(KEY) == "garbage"


# ---- WATCH conflicts ----

def hook_pipeline(r, monkeypatch, action, times, before_execute=False):
    """Run `action` (a concurrent writer) inside the first `times` execute() calls.

    With before_execute=True the action runs just before EXEC, i.e. between
    WATCH and EXEC, so redis raises WatchError for real.
    """
    orig = r.pipeline
    state = {"calls": 0}

    def make(*a, **kw):
        pipe = orig(*a, **kw)
        real_execute = pipe.execute

        def execute(*ea, **ekw):
            state["calls"] += 1
            if state["calls"] <= times:
                action()
            return real_execute(*ea, **ekw)

        pipe.execute = execute
        return pipe

    monkeypatch.setattr(r, "pipeline", make)
    return state


def test_claim_retries_after_concurrent_modification(r, monkeypatch):
    put(r, stage1(), ttl=500)

    def touch():
        rec = get(r)
        rec["touched"] = True
        r.set(KEY, json.dumps(rec), keepttl=True)

    state = hook_pipeline(r, monkeypatch, touch, times=1)
    claim = claim_job(r, JOB_ID, clock(T1))
    assert claim == Claim(1, "2026-01-02T03:04:05Z")
    assert state["calls"] == 2
    rec = get(r)
    assert rec["status"] == "running"
    assert rec["attempts"] == 1
    assert rec["touched"] is True


def test_claim_retry_sees_competing_claim_and_skips(r, monkeypatch):
    put(r, stage1())

    def other_claims():
        rec = get(r)
        rec.update(status="running", attempts=1, started_at="other")
        r.set(KEY, json.dumps(rec))

    hook_pipeline(r, monkeypatch, other_claims, times=1)
    assert claim_job(r, JOB_ID, clock(T1)) is None
    rec = get(r)
    assert rec["started_at"] == "other"
    assert rec["attempts"] == 1


def test_claim_gives_up_after_max_retries(r, monkeypatch, caplog):
    put(r, stage1())
    counter = {"n": 0}

    def touch():
        counter["n"] += 1
        rec = get(r)
        rec["n"] = counter["n"]
        r.set(KEY, json.dumps(rec))

    state = hook_pipeline(r, monkeypatch, touch, times=10**6)
    with caplog.at_level(logging.INFO, logger="scanner_worker.jobstore"):
        assert claim_job(r, JOB_ID, clock(T1)) is None
    assert state["calls"] == MAX_WATCH_RETRIES
    assert get(r)["status"] == "queued"
    assert any(x.levelno == logging.ERROR for x in caplog.records)


def test_finish_retries_after_concurrent_modification(r, monkeypatch):
    claim = running(r)

    def touch():
        rec = get(r)
        rec["touched"] = True
        r.set(KEY, json.dumps(rec), keepttl=True)

    state = hook_pipeline(r, monkeypatch, touch, times=2)
    assert finish_job(r, JOB_ID, claim, Failed("x: y"), clock(T2)) is True
    assert state["calls"] == 3
    rec = get(r)
    assert rec["status"] == "failed"
    assert rec["touched"] is True


def test_finish_gives_up_after_max_retries(r, monkeypatch, caplog):
    claim = running(r)
    counter = {"n": 0}

    def touch():
        counter["n"] += 1
        rec = get(r)
        rec["n"] = counter["n"]
        r.set(KEY, json.dumps(rec))

    state = hook_pipeline(r, monkeypatch, touch, times=10**6)
    with caplog.at_level(logging.INFO, logger="scanner_worker.jobstore"):
        assert finish_job(r, JOB_ID, claim, Failed("x: y"), clock(T2)) is False
    assert state["calls"] == MAX_WATCH_RETRIES
    assert get(r)["status"] == "running"
    assert any(x.levelno == logging.ERROR for x in caplog.records)


def test_module_exports_clock_helpers():
    assert jobstore.iso(T1) == "2026-01-02T03:04:05Z"


# ---- AI hand-off (ai-triage Req 1, 2.9, 12.5) ----

SNIPKEY = f"job:{JOB_ID}:snippets"
FINDING = {"tool": "semgrep", "severity": "high", "file": "a.py", "line": 3, "rule": "r", "message": "m"}
SNIPS = [{"finding_index": 0, "start_line": 1, "end_line": 5, "text": "x = 1"}]
SUMMARY = {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0}
EMPTY_SUMMARY = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}


def test_finish_completed_with_findings_hands_off_atomically(r):
    claim = running(r)
    out = Completed([FINDING], False, SUMMARY, snippets=SNIPS)
    assert finish_job(r, JOB_ID, claim, out, clock(T2)) is True
    assert get(r)["ai_status"] == "pending"
    assert json.loads(r.get(SNIPKEY)) == {"version": 1, "snippets": SNIPS}
    assert r.get(SNIPKEY) == json.dumps({"version": 1, "snippets": SNIPS})
    assert 86400 - 5 <= r.ttl(SNIPKEY) <= 86400
    assert r.lrange("ai:queue", 0, -1) == [JOB_ID]


def test_finish_completed_default_snippets_is_empty_list(r):
    claim = running(r)
    assert finish_job(r, JOB_ID, claim, Completed([FINDING], False, SUMMARY), clock(T2))
    assert json.loads(r.get(SNIPKEY)) == {"version": 1, "snippets": []}


def test_finish_completed_without_findings_is_skipped_no_push(r):
    claim = running(r)
    out = Completed([], False, EMPTY_SUMMARY, snippets=SNIPS)
    assert finish_job(r, JOB_ID, claim, out, clock(T2)) is True
    rec = get(r)
    assert rec["status"] == "completed"
    assert rec["ai_status"] == "skipped"
    assert r.exists(SNIPKEY) == 0
    assert r.llen("ai:queue") == 0


def test_finish_failed_has_null_ai_status_no_push(r):
    claim = running(r)
    assert finish_job(r, JOB_ID, claim, Failed("x: y"), clock(T2))
    assert get(r).get("ai_status") is None
    assert r.exists(SNIPKEY) == 0
    assert r.llen("ai:queue") == 0


@pytest.mark.parametrize("changes", [{"attempts": 2}, {"status": "failed"}])
def test_finish_stale_or_discarded_writes_no_snippets_no_push(r, changes):
    claim = running(r)
    rec = get(r)
    rec.update(changes)
    r.set(KEY, json.dumps(rec))
    out = Completed([FINDING], False, SUMMARY, snippets=SNIPS)
    assert finish_job(r, JOB_ID, claim, out, clock(T2)) is False
    assert r.exists(SNIPKEY) == 0
    assert r.llen("ai:queue") == 0


def test_finish_key_missing_writes_no_snippets_no_push(r):
    out = Completed([FINDING], False, SUMMARY, snippets=SNIPS)
    assert finish_job(r, JOB_ID, Claim(1, "t"), out, clock(T2)) is False
    assert r.exists(KEY) == 0
    assert r.exists(SNIPKEY) == 0
    assert r.llen("ai:queue") == 0


def test_finish_deleted_before_write_no_snippets_no_push(r, monkeypatch):
    claim = running(r)
    hook_pipeline(r, monkeypatch, lambda: r.delete(KEY), times=1, before_execute=True)
    out = Completed([FINDING], False, SUMMARY, snippets=SNIPS)
    assert finish_job(r, JOB_ID, claim, out, clock(T2)) is False
    assert r.exists(KEY) == 0
    assert r.exists(SNIPKEY) == 0
    assert r.llen("ai:queue") == 0


def test_finish_watch_retry_pushes_once(r, monkeypatch):
    claim = running(r)

    def touch():
        rec = get(r)
        rec["touched"] = True
        r.set(KEY, json.dumps(rec), keepttl=True)

    hook_pipeline(r, monkeypatch, touch, times=2)
    out = Completed([FINDING], False, SUMMARY, snippets=SNIPS)
    assert finish_job(r, JOB_ID, claim, out, clock(T2)) is True
    assert r.lrange("ai:queue", 0, -1) == [JOB_ID]
    assert 86400 - 5 <= r.ttl(SNIPKEY) <= 86400
