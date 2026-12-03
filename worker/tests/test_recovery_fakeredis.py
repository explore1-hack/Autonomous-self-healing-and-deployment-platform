"""Recovery Sweep unit tests against fakeredis (Req 9.3-9.7, 14.3).

Boundary semantics (design.md section 2 and recovery.py): a running job is stuck
when now - started_at >= 900 s (exactly 900 counts, 899 does not). A queued job
is lost when now - created_at > 300 s (exactly 300 does not, 301 does).
"""

import json
from datetime import datetime, timezone

import fakeredis
import pytest

from scanner_worker.jobstore import Claim, Completed, claim_job, finish_job
from scanner_worker.recovery import STUCK_ERROR, SweepSummary, _sweep_key, recovery_sweep

QUEUE = "jobs:queue"
JOB_ID = "11111111-1111-1111-1111-111111111111"
KEY = f"job:{JOB_ID}"
NOW_DT = datetime(2026, 1, 2, 12, 0, 0, tzinfo=timezone.utc)
NOW = NOW_DT.timestamp()


def ts(age):
    """ISO timestamp `age` seconds before NOW."""
    return datetime.fromtimestamp(NOW - age, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture
def r():
    return fakeredis.FakeRedis(decode_responses=True)


def rec(job_id=JOB_ID, **over):
    d = {
        "job_id": job_id,
        "repo_url": "https://github.com/o/r",
        "status": "queued",
        "created_at": ts(10),
    }
    d.update(over)
    return d


def put(r, record, ttl=None, key=KEY):
    r.set(key, json.dumps(record))
    if ttl:
        r.expire(key, ttl)


def get(r, key=KEY):
    return json.loads(r.get(key))


def queue(r):
    return r.lrange(QUEUE, 0, -1)


def put_running(r, age=1000, attempts=1, ttl=5000, **over):
    put(r, rec(status="running", attempts=attempts, started_at=ts(age), created_at=ts(age + 5), **over), ttl)


# ---- stuck running jobs ----

def test_requeue_path(r):
    put_running(r, age=900 + 100, attempts=1)
    summary = recovery_sweep(r, NOW)
    d = get(r)
    assert d["status"] == "queued"
    assert d["started_at"] is None
    assert d["attempts"] == 1
    assert queue(r) == [JOB_ID]
    assert 4990 < r.ttl(KEY) <= 5000
    assert summary == SweepSummary(requeued=1, failed=0, repushed=0, skipped=0)


def test_fail_path(r):
    put_running(r, age=1000, attempts=2, ttl=5000)
    summary = recovery_sweep(r, NOW)
    d = get(r)
    assert d["status"] == "failed"
    assert d["error"] == "internal_error: Worker stopped while processing the job"
    assert STUCK_ERROR == d["error"]
    assert d["finished_at"] == ts(0)
    assert d["findings"] == []
    assert 86400 - 5 <= r.ttl(KEY) <= 86400
    assert queue(r) == []
    assert summary == SweepSummary(requeued=0, failed=1, repushed=0, skipped=0)


def test_boundary_exactly_900_is_stuck(r):
    put_running(r, age=900)
    assert recovery_sweep(r, NOW).requeued == 1
    assert get(r)["status"] == "queued"


def test_boundary_899_is_not_stuck(r):
    put_running(r, age=899)
    before = r.get(KEY)
    assert recovery_sweep(r, NOW) == SweepSummary()
    assert r.get(KEY) == before
    assert queue(r) == []


def test_young_running_untouched(r):
    put_running(r, age=60)
    before, ttl = r.get(KEY), r.ttl(KEY)
    assert recovery_sweep(r, NOW) == SweepSummary()
    assert r.get(KEY) == before
    assert r.ttl(KEY) == ttl
    assert queue(r) == []


@pytest.mark.parametrize("status", ["completed", "failed"])
def test_terminal_jobs_untouched(r, status):
    put(r, rec(status=status, attempts=2, started_at=ts(5000), created_at=ts(6000), finished_at=ts(4000)), 777)
    before, ttl = r.get(KEY), r.ttl(KEY)
    assert recovery_sweep(r, NOW) == SweepSummary()
    assert r.get(KEY) == before
    assert r.ttl(KEY) == ttl
    assert queue(r) == []


# ---- compare-and-set ----

def test_job_finishing_between_watch_and_exec_is_not_overwritten(r, monkeypatch):
    put_running(r, age=1000, attempts=1)
    claim = Claim(attempts=1, started_at=ts(1000))
    orig = r.pipeline
    state = {"calls": 0}

    def make(*a, **kw):
        pipe = orig(*a, **kw)
        real_execute = pipe.execute

        def execute(*ea, **ekw):
            state["calls"] += 1
            if state["calls"] == 1:  # between the sweep's WATCH and EXEC
                assert finish_job(r, JOB_ID, claim, Completed([], False, {}), lambda: NOW_DT)
            return real_execute(*ea, **ekw)

        pipe.execute = execute
        return pipe

    monkeypatch.setattr(r, "pipeline", make)
    summary = recovery_sweep(r, NOW)
    d = get(r)
    assert d["status"] == "completed"
    assert d["finished_at"] == ts(0)
    assert queue(r) == []
    assert summary == SweepSummary()
    assert 86400 - 5 <= r.ttl(KEY) <= 86400


# ---- lost pop ----

def test_lost_pop_repushed_once_and_not_again(r):
    put(r, rec(created_at=ts(301)), 5000)
    before = r.get(KEY)
    assert recovery_sweep(r, NOW).repushed == 1
    assert queue(r) == [JOB_ID]
    assert r.get(KEY) == before
    assert recovery_sweep(r, NOW + 10) == SweepSummary()
    assert queue(r) == [JOB_ID]


def test_lost_pop_threshold(r):
    put(r, rec(created_at=ts(300)))  # exactly 300: not lost
    assert recovery_sweep(r, NOW) == SweepSummary()
    assert queue(r) == []
    r.delete(KEY)
    put(r, rec(created_at=ts(299)))
    assert recovery_sweep(r, NOW) == SweepSummary()
    assert queue(r) == []


def test_queued_already_in_queue_not_pushed_again(r):
    put(r, rec(created_at=ts(400)))
    r.rpush(QUEUE, JOB_ID)
    assert recovery_sweep(r, NOW) == SweepSummary()
    assert queue(r) == [JOB_ID]


def test_requeued_in_this_sweep_is_pushed_exactly_once(r):
    # requeued record has an old created_at, so it also looks "lost" if re-read
    put_running(r, age=1000, attempts=1)
    summary = recovery_sweep(r, NOW)
    assert summary.requeued == 1 and summary.repushed == 0
    assert queue(r) == [JOB_ID]


def test_duplicate_pop_of_claimed_job_is_skipped(r):
    put_running(r, age=1000, attempts=1)
    recovery_sweep(r, NOW)
    r.rpush(QUEUE, JOB_ID)  # duplicate entry
    assert queue(r) == [JOB_ID, JOB_ID]
    first = claim_job(r, JOB_ID, lambda: NOW_DT)
    assert first is not None and first.attempts == 2
    assert claim_job(r, JOB_ID, lambda: NOW_DT) is None
    assert get(r)["attempts"] == 2


# ---- skipped records ----

def test_unparseable_value_skipped(r):
    r.set(KEY, "not json")
    assert recovery_sweep(r, NOW) == SweepSummary(skipped=1)
    assert r.get(KEY) == "not json"
    assert queue(r) == []


def test_unparseable_started_at_skipped(r):
    put(r, rec(status="running", attempts=1, started_at="garbage"))
    before = r.get(KEY)
    assert recovery_sweep(r, NOW) == SweepSummary(skipped=1)
    assert r.get(KEY) == before
    assert queue(r) == []


def test_unparseable_created_at_skipped(r):
    put(r, rec(created_at="garbage"))
    before = r.get(KEY)
    assert recovery_sweep(r, NOW) == SweepSummary(skipped=1)
    assert r.get(KEY) == before
    assert queue(r) == []


def test_missing_key_skipped(r):
    summary = SweepSummary()
    _sweep_key(r, KEY, NOW, summary)
    assert summary == SweepSummary()
    assert r.exists(KEY) == 0
    assert queue(r) == []


# ---- SCAN usage ----

def test_uses_scan_iter_never_keys(r, monkeypatch):
    put_running(r, age=1000)
    calls = []
    real_scan_iter = r.scan_iter

    def spy(*a, **kw):
        calls.append(kw)
        return real_scan_iter(*a, **kw)

    def no_keys(*a, **kw):
        raise AssertionError("KEYS must not be called")

    monkeypatch.setattr(r, "scan_iter", spy)
    monkeypatch.setattr(r, "keys", no_keys)
    assert recovery_sweep(r, NOW).requeued == 1
    assert len(calls) == 1
    assert calls[0]["match"] == "job:*"


# ---- mixed batch ----

def test_mixed_batch_summary(r):
    ids = [f"00000000-0000-0000-0000-00000000000{i}" for i in range(7)]
    k = lambda i: f"job:{ids[i]}"  # noqa: E731
    put(r, rec(ids[0], status="running", attempts=1, started_at=ts(2000)), key=k(0))  # requeue
    put(r, rec(ids[1], status="running", attempts=2, started_at=ts(2000)), key=k(1))  # fail
    put(r, rec(ids[2], created_at=ts(500)), key=k(2))  # repush
    put(r, rec(ids[3], status="running", attempts=1, started_at=ts(10)), key=k(3))  # young
    put(r, rec(ids[4], status="completed", attempts=1), key=k(4))  # terminal
    r.set(k(5), "garbage")  # skipped
    put(r, rec(ids[6], created_at="bad"), key=k(6))  # skipped
    summary = recovery_sweep(r, NOW)
    assert summary == SweepSummary(requeued=1, failed=1, repushed=1, skipped=2)
    assert sorted(queue(r)) == sorted([ids[0], ids[2]])
    assert get(r, k(1))["status"] == "failed"
    assert get(r, k(3))["status"] == "running"
