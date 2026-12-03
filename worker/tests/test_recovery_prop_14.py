"""Feature: scan-worker, Property 14: Recovery Sweep attempt bound.

**Validates: Requirements 9.4, 9.5, 9.6**
"""

import json
from datetime import datetime, timezone

import fakeredis
from hypothesis import given, settings, strategies as st

from scanner_worker.config import MAX_ATTEMPTS
from scanner_worker.jobstore import claim_job
from scanner_worker.recovery import recovery_sweep

QUEUE = "jobs:queue"
NOW = datetime(2026, 1, 2, 12, 0, 0, tzinfo=timezone.utc).timestamp()


def ts(age):
    return datetime.fromtimestamp(NOW - age, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


AGES = st.sampled_from([0, 10, 299, 300, 301, 600, 899, 900, 901, 5000])
TS_VALUE = st.one_of(AGES.map(ts), st.sampled_from(["", "garbage", "2026-01-02"]), st.none())
TTL = st.one_of(st.none(), st.integers(min_value=100, max_value=90000))

job_spec = st.fixed_dictionaries(
    {
        "status": st.sampled_from(["queued", "running", "completed", "failed"]),
        "attempts": st.integers(min_value=0, max_value=4),
        "started_at": TS_VALUE,
        "created_at": TS_VALUE,
        "ttl": TTL,
    }
)
jobs_strategy = st.lists(job_spec, min_size=1, max_size=8)
steps_strategy = st.lists(st.integers(min_value=0, max_value=1200), min_size=1, max_size=4)


def jid(i):
    return f"00000000-0000-0000-0000-{i:012d}"


def _ok(v):
    try:
        datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ")
        return True
    except (ValueError, TypeError):
        return False


def snapshot(r, key):
    return r.get(key), r.ttl(key)


@settings(max_examples=100, deadline=None)
@given(jobs=jobs_strategy, garbage_idx=st.sets(st.integers(0, 7), max_size=2), steps=steps_strategy)
def test_sweep_bounds(jobs, garbage_idx, steps):
    """Feature: scan-worker, Property 14: Recovery Sweep attempt bound"""
    r = fakeredis.FakeRedis(decode_responses=True)
    for i, j in enumerate(jobs):
        key = f"job:{jid(i)}"
        if i in garbage_idx:
            r.set(key, "{not json")
        else:
            r.set(key, json.dumps({
                "job_id": jid(i), "repo_url": "https://github.com/o/r", "status": j["status"],
                "attempts": j["attempts"], "started_at": j["started_at"], "created_at": j["created_at"],
            }))
        if j["ttl"]:
            r.expire(key, j["ttl"])
    keys = set(r.keys("job:*"))
    now = NOW
    for delta in steps:
        now += delta
        before = {k: snapshot(r, k) for k in keys}
        qbefore = r.lrange(QUEUE, 0, -1)
        recovery_sweep(r, now)
        assert set(r.keys("job:*")) == keys  # never creates a key
        qafter = r.lrange(QUEUE, 0, -1)
        assert qafter[: len(qbefore)] == qbefore
        pushed = qafter[len(qbefore):]
        assert len(pushed) == len(set(pushed))  # at most one push per id per sweep
        for pid in pushed:
            assert f"job:{pid}" in keys
        for k in keys:
            raw, ttl = before[k]
            try:
                d = json.loads(raw)
            except ValueError:
                assert snapshot(r, k) == before[k]
                continue
            if d["status"] in ("completed", "failed"):
                assert snapshot(r, k) == before[k]
            after = json.loads(r.get(k))
            assert after["attempts"] == d["attempts"]  # recovery never bumps attempts
            if d["status"] == "running" and d["attempts"] >= MAX_ATTEMPTS:
                assert after["status"] in ("running", "failed")  # never re-queued
                st_ts = datetime.strptime(d["started_at"], "%Y-%m-%dT%H:%M:%SZ") if _ok(d.get("started_at")) and _ok(d.get("created_at")) else None
                if st_ts is not None and now - st_ts.replace(tzinfo=timezone.utc).timestamp() >= 900:
                    assert after["status"] == "failed"


@settings(max_examples=100, deadline=None)
@given(
    start_age=st.sampled_from([0, 301, 5000]),
    pre_queued=st.booleans(),
    gaps=st.lists(st.integers(min_value=0, max_value=600), min_size=12, max_size=12),
)
def test_crash_loop_terminates_failed(start_age, pre_queued, gaps):
    """Feature: scan-worker, Property 14: Recovery Sweep attempt bound"""
    r = fakeredis.FakeRedis(decode_responses=True)
    job = jid(1)
    r.set(f"job:{job}", json.dumps({
        "job_id": job, "repo_url": "https://github.com/o/r", "status": "queued",
        "attempts": 0, "created_at": ts(start_age),
    }))
    r.expire(f"job:{job}", 5000)
    if pre_queued:
        r.rpush(QUEUE, job)
    now = NOW
    claims = 0
    for gap in gaps:
        recovery_sweep(r, now)
        while (popped := r.lpop(QUEUE)) is not None:
            assert popped == job
            c = claim_job(r, job, now=lambda t=now: datetime.fromtimestamp(t, timezone.utc))
            if c is not None:
                claims += 1  # worker "crashes" here, leaving the job running
        assert claims <= MAX_ATTEMPTS
        now += 900 + gap
        if json.loads(r.get(f"job:{job}"))["status"] == "failed":
            break
    recovery_sweep(r, now)
    final = json.loads(r.get(f"job:{job}"))
    assert final["status"] == "failed"
    assert claims <= MAX_ATTEMPTS
