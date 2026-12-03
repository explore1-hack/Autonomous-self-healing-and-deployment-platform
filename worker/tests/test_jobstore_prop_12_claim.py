"""Feature: scan-worker, Property 12: Exactly one claimant

**Validates: Requirements 3.4**
"""

import json
import threading

import fakeredis
from hypothesis import given, settings, strategies as st

from scanner_worker.jobstore import JOB_KEY_FMT, MAX_WATCH_RETRIES, claim_job

job_ids = st.text(alphabet="0123456789abcdef", min_size=8, max_size=32)
repo_urls = st.builds(
    lambda o, n: f"https://github.com/{o}/{n}",
    st.text(alphabet="abcdefghij", min_size=1, max_size=8),
    st.text(alphabet="abcdefghij", min_size=1, max_size=8),
)
created_ats = st.sampled_from(["2026-01-01T00:00:00Z", "2026-06-15T12:30:45Z"])
ttls = st.one_of(st.none(), st.integers(min_value=100, max_value=86400))


@st.composite
def queued_records(draw):
    rec = {
        "job_id": draw(job_ids),
        "repo_url": draw(repo_urls),
        "status": "queued",
        "created_at": draw(created_ats),
    }
    if draw(st.booleans()):  # optional Stage 2 fields
        rec["attempts"] = draw(st.integers(min_value=0, max_value=3))
        rec["findings"] = []
        rec["error"] = None
    return rec


def _setup(rec, ttl):
    server = fakeredis.FakeServer()
    admin = fakeredis.FakeRedis(server=server, decode_responses=True)
    key = JOB_KEY_FMT.format(job_id=rec["job_id"])
    admin.set(key, json.dumps(rec))
    if ttl is not None:
        admin.expire(key, ttl)
    return server, admin, key


def _check(rec, ttl, admin, key, results):
    winners = [c for c in results if c is not None]
    assert len(winners) == 1
    stored = json.loads(admin.get(key))
    assert stored["status"] == "running"
    assert stored["attempts"] == rec.get("attempts", 0) + 1
    assert winners[0].attempts == stored["attempts"]
    assert winners[0].started_at == stored["started_at"]
    if ttl is None:
        assert admin.ttl(key) == -1
    else:
        assert 0 < admin.ttl(key) <= ttl


# Threaded variant: real contention is possible but NOT guaranteed (depends on
# scheduling). It checks the invariant only; losers may return None either by
# seeing status=running or by exhausting MAX_WATCH_RETRIES.
@settings(max_examples=100, deadline=None)
@given(rec=queued_records(), ttl=ttls, n=st.integers(min_value=2, max_value=8))
def test_exactly_one_claimant_threaded(rec, ttl, n):
    server, admin, key = _setup(rec, ttl)
    barrier = threading.Barrier(n)
    results = [None] * n
    errors = []

    def run(i):
        client = fakeredis.FakeRedis(server=server, decode_responses=True)
        try:
            barrier.wait(timeout=10)
            results[i] = claim_job(client, rec["job_id"])
        except Exception as e:  # surfaced below
            errors.append(e)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)
    assert not errors
    _check(rec, ttl, admin, key, results)


# Deterministic variant: GUARANTEES real contention. Client B's whole claim is
# injected between client A's WATCH/GET and EXEC, so A's EXEC raises WatchError
# and A must retry, then see status=running and return None.
@settings(max_examples=100, deadline=None)
@given(rec=queued_records(), ttl=ttls, a_first=st.booleans())
def test_exactly_one_claimant_deterministic_interleaving(rec, ttl, a_first):
    server, admin, key = _setup(rec, ttl)
    a = fakeredis.FakeRedis(server=server, decode_responses=True)
    b = fakeredis.FakeRedis(server=server, decode_responses=True)
    inner = {}
    state = {"calls": 0}
    orig = a.pipeline

    def make(*args, **kw):
        pipe = orig(*args, **kw)
        real_execute = pipe.execute

        def execute(*ea, **ekw):
            state["calls"] += 1
            if state["calls"] == 1:
                inner["b"] = claim_job(b, rec["job_id"])
            return real_execute(*ea, **ekw)

        pipe.execute = execute
        return pipe

    a.pipeline = make
    inner_a = claim_job(a, rec["job_id"])
    assert state["calls"] >= 1 and state["calls"] <= MAX_WATCH_RETRIES
    _check(rec, ttl, admin, key, [inner_a, inner["b"]])
    assert inner_a is None and inner["b"] is not None
