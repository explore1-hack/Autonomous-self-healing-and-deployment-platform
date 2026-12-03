"""Feature: scan-worker, Property 13: TTL preserved, no resurrection

**Validates: Requirements 3.7, 3.8**

Why a RuleBasedStateMachine: the property is about arbitrary interleavings of
claim / finish / delete / expiry, and a model (status, claim handle, last
observed value) makes each step's postcondition easy to state.

Expiry is real: the key gets PEXPIRE 1 ms and we sleep briefly, so fakeredis
itself expires it (no time mocking, no modelling as deletion). Keys with a
short generated TTL may also expire naturally mid-run; the model resyncs
`exists` from Redis at the start of every step, which is only allowed to go
from existing to gone, never the other way (checked in an invariant).
"""

import json
import time

import fakeredis
from hypothesis import settings, strategies as st
from hypothesis.stateful import RuleBasedStateMachine, initialize, invariant, rule

from scanner_worker.jobstore import (
    JOB_KEY_FMT,
    JOB_TTL_SECONDS,
    Claim,
    Completed,
    Failed,
    claim_job,
    finish_job,
)

JOB_ID = "abcdef0123456789"
KEY = JOB_KEY_FMT.format(job_id=JOB_ID)
TERMINAL_MIN = JOB_TTL_SECONDS - 60  # (86340, 86400]

ttls = st.one_of(st.none(), st.integers(min_value=1, max_value=86400))


class TtlMachine(RuleBasedStateMachine):
    @initialize(ttl=ttls)
    def setup(self, ttl):
        self.r = fakeredis.FakeRedis(decode_responses=True)
        self.r.set(
            KEY,
            json.dumps(
                {
                    "job_id": JOB_ID,
                    "repo_url": "https://github.com/o/n",
                    "status": "queued",
                    "created_at": "2026-01-01T00:00:00Z",
                }
            ),
        )
        if ttl is not None:
            self.r.expire(KEY, ttl)
        self.status = "queued"
        self.claim: Claim | None = None
        self.gone = False  # once True, must stay True

    def _sync(self):
        if not self.r.exists(KEY):
            self.gone = True

    def _assert_not_resurrected(self):
        if self.gone:
            assert self.r.exists(KEY) == 0

    @rule()
    def do_claim(self):
        self._sync()
        before_ttl = self.r.ttl(KEY)
        had_ttl = before_ttl >= 0
        c = claim_job(self.r, JOB_ID)
        if self.gone:
            assert c is None
            self._assert_not_resurrected()
            return
        if c is None:
            # not queued (or key expired between sync and claim)
            if self.r.exists(KEY):
                assert self.status != "queued"
            else:
                self.gone = True
            return
        assert self.status == "queued"
        self.status, self.claim = "running", c
        after = self.r.ttl(KEY)
        if had_ttl:
            assert 0 < after <= before_ttl
        else:
            assert after == -1

    def _finish(self, outcome, terminal):
        self._sync()
        before_raw, before_ttl = self.r.get(KEY), self.r.ttl(KEY)
        claim = self.claim or Claim(attempts=1, started_at="2026-01-01T00:00:00Z")
        ok = finish_job(self.r, JOB_ID, claim, outcome)
        if self.gone:
            assert ok is False
            self._assert_not_resurrected()
            return
        if ok:
            assert self.status == "running" and self.claim is not None
            self.status = terminal
            assert JOB_TTL_SECONDS - 60 < self.r.ttl(KEY) <= JOB_TTL_SECONDS
        elif self.r.exists(KEY):
            assert self.r.get(KEY) == before_raw
            if before_ttl == -1:
                assert self.r.ttl(KEY) == -1
            else:
                assert 0 < self.r.ttl(KEY) <= before_ttl
        else:
            self.gone = True

    @rule()
    def finish_completed(self):
        self._finish(Completed(findings=[], findings_truncated=False, findings_summary={}), "completed")

    @rule()
    def finish_failed(self):
        self._finish(Failed(error="internal_error: boom", error_code="internal_error"), "failed")

    @rule()
    def stale_finish(self):
        self._sync()
        before_raw, before_ttl = self.r.get(KEY), self.r.ttl(KEY)
        stale = Claim(attempts=99, started_at="1999-01-01T00:00:00Z")
        assert finish_job(self.r, JOB_ID, stale, Failed(error="x: y")) is False
        assert self.r.get(KEY) == before_raw
        if before_raw is not None:
            after = self.r.ttl(KEY)
            if before_ttl == -1:
                assert after == -1
            else:
                assert after != -1 and after <= before_ttl
        else:
            assert self.r.exists(KEY) == 0

    @rule()
    def delete_key(self):
        self.r.delete(KEY)
        self.gone = True

    @rule()
    def expire_key(self):
        if self.r.exists(KEY):
            self.r.pexpire(KEY, 1)
            time.sleep(0.01)
        assert self.r.exists(KEY) == 0
        self.gone = True

    @invariant()
    def never_resurrected(self):
        if hasattr(self, "gone"):
            self._assert_not_resurrected()


TestTtlPreservedNoResurrection = TtlMachine.TestCase
TestTtlPreservedNoResurrection.settings = settings(
    max_examples=100, stateful_step_count=15, deadline=None
)
