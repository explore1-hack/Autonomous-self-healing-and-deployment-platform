"""AI service: Redis client timeouts and silent skipping of non-record job keys."""
import logging

import fakeredis

from ai_triage import service
from ai_triage.config import BLPOP_TIMEOUT_SECONDS
from ai_triage.recovery import recovery_sweep


def test_client_timeouts_exceed_blpop_timeout():
    c = service._default_redis_factory("redis://localhost:6379/0")
    kw = c.connection_pool.connection_kwargs
    assert kw["socket_timeout"] == BLPOP_TIMEOUT_SECONDS + 10 > BLPOP_TIMEOUT_SECONDS
    assert kw["socket_connect_timeout"] == 5
    assert kw["health_check_interval"] == 30
    assert kw["decode_responses"] is True


def test_sweep_skips_snippet_and_nested_keys_silently(caplog):
    r = fakeredis.FakeRedis(decode_responses=True)
    r.set("job:abc:snippets", "[]")
    r.set("job:abc:x:y", "garbage")
    with caplog.at_level(logging.DEBUG):
        assert recovery_sweep(r, 0.0) == 0
    assert not caplog.records
