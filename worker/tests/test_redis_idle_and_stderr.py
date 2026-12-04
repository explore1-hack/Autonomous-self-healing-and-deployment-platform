"""Redis client timeouts, idle BLPOP timeouts, snippet-key skipping, stderr scrubbing."""
import logging

import fakeredis
import redis

from scanner_worker import queue as queue_mod
from scanner_worker import recovery as recovery_mod
from scanner_worker import runner as runner_mod
from scanner_worker.config import BLPOP_TIMEOUT_SECONDS


class Scripted:
    def __init__(self, script, on_done):
        self.script, self.on_done = list(script), on_done

    def blpop(self, key, timeout=0):
        if not self.script:
            self.on_done()
            return None
        step = self.script.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


def test_client_timeouts_exceed_blpop_timeout():
    c = queue_mod.make_redis_client("redis://localhost:6379/0")
    kw = c.connection_pool.connection_kwargs
    assert kw["socket_timeout"] == BLPOP_TIMEOUT_SECONDS + 10 > BLPOP_TIMEOUT_SECONDS
    assert kw["socket_connect_timeout"] == 5
    assert kw["health_check_interval"] == 30
    assert kw["decode_responses"] is True


def test_blpop_timeout_is_idle_poll_without_backoff():
    flag = {"v": False}
    client = Scripted([redis.TimeoutError("t")] * 3, lambda: flag.update(v=True))
    sleeps = []
    queue_mod.run_queue_loop(
        lambda: client, runner=lambda *a, **k: None, sweep=lambda *a: None,
        shutdown=lambda: flag["v"], sleep=sleeps.append,
        last_sweep=queue_mod.time.monotonic(),
    )
    assert sleeps == []


def test_sweep_skips_snippet_and_nested_keys_silently(caplog):
    r = fakeredis.FakeRedis(decode_responses=True)
    r.set("job:abc:snippets", "[]")
    r.set("job:abc:x:y", "garbage")
    with caplog.at_level(logging.DEBUG):
        summary = recovery_mod.recovery_sweep(r, 0.0)
    assert summary.skipped == 0
    assert not caplog.records


def test_scrub_stderr_paths_credentials_and_tail():
    text = (
        "A" * 600
        + " fatal: https://user:hunter2@github.com/o/r /work/clones/x /opt/y /tmp/z /app/q"
    )
    out = runner_mod.scrub_stderr(text)
    assert len(out) <= 500
    for bad in ("hunter2", "user:", "/work", "/opt", "/tmp", "/app"):
        assert bad not in out
    assert "<path>" in out and "https://github.com/o/r" in out


def test_runner_log_stderr_logs_sanitized_warning(caplog, tmp_path):
    r = fakeredis.FakeRedis(decode_responses=True)
    import json

    jid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    r.set(f"job:{jid}", json.dumps({
        "job_id": jid, "repo_url": "https://github.com/o/r", "status": "queued",
        "created_at": "2026-01-02T00:00:00Z",
    }))

    def fake_clone(url, d, *, log_stderr=None, **k):
        log_stderr("git", "boom https://u:pw@github.com/o/r in /work/clones/c")

    def fake_scans(d, **k):
        return None, None

    with caplog.at_level(logging.WARNING, logger="scanner_worker.runner"):
        runner_mod.process_one_job(
            r, jid, clones_dir=str(tmp_path), run_clone=fake_clone, run_scans=fake_scans,
        )
    rec = [x for x in caplog.records if "tool stderr" in x.getMessage()]
    assert rec and rec[0].job_id == jid and rec[0].tool == "git"
    msg = rec[0].getMessage()
    assert "pw@" not in msg and "/work" not in msg and "<path>" in msg
    assert "boom" in msg
    assert "boom" not in r.get(f"job:{jid}")
