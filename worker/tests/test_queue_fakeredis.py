"""Queue loop and startup tests with fakeredis and injected collaborators
(Req 1.1-1.7, 2.1-2.4, 8.4, 9.2, 13.1, 13.2, 14.3). No real subprocesses or signals."""

import json
import logging
import os

import fakeredis
import pytest
import redis

from scanner_worker import main as main_mod
from scanner_worker import queue as queue_mod
from scanner_worker.errors import INTERNAL_ERROR, ClassifiedErrorException, classified
from scanner_worker.runner import process_one_job

QKEY = "jobs:queue"
ID1 = "11111111-1111-4111-8111-111111111111"
ID2 = "22222222-2222-4222-8222-222222222222"
ID3 = "33333333-3333-4333-8333-333333333333"


@pytest.fixture
def r():
    return fakeredis.FakeRedis(decode_responses=True)


@pytest.fixture(autouse=True)
def _restore_logging():
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    yield
    root.handlers[:] = handlers
    root.setLevel(level)


def put_job(r, job_id, **over):
    rec = {
        "job_id": job_id,
        "repo_url": "https://github.com/o/r",
        "status": "queued",
        "created_at": "2026-01-02T00:00:00Z",
    }
    rec.update(over)
    r.set(f"job:{job_id}", json.dumps(rec))


def empty_queue_shutdown(r):
    return lambda: r.llen(QKEY) == 0


class ScriptedClient:
    """blpop follows a script: an Exception instance is raised, None returns None."""

    def __init__(self, script, on_done=None):
        self.script = list(script)
        self.on_done = on_done

    def blpop(self, key, timeout=0):
        if not self.script:
            self.on_done()
            return None
        step = self.script.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


# ---- malformed entries (1.5) ----

def test_malformed_entry_discarded_with_truncated_warning(r, caplog):
    long_entry = "x" * 100
    r.rpush(QKEY, long_entry, "not-a-uuid", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA")
    calls = []
    with caplog.at_level(logging.WARNING, logger="scanner_worker.queue"):
        rc = queue_mod.run_queue_loop(
            lambda: r, runner=lambda *a, **k: calls.append(a),
            sweep=lambda *a: None, shutdown=empty_queue_shutdown(r),
            last_sweep=queue_mod.time.monotonic(),
        )
    assert rc == 0 and calls == []
    msgs = [x.getMessage() for x in caplog.records if x.levelno == logging.WARNING]
    assert len(msgs) == 3
    assert "x" * 64 in msgs[0] and "x" * 65 not in msgs[0]
    assert "not-a-uuid" in msgs[1]


# ---- skipped jobs, no clone dir (2.4) ----

def test_expired_unparseable_and_non_queued_skipped_without_clone_dir(r, tmp_path):
    clones = tmp_path / "clones"
    r.set(f"job:{ID2}", "{not json")
    put_job(r, ID3, status="running")
    r.rpush(QKEY, ID1, ID2, ID3)  # ID1 has no key (expired)

    def boom(*a, **k):
        raise AssertionError("must not clone/scan")

    def runner(rr, jid, *, shutdown_requested):
        return process_one_job(
            rr, jid, shutdown_requested=shutdown_requested,
            clones_dir=str(clones), run_clone=boom, run_scans=boom,
        )

    rc = queue_mod.run_queue_loop(
        lambda: r, runner=runner, sweep=lambda *a: None,
        shutdown=empty_queue_shutdown(r), last_sweep=queue_mod.time.monotonic(),
    )
    assert rc == 0
    assert not clones.exists()
    assert json.loads(r.get(f"job:{ID3}"))["status"] == "running"


# ---- shutdown (1.4, 13.1, 13.2) ----

def test_idle_shutdown_returns_zero_within_one_blpop_timeout():
    flag = {"v": False}
    seen = []

    def on_done():
        flag["v"] = True

    class Idle:
        def blpop(self, key, timeout=0):
            seen.append(timeout)
            flag["v"] = True
            return None

    rc = queue_mod.run_queue_loop(
        lambda: Idle(), runner=lambda *a, **k: None, sweep=lambda *a: None,
        shutdown=lambda: flag["v"], last_sweep=queue_mod.time.monotonic(),
    )
    assert rc == 0
    assert seen == [queue_mod.BLPOP_TIMEOUT_SECONDS]


def test_flag_set_before_loop_returns_immediately():
    rc = queue_mod.run_queue_loop(
        lambda: pytest.fail("no client needed"), shutdown=lambda: True,
    )
    assert rc == 0


def test_shutdown_during_job_finishes_cleanup_and_does_not_pop_again(r, tmp_path):
    clones = tmp_path / "clones"
    put_job(r, ID1)
    put_job(r, ID2)
    r.rpush(QKEY, ID1, ID2)
    flag = {"v": False}
    cloned = []

    def fake_clone(url, clone_dir, **k):
        cloned.append(clone_dir)
        open(os.path.join(clone_dir, "f.txt"), "w").close()

    def fake_scans(clone_dir, **k):
        flag["v"] = True  # shutdown arrives mid-job
        raise ClassifiedErrorException(classified(INTERNAL_ERROR))

    results = []

    def runner(rr, jid, *, shutdown_requested):
        res = process_one_job(
            rr, jid, shutdown_requested=shutdown_requested,
            clones_dir=str(clones), run_clone=fake_clone, run_scans=fake_scans,
        )
        results.append(res)
        return res

    rc = queue_mod.run_queue_loop(
        lambda: r, runner=runner, sweep=lambda *a: None,
        shutdown=lambda: flag["v"], last_sweep=queue_mod.time.monotonic(),
    )
    assert rc == 0
    assert results == ["interrupted"]
    assert cloned and not os.path.exists(cloned[0])  # cleanup completed
    assert os.listdir(clones) == []
    assert r.lrange(QKEY, 0, -1) == [ID2]  # next id never popped


def test_signal_handler_sets_flag(monkeypatch):
    monkeypatch.setattr(queue_mod, "_shutdown_requested", False)
    assert queue_mod.shutdown_requested() is False
    queue_mod._handle_signal(15, None)
    assert queue_mod.shutdown_requested() is True


# ---- backoff (1.6, 1.7) ----

def test_redis_backoff_sequence_and_reset_after_success():
    err = redis.ConnectionError("down")
    flag = {"v": False}
    client = ScriptedClient([err] * 7 + [None] + [err] * 2, on_done=lambda: flag.update(v=True))
    sleeps = []
    queue_mod.run_queue_loop(
        lambda: client, runner=lambda *a, **k: None, sweep=lambda *a: None,
        shutdown=lambda: flag["v"], sleep=sleeps.append,
        last_sweep=queue_mod.time.monotonic(),
    )
    assert sleeps == [1, 2, 4, 8, 16, 30, 30, 1, 2]


def test_factory_connection_error_also_backs_off():
    calls = {"n": 0}
    sleeps = []

    def factory():
        calls["n"] += 1
        if calls["n"] > 3:
            raise KeyboardInterrupt  # not reached
        raise redis.ConnectionError("x")

    flag = {"v": False}

    def sleep(s):
        sleeps.append(s)
        if len(sleeps) == 3:
            flag["v"] = True

    queue_mod.run_queue_loop(
        factory, shutdown=lambda: flag["v"], sleep=sleep, last_sweep=0.0,
        clock=lambda: 0.0, sweep=lambda *a: None,
    )
    assert sleeps == [1, 2, 4]


# ---- one job at a time (1.2) ----

def test_runner_never_reentered(r):
    r.rpush(QKEY, ID1, ID2, ID3)
    state = {"in": False, "calls": []}

    def runner(rr, jid, *, shutdown_requested):
        assert state["in"] is False
        state["in"] = True
        state["calls"].append(jid)
        state["in"] = False

    queue_mod.run_queue_loop(
        lambda: r, runner=runner, sweep=lambda *a: None,
        shutdown=empty_queue_shutdown(r), last_sweep=queue_mod.time.monotonic(),
    )
    assert state["calls"] == [ID1, ID2, ID3]


# ---- recovery sweep scheduling (9.2) ----

def test_recovery_sweep_at_least_every_60_seconds():
    t = {"now": 0.0}
    sweeps = []
    flag = {"v": False}

    class Client:
        n = 0

        def blpop(self, key, timeout=0):
            t["now"] += 30.0
            Client.n += 1
            if Client.n >= 10:
                flag["v"] = True
            return None

    queue_mod.run_queue_loop(
        lambda: Client(), sweep=lambda rr, now: sweeps.append(t["now"]),
        shutdown=lambda: flag["v"], clock=lambda: t["now"], last_sweep=None,
        wall_clock=lambda: 1.0,
    )
    assert sweeps[0] == 0.0  # no prior sweep: immediately
    gaps = [b - a for a, b in zip(sweeps, sweeps[1:])]
    assert len(sweeps) >= 4 and all(g <= 60.0 for g in gaps)


def test_sweep_runs_between_jobs_not_during(r):
    t = {"now": 0.0}
    order = []
    r.rpush(QKEY, ID1, ID2)

    def runner(rr, jid, *, shutdown_requested):
        order.append(("job", jid))
        t["now"] += 61.0

    queue_mod.run_queue_loop(
        lambda: r, runner=runner, sweep=lambda rr, now: order.append(("sweep",)),
        shutdown=empty_queue_shutdown(r), clock=lambda: t["now"], last_sweep=0.0,
    )
    assert order == [("job", ID1), ("sweep",), ("job", ID2)]


# ---- startup (8.4, 13.x) ----

def _populate(work):
    (work / "clones" / "abc").mkdir(parents=True)
    (work / "clones" / "abc" / "f.py").write_text("x")
    (work / "clones" / "dead.purge").mkdir()
    (work / "tmp").mkdir()
    (work / "tmp" / "scratch.json").write_text("{}")
    (work / "stray.txt").write_text("s")
    (work / "home").mkdir()
    (work / "home" / "old").write_text("o")


DIRS = ("home", "cache", "config", "tmp", "clones")


def test_startup_purges_then_creates_dirs_then_sweeps_then_loops(tmp_path, monkeypatch, r):
    monkeypatch.setenv("REDIS_URL", "redis://example:6379/0")
    work = tmp_path / "work"
    _populate(work)
    events = []

    def snapshot():
        return sorted(os.listdir(work))

    def sweep(client, now):
        events.append(("sweep", snapshot()))

    def run_loop(factory, last_sweep=None):
        events.append(("loop", snapshot(), last_sweep))
        return 0

    factory_calls = []

    def factory():
        factory_calls.append(1)
        return r

    rc = main_mod.main(
        work_root=str(work), client_factory=factory, run_loop=run_loop,
        sweep=sweep, install_signals=False,
    )
    assert rc == 0
    assert [e[0] for e in events] == ["sweep", "loop"]
    for e in events:
        assert e[1] == sorted(DIRS)  # stray.txt purged, dirs recreated
    assert os.listdir(work / "clones") == []
    assert os.listdir(work / "tmp") == []
    assert os.listdir(work / "home") == []
    assert events[1][2] is not None  # sweep succeeded, timestamp passed on


def test_purge_happens_before_any_redis_pop(tmp_path, monkeypatch, r):
    monkeypatch.setenv("REDIS_URL", "redis://example:6379/0")
    work = tmp_path / "work"
    _populate(work)
    r.rpush(QKEY, ID1)
    seen = {}

    def run_loop(factory, last_sweep=None):
        seen["stray"] = (work / "stray.txt").exists()
        seen["clone"] = (work / "clones" / "abc").exists()
        seen["purge"] = (work / "clones" / "dead.purge").exists()
        seen["queue"] = factory().llen(QKEY)
        return 0

    main_mod.main(
        work_root=str(work), client_factory=lambda: r, run_loop=run_loop,
        sweep=lambda *a: None, install_signals=False,
    )
    assert seen == {"stray": False, "clone": False, "purge": False, "queue": 1}


def test_startup_sweep_redis_down_still_runs_loop(tmp_path, monkeypatch):
    monkeypatch.setenv("REDIS_URL", "redis://example:6379/0")

    def bad_sweep(*a):
        raise redis.ConnectionError("down")

    got = {}
    rc = main_mod.main(
        work_root=str(tmp_path / "w"), client_factory=lambda: object(),
        run_loop=lambda f, last_sweep=None: got.setdefault("ls", last_sweep) or 0,
        sweep=bad_sweep, install_signals=False,
    )
    assert rc == 0 and got["ls"] is None


def test_missing_redis_url_exits_1_without_url_in_log(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.delenv("redis_url", raising=False)
    work = tmp_path / "work"
    _populate(work)
    called = []
    rc = main_mod.main(
        work_root=str(work), client_factory=lambda: called.append(1),
        run_loop=lambda *a, **k: called.append(2), sweep=lambda *a: called.append(3),
        install_signals=False,
    )
    out = capsys.readouterr().out
    assert rc == 1 and called == []
    assert "redis://" not in out and "://" not in out
    assert (work / "stray.txt").exists()  # nothing touched before config check
