"""Cleanup tests for the per-job runner.

**Property 16: Cleanup always runs**

**Validates: Requirements 8.1, 8.2, 8.3, 8.5**
"""

import json
import logging
import os
from unittest import mock

import fakeredis
import pytest

from scanner_worker import main as main_mod
from scanner_worker import runner
from scanner_worker.errors import ClassifiedErrorException, classified

JOB_ID = "11111111-1111-1111-1111-111111111111"
KEY = f"job:{JOB_ID}"
URL = "https://github.com/owner/repo"


@pytest.fixture
def r():
    return fakeredis.FakeRedis(decode_responses=True)


@pytest.fixture
def dirs(tmp_path):
    clones = tmp_path / "clones"
    tmp = tmp_path / "tmp"
    clones.mkdir()
    tmp.mkdir()
    return clones, tmp


def put(r, **over):
    rec = {"job_id": JOB_ID, "repo_url": URL, "status": "queued",
           "created_at": "2026-01-02T00:00:00Z"}
    rec.update(over)
    r.set(KEY, json.dumps(rec))


def get(r):
    return json.loads(r.get(KEY))


def fake_clone(record, clone_dir, **kw):
    with open(os.path.join(clone_dir, "a.py"), "w") as f:
        f.write("x = 1\n")


def ok_scans(clone_dir, **kw):
    with open(os.path.join(clone_dir, "marker"), "w") as f:
        f.write("scan")
    return {"results": []}, {"Results": []}


def raising(exc):
    def _f(*a, **kw):
        raise exc
    return _f


def clone_raises(exc):
    def _f(record, clone_dir, **kw):
        fake_clone(record, clone_dir)
        raise exc
    return _f


def scans_raises(exc):
    def _f(clone_dir, **kw):
        ok_scans(clone_dir)
        raise exc
    return _f


CASES = [
    ("success", fake_clone, ok_scans, "completed", None),
    ("repo_not_found", clone_raises(ClassifiedErrorException(classified("repo_not_found"))),
     ok_scans, "failed", "repo_not_found"),
    ("clone_timeout", clone_raises(ClassifiedErrorException(classified("clone_timeout"))),
     ok_scans, "failed", "clone_timeout"),
    ("scan_timeout", fake_clone,
     scans_raises(ClassifiedErrorException(classified("scan_timeout"))),
     "failed", "scan_timeout"),
    ("unexpected", fake_clone, scans_raises(RuntimeError("boom")),
     "failed", "internal_error"),
]


@pytest.fixture
def order(monkeypatch):
    calls = []
    real_remove, real_finish = runner.remove_clone_dir, runner.finish_job

    def remove(path, job_id):
        res = real_remove(path, job_id)
        calls.append(("remove", path, os.path.exists(path)))
        return res

    def finish(*a, **kw):
        calls.append(("finish",))
        return real_finish(*a, **kw)

    monkeypatch.setattr(runner, "remove_clone_dir", remove)
    monkeypatch.setattr(runner, "finish_job", finish)
    return calls


@pytest.mark.parametrize("name,rc,rs,result,code", CASES, ids=[c[0] for c in CASES])
def test_cleanup_before_finish(r, dirs, order, name, rc, rs, result, code):
    clones, tmp = dirs
    put(r)
    out = runner.process_one_job(
        r, JOB_ID, clones_dir=str(clones), tmp_dir=str(tmp), run_clone=rc, run_scans=rs
    )
    assert out == result
    assert list(clones.iterdir()) == []
    kinds = [c[0] for c in order]
    assert kinds == ["remove", "finish"]
    assert order[0][2] is False  # directory gone when finish_job is reached
    rec = get(r)
    assert rec["status"] == result
    if code:
        assert rec["error"].startswith(f"{code}:")


def test_rmtree_failure_renames_to_purge_and_logs(r, dirs, monkeypatch, caplog):
    clones, tmp = dirs
    put(r)
    def deny(path, *a, **kw):
        if os.path.basename(str(path)).startswith(("clone", "tmp")) or str(path).startswith(str(clones)):
            if not str(path).endswith(".git"):
                raise OSError("denied")

    with mock.patch("shutil.rmtree", side_effect=deny):
        with caplog.at_level(logging.ERROR, logger="scanner_worker.runner"):
            out = runner.process_one_job(
                r, JOB_ID, clones_dir=str(clones), tmp_dir=str(tmp),
                run_clone=fake_clone, run_scans=ok_scans,
            )
    assert out == "completed"
    entries = list(clones.iterdir())
    assert len(entries) == 1 and entries[0].name.endswith(".purge")
    errs = [x for x in caplog.records if x.levelno == logging.ERROR]
    assert errs and any(getattr(x, "job_id", None) == JOB_ID for x in errs)

    # Startup purge removes the leftover (rmtree is unpatched again here).
    work_root = clones.parent
    main_mod.purge_work_dir(str(work_root))
    assert not entries[0].exists()


def test_skipped_jobs_create_no_clone_dir(r, dirs):
    clones, tmp = dirs
    kw = dict(clones_dir=str(clones), tmp_dir=str(tmp), run_clone=fake_clone, run_scans=ok_scans)
    assert runner.process_one_job(r, JOB_ID, **kw) is None  # missing key
    for status in ("running", "completed", "failed"):
        put(r, status=status)
        assert runner.process_one_job(r, JOB_ID, **kw) is None
    assert list(clones.iterdir()) == []


def test_shutdown_removes_clone_and_leaves_running(r, dirs):
    clones, tmp = dirs
    put(r)
    flag = {"on": False}

    def clone_then_shutdown(record, clone_dir, **kw):
        fake_clone(record, clone_dir)
        flag["on"] = True
        raise ClassifiedErrorException(classified("internal_error"))

    out = runner.process_one_job(
        r, JOB_ID, clones_dir=str(clones), tmp_dir=str(tmp),
        run_clone=clone_then_shutdown, run_scans=ok_scans,
        shutdown_requested=lambda: flag["on"],
    )
    assert out == "interrupted"
    assert list(clones.iterdir()) == []
    assert get(r)["status"] == "running"


def test_capture_snippets_failure_does_not_fail_job(r, dirs, monkeypatch):
    clones, tmp = dirs
    put(r)

    def boom(*a, **kw):
        raise RuntimeError("snippet boom")

    monkeypatch.setattr(runner, "capture_snippets", boom)
    semgrep = {"results": [{
        "check_id": "r", "path": "a.py", "start": {"line": 1},
        "extra": {"severity": "ERROR", "message": "m"},
    }]}

    def scans(clone_dir, **kw):
        return semgrep, {"Results": []}

    out = runner.process_one_job(
        r, JOB_ID, clones_dir=str(clones), tmp_dir=str(tmp), run_clone=fake_clone, run_scans=scans
    )
    assert out == "completed"
    rec = get(r)
    assert rec["status"] == "completed"
    assert rec["ai_status"] in ("pending", "skipped")
    if rec["ai_status"] == "pending":
        assert json.loads(r.get(f"{KEY}:snippets")) == {"version": 1, "snippets": []}
