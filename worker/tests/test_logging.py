"""JSON log formatter tests (Req 14.3, 13.x: no REDIS_URL in output)."""

import json
import logging

import redis

from scanner_worker import main as main_mod
from scanner_worker.logging_setup import JsonFormatter

JOB_ID = "11111111-1111-4111-8111-111111111111"


def fmt(msg="hello", level=logging.INFO, **extra):
    rec = logging.makeLogRecord({"msg": msg, "levelno": level, "levelname": logging.getLevelName(level)})
    for k, v in extra.items():
        setattr(rec, k, v)
    return JsonFormatter().format(rec)


def test_one_json_object_per_line_with_core_fields():
    line = fmt("a message", logging.WARNING)
    assert "\n" not in line
    obj = json.loads(line)
    assert obj["level"] == "WARNING" and obj["message"] == "a message"
    assert obj["timestamp"].endswith("Z")
    assert "job_id" not in obj


def test_multiline_message_stays_single_line():
    line = fmt("a\nb")
    assert "\n" not in line and json.loads(line)["message"] == "a\nb"


def test_job_id_included_when_given():
    assert json.loads(fmt(job_id=JOB_ID))["job_id"] == JOB_ID


def test_status_change_fields():
    obj = json.loads(
        fmt("job status changed", job_id=JOB_ID, prev_status="running",
            new_status="failed", error_code="clone_failed")
    )
    assert obj["job_id"] == JOB_ID
    assert (obj["prev_status"], obj["new_status"], obj["error_code"]) == (
        "running", "failed", "clone_failed",
    )


def test_status_change_error_code_null_when_absent():
    obj = json.loads(fmt("x", job_id=JOB_ID, prev_status="queued", new_status="running"))
    assert obj["error_code"] is None


def test_redis_url_never_in_output(tmp_path, monkeypatch, capsys):
    secret = "redis://user:s3cretpw@secret-host:6379/0"
    monkeypatch.setenv("REDIS_URL", secret)
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    try:
        for exc in (redis.ConnectionError(secret), RuntimeError(secret)):
            def bad(*a, _e=exc):
                raise _e

            main_mod.main(
                work_root=str(tmp_path / "w"), client_factory=lambda: object(),
                run_loop=lambda f, last_sweep=None: 0, sweep=bad, install_signals=False,
            )
        out = capsys.readouterr().out
    finally:
        root.handlers[:] = handlers
        root.setLevel(level)
    assert "s3cretpw" not in out and "secret-host" not in out
