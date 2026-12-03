"""Unit tests for run_scans subprocess handling (fake Popen, no real tools).

Validates: Requirements 6.2-6.6, 6.8, 6.9, 14.2
"""
import json
import os

import pytest

from scanner_worker import clone, scanners
from scanner_worker.errors import (
    INTERNAL_ERROR,
    SCAN_ERROR,
    SCAN_TIMEOUT,
    ClassifiedErrorException,
)
from scanner_worker.normalizer import normalize_with_summary

TARGET = "/work/clones/clone-abc"


class FakeProc:
    def __init__(self, returncode=0, polls=0):
        self.pid = 4242
        self.returncode = None
        self._final = returncode
        self._polls = polls
        self.killed = False

    def poll(self):
        if self._polls <= 0:
            self.returncode = self._final
            return self.returncode
        self._polls -= 1
        return None

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        return self.returncode


class FakePopen:
    """Writes the tool's --output file from argv, like the real tools do."""

    def __init__(self, plans):
        # plans: {"semgrep": dict(payload=..., returncode=0, polls=0, write=True)}
        self.plans = plans
        self.calls = []
        self.procs = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        plan = self.plans[argv[0]]
        if plan.get("write", True):
            out = argv[argv.index("--output") + 1]
            payload = plan.get("payload", {"results": []})
            with open(out, "wb") as f:
                f.write(payload if isinstance(payload, bytes) else json.dumps(payload).encode())
        proc = FakeProc(plan.get("returncode", 0), plan.get("polls", 0))
        self.procs.append(proc)
        return proc


class FakeClock:
    def __init__(self, step=0.0):
        self.t = 0.0
        self.step = step

    def __call__(self):
        v = self.t
        self.t += self.step
        return v


@pytest.fixture(autouse=True)
def _no_real_killpg(monkeypatch):
    # Never signal a real process group for the fake pid; fall back to proc.kill().
    monkeypatch.setattr(clone, "_killpg", None)


def _plans(**over):
    plans = {"semgrep": {"payload": {"results": [], "errors": []}},
             "trivy": {"payload": {"Results": []}}}
    for k, v in over.items():
        plans[k] = v
    return plans


def _run(tmp_path, plans, **kw):
    popen = FakePopen(plans)
    kw.setdefault("sleep", lambda s: None)
    kw.setdefault("clock", FakeClock())
    result = scanners.run_scans(TARGET, tmp_dir=str(tmp_path), popen=popen, **kw)
    return popen, result


def _fails(tmp_path, plans, **kw):
    popen = FakePopen(plans)
    kw.setdefault("sleep", lambda s: None)
    kw.setdefault("clock", FakeClock())
    with pytest.raises(ClassifiedErrorException) as ei:
        scanners.run_scans(TARGET, tmp_dir=str(tmp_path), popen=popen, **kw)
    return popen, ei.value


def test_exact_argv_and_env(tmp_path, monkeypatch):
    monkeypatch.setenv("REDIS_URL", "redis://secret-host:6379/0")
    popen, _ = _run(tmp_path, _plans())
    (sg_argv, sg_kw), (tv_argv, tv_kw) = popen.calls
    assert sg_argv == [
        "semgrep", "scan", "--config", "/opt/semgrep-rules", "--json",
        "--metrics=off", "--disable-version-check", "--no-git-ignore",
        "--timeout", "10", "--max-target-bytes", "5000000", "--jobs", "1",
        "--output", str(tmp_path / "job-semgrep.json"), TARGET,
    ]
    assert tv_argv == [
        "trivy", "fs", "--cache-dir", "/opt/trivy-db", "--cache-backend", "memory",
        "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
        "--offline-scan", "--scanners", "vuln,secret,misconfig",
        "--format", "json", "--quiet", "--disable-telemetry",
        "--skip-version-check", "--no-progress",
        "--output", str(tmp_path / "job-trivy.json"), TARGET,
    ]
    assert sg_kw["env"] == {**clone.base_env(), "SEMGREP_SEND_METRICS": "off"}
    assert tv_kw["env"] == clone.base_env()
    for kw in (sg_kw, tv_kw):
        assert kw["env"]["TMPDIR"] == "/work/tmp"
        assert "REDIS_URL" not in kw["env"]
        assert "redis://secret-host:6379/0" not in kw["env"].values()
    assert "SEMGREP_SEND_METRICS" not in tv_kw["env"]


def test_shell_false_and_new_session(tmp_path):
    popen, _ = _run(tmp_path, _plans())
    for _, kw in popen.calls:
        assert kw.get("shell") is not True
        if hasattr(os, "killpg"):
            assert kw["start_new_session"] is True


def test_sequential_semgrep_before_trivy(tmp_path):
    popen, _ = _run(tmp_path, _plans())
    assert [c[0][0] for c in popen.calls] == ["semgrep", "trivy"]


def test_trivy_not_started_if_semgrep_fails(tmp_path):
    popen, exc = _fails(tmp_path, _plans(semgrep={"returncode": 2}))
    assert [c[0][0] for c in popen.calls] == ["semgrep"]
    assert exc.error.code == SCAN_ERROR


@pytest.mark.parametrize("tool,name", [("semgrep", "Semgrep"), ("trivy", "Trivy")])
def test_timeout_kills_and_names_tool(tmp_path, tool, name):
    plans = _plans(**{tool: {"polls": 10**9}})
    popen, exc = _fails(tmp_path, plans, clock=FakeClock(step=100.0))
    assert exc.error.code == SCAN_TIMEOUT
    assert name in exc.error.message
    assert popen.procs[-1].killed


@pytest.mark.parametrize("code", [0, 1])
def test_semgrep_ok_exit_codes(tmp_path, code):
    _, (sg, tv) = _run(tmp_path, _plans(semgrep={"returncode": code, "payload": {"results": []}}))
    assert sg == {"results": []}


@pytest.mark.parametrize(
    "tool,name,plan",
    [
        ("semgrep", "Semgrep", {"returncode": 2}),
        ("trivy", "Trivy", {"returncode": 1}),
        ("trivy", "Trivy", {"returncode": 2}),
    ],
)
def test_bad_exit_code_is_scan_error(tmp_path, tool, name, plan):
    _, exc = _fails(tmp_path, _plans(**{tool: plan}))
    assert exc.error.code == SCAN_ERROR
    msg = exc.error.message
    assert name in msg
    assert "/" not in msg and "redis" not in msg.lower()
    assert str(tmp_path) not in str(exc)


@pytest.mark.parametrize(
    "plan",
    [
        {"payload": b"{not json"},
        {"payload": b"[1, 2]"},
        {"payload": b'"str"'},
        {"payload": b""},
        {"write": False},
    ],
)
@pytest.mark.parametrize("tool,name", [("semgrep", "Semgrep"), ("trivy", "Trivy")])
def test_bad_output_is_scan_error(tmp_path, tool, name, plan):
    _, exc = _fails(tmp_path, _plans(**{tool: plan}))
    assert exc.error.code == SCAN_ERROR
    assert name in exc.error.message


@pytest.mark.parametrize("tool,name", [("semgrep", "Semgrep"), ("trivy", "Trivy")])
def test_output_over_cap_is_scan_error(tmp_path, monkeypatch, tool, name):
    monkeypatch.setattr(scanners, "OUTPUT_CAP_BYTES", 64)
    big = {"results": ["x" * 200]}
    _, exc = _fails(tmp_path, _plans(**{tool: {"payload": big}}))
    assert exc.error.code == SCAN_ERROR
    assert name in exc.error.message


def test_one_tool_failing_returns_no_findings(tmp_path):
    popen = FakePopen(_plans(trivy={"returncode": 1}))
    with pytest.raises(ClassifiedErrorException):
        scanners.run_scans(TARGET, tmp_dir=str(tmp_path), popen=popen,
                           sleep=lambda s: None, clock=FakeClock())
    assert len(popen.calls) == 2  # semgrep succeeded, trivy failed; nothing returned


def test_both_empty_returns_raw_dicts_and_normalizes_to_empty(tmp_path):
    _, (sg, tv) = _run(tmp_path, _plans())
    assert sg == {"results": [], "errors": []}
    assert tv == {"Results": []}
    findings, truncated, summary = normalize_with_summary(sg, tv, TARGET)
    assert findings == []
    assert truncated is False


def test_output_files_removed_after_success_and_failure(tmp_path):
    _run(tmp_path, _plans())
    assert list(tmp_path.iterdir()) == []
    _fails(tmp_path, _plans(trivy={"returncode": 1}))
    assert list(tmp_path.iterdir()) == []
    _fails(tmp_path, _plans(semgrep={"payload": b"garbage"}))
    assert list(tmp_path.iterdir()) == []


def test_shutdown_kills_and_internal_error(tmp_path):
    popen, exc = _fails(
        tmp_path, _plans(semgrep={"polls": 10**9}), shutdown_requested=lambda: True
    )
    assert exc.error.code == INTERNAL_ERROR
    assert popen.procs[0].killed
    assert len(popen.calls) == 1
    assert list(tmp_path.iterdir()) == []
