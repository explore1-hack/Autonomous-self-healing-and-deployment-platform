"""Unit tests for run_clone subprocess handling (fake Popen, no real git).

Validates: Requirements 4.1, 4.2, 4.4-4.8, 5.3-5.5, 5.10, 5.11, 14.2
"""
import os
import subprocess
import sys

import pytest

from scanner_worker import clone
from scanner_worker.errors import (
    CLONE_TIMEOUT,
    INTERNAL_ERROR,
    INVALID_URL,
    REPO_NOT_FOUND,
    REPO_PRIVATE,
    ClassifiedErrorException,
    format_error,
)

URL = "https://github.com/owner/repo"


class FakeProc:
    def __init__(self, returncode=0, stderr=b"", polls_before_exit=0, err_file=None):
        self.pid = 4242
        self.returncode = None
        self._final = returncode
        self._stderr = stderr
        self._polls = polls_before_exit
        self.err_file = err_file
        self.killed = False

    def poll(self):
        if self._polls <= 0:
            self.returncode = self._final
            if self.err_file is not None and self._stderr:
                self.err_file.write(self._stderr)
            return self.returncode
        self._polls -= 1
        return None

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        return self.returncode


class PopenRecorder:
    def __init__(self, **proc_kwargs):
        self.proc_kwargs = proc_kwargs
        self.calls = []
        self.proc = None

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        self.proc = FakeProc(err_file=kwargs.get("stderr"), **self.proc_kwargs)
        return self.proc


class FakeClock:
    def __init__(self, step=0.0):
        self.t = 0.0
        self.step = step

    def __call__(self):
        v = self.t
        self.t += self.step
        return v


def _run(popen, tmp_path, **kw):
    kw.setdefault("sleep", lambda s: None)
    kw.setdefault("clock", FakeClock())
    clone.run_clone(URL, str(tmp_path / "dest"), popen=popen, **kw)


def _code(popen, tmp_path, **kw):
    with pytest.raises(ClassifiedErrorException) as ei:
        _run(popen, tmp_path, **kw)
    return ei.value


def _err_obj(exc):
    for attr in ("error", "classified", "err"):
        if hasattr(exc, attr):
            return getattr(exc, attr)
    return exc.args[0]


def test_argv_env_and_flags(tmp_path, monkeypatch):
    monkeypatch.setenv("REDIS_URL", "redis://secret-host:6379/0")
    popen = PopenRecorder()
    dest = str(tmp_path / "dest")
    clone.run_clone(URL, dest, popen=popen, sleep=lambda s: None, clock=FakeClock())
    argv, kw = popen.calls[0]
    assert argv == [
        "git",
        "-c", "core.hooksPath=/dev/null",
        "-c", "credential.helper=",
        "-c", "protocol.allow=never",
        "-c", "protocol.https.allow=always",
        "-c", "core.symlinks=false",
        "clone", "--depth", "1", "--single-branch", "--no-tags",
        "--no-recurse-submodules", "--", URL, dest,
    ]
    assert argv[argv.index("--") + 1] == URL
    assert kw["env"] == {
        "HOME": "/work/home",
        "XDG_CACHE_HOME": "/work/cache",
        "XDG_CONFIG_HOME": "/work/config",
        "TMPDIR": "/work/tmp",
        "PATH": clone.CLONE_ENV["PATH"],
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_ALLOW_PROTOCOL": "https",
    }
    assert "REDIS_URL" not in kw["env"]
    assert kw["shell"] is False
    assert kw["stdin"] == subprocess.DEVNULL
    if hasattr(os, "killpg"):
        assert kw["start_new_session"] is True
    else:
        assert "start_new_session" not in kw


def test_invalid_url_never_spawns(tmp_path):
    popen = PopenRecorder()
    with pytest.raises(ClassifiedErrorException) as ei:
        clone.run_clone("http://github.com/o/r", str(tmp_path), popen=popen)
    assert _err_obj(ei.value).code == INVALID_URL
    assert popen.calls == []


def test_timeout_kills_process_group(tmp_path, monkeypatch):
    killed = []
    monkeypatch.setattr(clone, "_killpg", lambda pid, sig: killed.append((pid, sig)))
    popen = PopenRecorder(polls_before_exit=10**6)
    exc = _code(popen, tmp_path, clock=FakeClock(step=60.0))
    assert _err_obj(exc).code == CLONE_TIMEOUT
    assert [p for p, _ in killed] == [4242, 4242]
    assert killed[0][1] == clone._SIGTERM and killed[1][1] == clone._SIGKILL


def test_timeout_kill_fallback_without_killpg(tmp_path, monkeypatch):
    monkeypatch.setattr(clone, "_killpg", None)
    popen = PopenRecorder(polls_before_exit=10**6)
    exc = _code(popen, tmp_path, clock=FakeClock(step=60.0))
    assert _err_obj(exc).code == CLONE_TIMEOUT
    assert popen.proc.killed is True


def test_shutdown_kills_and_internal_error(tmp_path, monkeypatch):
    killed = []
    monkeypatch.setattr(clone, "_killpg", lambda pid, sig: killed.append(sig))
    popen = PopenRecorder(polls_before_exit=10**6)
    exc = _code(popen, tmp_path, shutdown_requested=lambda: True)
    assert _err_obj(exc).code == INTERNAL_ERROR
    assert len(killed) == 2


@pytest.mark.parametrize(
    "stderr,code",
    [
        (b"fatal: repository 'https://github.com/o/r/' not found\nRepository not found.", REPO_NOT_FOUND),
        (b"fatal: could not read Username for 'https://github.com'", REPO_PRIVATE),
        (b"fatal: terminal prompts disabled", REPO_PRIVATE),
        (b"remote: Authentication failed for repo", REPO_PRIVATE),
        (b"fatal: something weird happened", INTERNAL_ERROR),
        (b"git: command not found", INTERNAL_ERROR),
        (b"", INTERNAL_ERROR),
    ],
)
def test_stderr_classification(tmp_path, stderr, code):
    popen = PopenRecorder(returncode=128, stderr=stderr)
    exc = _code(popen, tmp_path)
    assert _err_obj(exc).code == code


def test_classify_git_stderr_direct():
    c = clone.classify_git_stderr
    assert c("Repository not found") == REPO_NOT_FOUND
    assert c("REPOSITORY NOT FOUND") == REPO_NOT_FOUND
    assert c("could not read Username") == REPO_PRIVATE
    assert c("terminal prompts disabled") == REPO_PRIVATE
    assert c("Authentication failed") == REPO_PRIVATE
    assert c("boom") == INTERNAL_ERROR
    assert c("") == INTERNAL_ERROR
    assert c(None) == INTERNAL_ERROR


def test_stored_error_strings_leak_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("REDIS_URL", "redis://secret-host:6379/0")
    stderr = (
        b"fatal: unable to access 'https://user:hunter2@github.com/o/r/': "
        b"/work/clones/clone-abc /opt/semgrep-rules /tmp/x HOME=/work/home"
    )
    popen = PopenRecorder(returncode=128, stderr=stderr)
    logged = []
    with pytest.raises(ClassifiedErrorException) as ei:
        clone.run_clone(URL, str(tmp_path / "d"), popen=popen, sleep=lambda s: None,
                        clock=FakeClock(), log_stderr=lambda tool, text: logged.append(text))
    assert logged and "hunter2" in logged[0]  # server-side log only
    text = format_error(_err_obj(ei.value))
    for bad in ("/work", "/opt", "/tmp", "hunter2", "secret-host", "redis://", "github.com", "@"):
        assert bad not in text
    for code_exc in (INVALID_URL, CLONE_TIMEOUT, REPO_NOT_FOUND, REPO_PRIVATE, INTERNAL_ERROR):
        s = format_error(clone.classified(code_exc))
        assert not any(b in s for b in ("/work", "/opt", "/tmp", "://"))
