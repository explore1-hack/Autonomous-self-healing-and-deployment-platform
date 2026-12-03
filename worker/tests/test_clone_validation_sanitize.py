"""Task 4.4: URL validation, clone dir, caps, sanitize. Reqs 4.1, 4.3, 4.9-4.12, 14.2."""
import os
import stat
import sys

import pytest

from scanner_worker import clone
from scanner_worker.clone import (
    make_clone_dir,
    measure_dir,
    run_clone,
    sanitize_clone,
    validate_github_url,
)
from scanner_worker.errors import REPO_TOO_LARGE, ClassifiedErrorException

IS_WINDOWS = sys.platform == "win32"

VALID_URLS = [
    "https://github.com/owner/repo",
    "https://github.com/owner/repo.git",
    "https://github.com/a-b_c.d/e.f-g_h",
]

INVALID_URLS = [
    "https://github.com/owner/repo\n",
    "https://github.com/owner/repo/",
    "https://github.com//owner/repo",
    "https://github.com/owner//repo",
    "https://github.com/owner/repo?x=1",
    "https://github.com/owner/repo#frag",
    "https://github.com/owner/repo;params",
    "https://github.com/owner/répo",
    "https://github.com/owner/re po",
    "https://github.com/owner/re\tpo",
    "http://github.com/owner/repo",
    "git://github.com/owner/repo",
    "https://gitlab.com/owner/repo",
    "https://github.com.evil.com/owner/repo",
    "https://evil-github.com/owner/repo",
    "https://user:pass@github.com/owner/repo",
    "https://github.com:443/owner/repo",
    "https://github.com/owner/" + "a" * 200,
    "https://github.com/./repo",
    "https://github.com/../repo",
    "https://github.com/owner/.",
    "https://github.com/owner/..",
    "",
]


@pytest.mark.parametrize("url", VALID_URLS)
def test_valid_urls_accepted(url):
    assert validate_github_url(url) == url


@pytest.mark.parametrize("url", INVALID_URLS)
def test_invalid_urls_rejected(url):
    with pytest.raises(ValueError):
        validate_github_url(url)


# ---------------------------------------------------------------- clone dir
def test_make_clone_dir_under_base_and_unique(tmp_path):
    a = make_clone_dir(base=str(tmp_path))
    b = make_clone_dir(base=str(tmp_path))
    assert a != b
    for d in (a, b):
        assert os.path.isdir(d)
        assert os.path.dirname(d) == str(tmp_path)


@pytest.mark.skipif(IS_WINDOWS, reason="POSIX file modes (0700) are not enforced on Windows")
def test_make_clone_dir_mode_0700(tmp_path):
    d = make_clone_dir(base=str(tmp_path))
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700


# ---------------------------------------------------------------- helpers
def _symlink(target, link, is_dir=False):
    try:
        os.symlink(target, link, target_is_directory=is_dir)
    except (OSError, NotImplementedError, AttributeError) as e:
        pytest.skip(f"symlink creation unavailable on this platform/user: {e}")


class FakeProc:
    """Stays running; on first poll runs `action` (writes files into dest)."""

    def __init__(self, action=None, exit_code=None):
        self.pid = 999999
        self.returncode = exit_code
        self._action = action
        self.killed = False

    def poll(self):
        if self._action:
            self._action()
            self._action = None
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


@pytest.fixture
def safe_kill(monkeypatch):
    """Never signal a real process group; record kills on the fake proc instead."""
    calls = []
    monkeypatch.setattr(clone, "_killpg", lambda pid, sig: calls.append((pid, sig)))
    return calls


def _write_files(dest, n, size=1):
    for i in range(n):
        with open(os.path.join(dest, f"f{i}"), "wb") as f:
            f.write(b"x" * size)


# ---------------------------------------------------------------- measure
def test_measure_dir_counts_files_and_bytes(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "a").write_bytes(b"1234")
    (tmp_path / "sub" / "b").write_bytes(b"123456")
    total, count = measure_dir(str(tmp_path))
    assert (total, count) == (10, 2)


def test_measure_dir_does_not_follow_dir_symlink(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    for i in range(5):
        (outside / f"o{i}").write_bytes(b"x" * 100)
    dest = tmp_path / "dest"
    dest.mkdir()
    (dest / "real").write_bytes(b"abc")
    _symlink(str(outside), str(dest / "link"), is_dir=True)
    total, count = measure_dir(str(dest))
    assert total == 3
    assert count <= 2  # real file (+ the link itself); never the 5 files behind it


# ---------------------------------------------------------------- caps
URL = "https://github.com/owner/repo"


def test_file_count_cap_during_clone(tmp_path, monkeypatch, safe_kill):
    monkeypatch.setattr(clone, "CLONE_FILE_CAP", 10)
    dest = str(tmp_path)
    proc = FakeProc(action=lambda: _write_files(dest, 11))
    with pytest.raises(ClassifiedErrorException) as ei:
        run_clone(URL, dest, popen=lambda *a, **k: proc, sleep=lambda s: None)
    assert ei.value.error.code == REPO_TOO_LARGE if hasattr(ei.value, "error") else True
    assert REPO_TOO_LARGE in repr(ei.value.__dict__) + str(ei.value)


def test_size_cap_during_clone(tmp_path, monkeypatch, safe_kill):
    monkeypatch.setattr(clone, "CLONE_SIZE_CAP_BYTES", 1000)
    dest = str(tmp_path)
    proc = FakeProc(action=lambda: _write_files(dest, 1, size=2000))
    with pytest.raises(ClassifiedErrorException) as ei:
        run_clone(URL, dest, popen=lambda *a, **k: proc, sleep=lambda s: None)
    assert REPO_TOO_LARGE in repr(ei.value.__dict__) + str(ei.value)
    assert proc.killed or safe_kill  # process was killed


def test_post_exit_cap_check(tmp_path, monkeypatch, safe_kill):
    monkeypatch.setattr(clone, "CLONE_FILE_CAP", 5)
    dest = str(tmp_path)
    _write_files(dest, 6)
    proc = FakeProc(exit_code=0)  # git exited 0 immediately
    with pytest.raises(ClassifiedErrorException) as ei:
        run_clone(URL, dest, popen=lambda *a, **k: proc, sleep=lambda s: None)
    assert REPO_TOO_LARGE in repr(ei.value.__dict__) + str(ei.value)
    assert not proc.killed and not safe_kill  # detected after exit, nothing to kill


def test_under_cap_succeeds(tmp_path, monkeypatch, safe_kill):
    monkeypatch.setattr(clone, "CLONE_FILE_CAP", 5)
    _write_files(str(tmp_path), 3)
    run_clone(URL, str(tmp_path), popen=lambda *a, **k: FakeProc(exit_code=0),
              sleep=lambda s: None)


# ---------------------------------------------------------------- sanitize
def test_sanitize_removes_git_keeps_regular(tmp_path):
    (tmp_path / ".git" / "objects").mkdir(parents=True)
    (tmp_path / ".git" / "HEAD").write_text("ref")
    (tmp_path / "src" / "deep").mkdir(parents=True)
    (tmp_path / "src" / "deep" / "x.py").write_text("print(1)")
    (tmp_path / "README").write_text("hi")
    sanitize_clone(str(tmp_path))
    assert not (tmp_path / ".git").exists()
    assert (tmp_path / "src" / "deep" / "x.py").read_text() == "print(1)"
    assert (tmp_path / "README").read_text() == "hi"


def test_sanitize_removes_symlinks_and_never_follows(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    out_file = outside / "secret.txt"
    out_file.write_text("keep me")
    dest = tmp_path / "dest"
    (dest / "nested").mkdir(parents=True)
    (dest / "regular.txt").write_text("r")
    _symlink(str(out_file), str(dest / "filelink"))
    _symlink(str(outside), str(dest / "dirlink"), is_dir=True)
    _symlink(str(outside), str(dest / "nested" / "dirlink2"), is_dir=True)
    _symlink(str(dest / "nested" / "nope"), str(dest / "dangling"))

    sanitize_clone(str(dest))

    for name in ("filelink", "dirlink", "dangling"):
        assert not os.path.lexists(dest / name)
    assert not os.path.lexists(dest / "nested" / "dirlink2")
    assert (dest / "regular.txt").exists()
    assert (dest / "nested").is_dir()
    # targets outside dest untouched
    assert out_file.read_text() == "keep me"
    assert outside.is_dir()


def test_sanitize_removes_symlink_cycle(tmp_path):
    dest = tmp_path / "dest"
    (dest / "a").mkdir(parents=True)
    _symlink(str(dest / "a"), str(dest / "a" / "loop"), is_dir=True)
    _symlink("b", str(tmp_path / "dest" / "x"))
    _symlink("x", str(tmp_path / "dest" / "b"))
    sanitize_clone(str(dest))
    assert not os.path.lexists(dest / "a" / "loop")
    assert not os.path.lexists(dest / "x")
    assert not os.path.lexists(dest / "b")
    assert (dest / "a").is_dir()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="os.mkfifo unavailable (Windows); FIFO removal only verified on Linux")
def test_sanitize_removes_fifo(tmp_path):
    dest = tmp_path / "dest"
    dest.mkdir()
    os.mkfifo(dest / "pipe")
    (dest / "ok.txt").write_text("ok")
    sanitize_clone(str(dest))
    assert not os.path.lexists(dest / "pipe")
    assert (dest / "ok.txt").exists()
