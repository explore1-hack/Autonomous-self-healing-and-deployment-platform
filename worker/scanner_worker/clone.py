"""Clone module: safe shallow git clone, cap enforcement, sanitization.

The cloned code is only ever read by static analysis tools; nothing from it is
executed, built, installed or imported.

NOTE: os.killpg / start_new_session are POSIX-only. Production runs on Linux
(worker image). They are guarded so this module still imports on Windows, where
the unit tests run with mocked subprocesses.
"""
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from typing import Callable
from urllib.parse import urlparse

from scanner_worker.config import (
    CLONE_FILE_CAP,
    CLONE_SIZE_CAP_BYTES,
    CLONE_TIMEOUT_SECONDS,
    HOME_DIR,
    TMP_DIR,
    WORK_DIR,
    XDG_CACHE_DIR,
    XDG_CONFIG_DIR,
)
from scanner_worker.errors import (
    CLONE_TIMEOUT,
    INTERNAL_ERROR,
    INVALID_URL,
    REPO_NOT_FOUND,
    REPO_PRIVATE,
    REPO_TOO_LARGE,
    ClassifiedErrorException,
    classified,
)

CLONES_DIR = os.path.join(WORK_DIR, "clones")
POLL_INTERVAL_SECONDS = 1.0
KILL_GRACE_SECONDS = 2.0
STDERR_CAP_BYTES = 8192

_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")

# POSIX-only helpers (None on Windows).
_killpg = getattr(os, "killpg", None)
_SIGKILL = getattr(signal, "SIGKILL", signal.SIGTERM)
_SIGTERM = signal.SIGTERM


# --------------------------------------------------------------------------
# URL validation (duplicate of backend/app/models.py validate_github_url)
# --------------------------------------------------------------------------
def validate_github_url(v: str) -> str:
    """Return v if it is a valid https://github.com/owner/repo URL, else raise ValueError."""
    if not isinstance(v, str):
        raise ValueError("repo_url must be a string")
    if not v.isascii() or any(c.isspace() or ord(c) < 32 for c in v):
        raise ValueError("repo_url must not contain whitespace, control or non-ASCII characters")
    if len(v) > 200:
        raise ValueError("repo_url must not exceed 200 characters")
    parsed = urlparse(v)
    if parsed.scheme != "https":
        raise ValueError("repo_url must use the https scheme")
    if parsed.netloc != "github.com":
        raise ValueError("repo_url host must be exactly github.com")
    if parsed.query:
        raise ValueError("repo_url must not contain a query string")
    if parsed.fragment:
        raise ValueError("repo_url must not contain a fragment")
    if parsed.params:
        raise ValueError("repo_url must not contain path parameters")
    path = parsed.path
    if path.endswith(".git"):
        path = path[:-4]
    parts = path.split("/")
    if len(parts) != 3 or parts[0] != "":
        raise ValueError("repo_url path must be exactly /owner/repo")
    owner, repo = parts[1], parts[2]
    if not owner or not repo:
        raise ValueError("repo_url owner and repo must be non-empty")
    for seg in (owner, repo):
        if not _SEGMENT_RE.fullmatch(seg):
            raise ValueError("segment contains invalid characters")
        if seg in (".", ".."):
            raise ValueError("segment may not be '.' or '..'")
    return v


# --------------------------------------------------------------------------
# argv / env
# --------------------------------------------------------------------------
def clone_argv(url: str, dest: str) -> list[str]:
    return [
        "git",
        "-c", "core.hooksPath=/dev/null",
        "-c", "credential.helper=",
        "-c", "protocol.allow=never",
        "-c", "protocol.https.allow=always",
        "-c", "core.symlinks=false",
        "clone",
        "--depth", "1",
        "--single-branch",
        "--no-tags",
        "--no-recurse-submodules",
        "--",
        url,
        dest,
    ]


def base_env() -> dict[str, str]:
    """Allow-list env for every git/Semgrep/Trivy subprocess. Nothing else is inherited."""
    return {
        "HOME": HOME_DIR,
        "XDG_CACHE_HOME": XDG_CACHE_DIR,
        "XDG_CONFIG_HOME": XDG_CONFIG_DIR,
        "TMPDIR": TMP_DIR,
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
    }


CLONE_ENV = {
    **base_env(),
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_ALLOW_PROTOCOL": "https",
}


# --------------------------------------------------------------------------
# Directories
# --------------------------------------------------------------------------
def make_clone_dir(base: str = CLONES_DIR) -> str:
    """Create an unpredictable, mode-0700 directory under the clones dir."""
    os.makedirs(base, mode=0o700, exist_ok=True)
    path = tempfile.mkdtemp(prefix="clone-", dir=base)  # mkdtemp creates with 0700
    os.chmod(path, 0o700)
    return path


def measure_dir(path: str) -> tuple[int, int]:
    """Return (total_bytes, file_count) without following symlinks."""
    total = 0
    count = 0
    for root, dirs, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                st = os.lstat(os.path.join(root, name))
            except OSError:
                continue
            count += 1
            if not stat.S_ISLNK(st.st_mode):
                total += st.st_size
        # symlinked dirs appear in `dirs` but are never descended into
        for name in dirs:
            try:
                if stat.S_ISLNK(os.lstat(os.path.join(root, name)).st_mode):
                    count += 1
            except OSError:
                continue
    return total, count


def _over_cap(path: str) -> bool:
    size, count = measure_dir(path)
    return size > CLONE_SIZE_CAP_BYTES or count > CLONE_FILE_CAP


def sanitize_clone(dest: str) -> None:
    """Delete .git, symlinks and non-regular files. Never follows symlinks."""
    shutil.rmtree(os.path.join(dest, ".git"), ignore_errors=True)
    stack = [dest]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                entries = list(it)
        except OSError:
            continue
        for entry in entries:
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode):
                stack.append(entry.path)
            elif stat.S_ISREG(st.st_mode):
                continue
            else:  # symlink, FIFO, socket, device
                try:
                    os.remove(entry.path)
                except OSError:
                    pass


# --------------------------------------------------------------------------
# Error classification
# --------------------------------------------------------------------------
def classify_git_stderr(stderr: str) -> str:
    """Map git stderr to an Error Code (substring match, case-insensitive)."""
    s = (stderr or "").lower()
    if re.search(r"repository\b[^\n]*\bnot found", s):
        return REPO_NOT_FOUND
    if (
        "authentication failed" in s
        or "could not read username" in s
        or "terminal prompts disabled" in s
    ):
        # GitHub answers unauthenticated requests for private repos like missing
        # ones; only claim "private" when git explicitly asked for credentials.
        return REPO_PRIVATE
    return INTERNAL_ERROR


def _raise(code: str):
    raise ClassifiedErrorException(classified(code))


def _kill_group(proc, sig) -> None:
    try:
        if _killpg is not None:
            _killpg(proc.pid, sig)
        else:  # non-POSIX (tests only)
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _kill_and_reap(proc, sleep: Callable[[float], None]) -> None:
    _kill_group(proc, _SIGTERM)
    sleep(0.1)
    _kill_group(proc, _SIGKILL)
    try:
        proc.wait(timeout=KILL_GRACE_SECONDS)
    except Exception:
        pass


def _read_stderr(f) -> str:
    try:
        f.flush()
        f.seek(0)
        return f.read(STDERR_CAP_BYTES).decode("utf-8", "replace")
    except Exception:
        return ""


# --------------------------------------------------------------------------
# Clone
# --------------------------------------------------------------------------
def run_clone(
    url: str,
    dest: str,
    *,
    shutdown_requested: Callable[[], bool] = lambda: False,
    popen=subprocess.Popen,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    timeout: float = CLONE_TIMEOUT_SECONDS,
    log_stderr: Callable[[str, str], None] | None = None,
) -> None:
    """Shallow-clone `url` into `dest`. Raises ClassifiedErrorException on failure.

    `popen`, `clock`, `sleep` and `shutdown_requested` are injectable for tests.
    """
    try:
        validate_github_url(url)
    except ValueError:
        _raise(INVALID_URL)

    popen_kwargs = {}
    if hasattr(os, "killpg"):
        popen_kwargs["start_new_session"] = True

    with tempfile.TemporaryFile() as err_file:
        try:
            proc = popen(
                clone_argv(url, dest),
                env=CLONE_ENV,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=err_file,
                shell=False,
                **popen_kwargs,
            )
        except OSError:
            _raise(INTERNAL_ERROR)

        start = clock()
        while True:
            if proc.poll() is not None:
                break
            if shutdown_requested():
                _kill_and_reap(proc, sleep)
                _raise(INTERNAL_ERROR)
            if clock() - start >= timeout:
                _kill_and_reap(proc, sleep)
                _raise(CLONE_TIMEOUT)
            if _over_cap(dest):
                _kill_and_reap(proc, sleep)
                _raise(REPO_TOO_LARGE)
            sleep(POLL_INTERVAL_SECONDS)

        # Final cap check: a fast clone may exceed caps between polls and exit.
        if _over_cap(dest):
            _raise(REPO_TOO_LARGE)

        if proc.returncode != 0:
            stderr = _read_stderr(err_file)
            if log_stderr is not None:
                log_stderr("git", stderr)  # server-side only; never stored in the record
            _raise(classify_git_stderr(stderr))
