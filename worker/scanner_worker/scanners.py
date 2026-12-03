"""Scanners module: run Semgrep, then Trivy, as static analysis over a sanitized clone.

Cloned code is only read by the tools; never executed, built or imported.
Tool output is untrusted: it is parsed with `json` only and size-capped.
"""
import json
import os
import tempfile
import time
from typing import Callable

import subprocess

from scanner_worker.clone import (
    KILL_GRACE_SECONDS,
    POLL_INTERVAL_SECONDS,
    STDERR_CAP_BYTES,
    _kill_and_reap,
    _read_stderr,
    base_env,
)
from scanner_worker.config import (
    SCAN_TIMEOUT_SECONDS,
    SEMGREP_PER_FILE_TIMEOUT_SECONDS,
    SEMGREP_RULES_PATH,
    TMP_DIR,
    TRIVY_DB_DIR,
)
from scanner_worker.errors import (
    INTERNAL_ERROR,
    SCAN_ERROR,
    SCAN_TIMEOUT,
    ClassifiedError,
    ClassifiedErrorException,
    ERROR_MESSAGES,
)

OUTPUT_CAP_BYTES = 50 * 1024 * 1024
SEMGREP_MAX_TARGET_BYTES = 5_000_000
SEMGREP_OK_EXIT_CODES = (0, 1)
TRIVY_OK_EXIT_CODES = (0,)


def semgrep_argv(target: str, output_path: str) -> list[str]:
    return [
        "semgrep", "scan",
        "--config", SEMGREP_RULES_PATH,
        "--json",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--timeout", str(SEMGREP_PER_FILE_TIMEOUT_SECONDS),
        "--max-target-bytes", str(SEMGREP_MAX_TARGET_BYTES),
        "--jobs", "1",
        "--output", output_path,
        target,
    ]


def trivy_argv(target: str, output_path: str) -> list[str]:
    return [
        "trivy", "fs",
        "--cache-dir", TRIVY_DB_DIR,
        "--cache-backend", "memory",
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-check-update",
        "--offline-scan",
        "--scanners", "vuln,secret,misconfig",
        "--format", "json",
        "--quiet",
        "--disable-telemetry",
        "--skip-version-check",
        "--no-progress",
        "--output", output_path,
        target,
    ]


def semgrep_env() -> dict[str, str]:
    return {**base_env(), "SEMGREP_SEND_METRICS": "off"}


def trivy_env() -> dict[str, str]:
    return base_env()


def _fail(code: str, tool: str):
    base = ClassifiedError(code, ERROR_MESSAGES[code])
    # Message names the tool; contains no paths or env values.
    raise ClassifiedErrorException(ClassifiedError(base.code, f"{base.message} ({tool})"))


def _file_size(path: str) -> int:
    try:
        return os.stat(path).st_size
    except OSError:
        return 0


def _run_tool(
    tool: str,
    argv: list[str],
    env: dict[str, str],
    output_path: str,
    ok_codes: tuple[int, ...],
    *,
    shutdown_requested: Callable[[], bool],
    popen,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    timeout: float,
    log_stderr: Callable[[str], None] | None,
) -> dict:
    popen_kwargs = {}
    if hasattr(os, "killpg"):
        popen_kwargs["start_new_session"] = True

    try:
        with tempfile.TemporaryFile() as err_file:
            try:
                proc = popen(
                    argv,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=err_file,
                    shell=False,
                    **popen_kwargs,
                )
            except OSError:
                _fail(SCAN_ERROR, tool)

            start = clock()
            while True:
                if proc.poll() is not None:
                    break
                if shutdown_requested():
                    _kill_and_reap(proc, sleep)
                    _fail(INTERNAL_ERROR, tool)
                if clock() - start >= timeout:
                    _kill_and_reap(proc, sleep)
                    _fail(SCAN_TIMEOUT, tool)
                if _file_size(output_path) > OUTPUT_CAP_BYTES:
                    _kill_and_reap(proc, sleep)
                    _fail(SCAN_ERROR, tool)
                sleep(POLL_INTERVAL_SECONDS)

            stderr = _read_stderr(err_file)
            if log_stderr is not None:
                log_stderr(stderr)  # logging only; never a failure signal, never stored

        if _file_size(output_path) > OUTPUT_CAP_BYTES:
            _fail(SCAN_ERROR, tool)
        if proc.returncode not in ok_codes:
            _fail(SCAN_ERROR, tool)
        try:
            with open(output_path, "rb") as f:
                data = json.loads(f.read(OUTPUT_CAP_BYTES + 1))
        except (OSError, ValueError, RecursionError):
            _fail(SCAN_ERROR, tool)
        if not isinstance(data, dict):
            _fail(SCAN_ERROR, tool)
        return data
    finally:
        try:
            os.remove(output_path)
        except OSError:
            pass


def run_scans(
    target: str,
    *,
    job_id: str = "job",
    tmp_dir: str = TMP_DIR,
    shutdown_requested: Callable[[], bool] = lambda: False,
    popen=subprocess.Popen,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    timeout: float = SCAN_TIMEOUT_SECONDS,
    log_stderr: Callable[[str, str], None] | None = None,
) -> tuple[dict, dict]:
    """Run Semgrep then Trivy on `target`. Returns (semgrep_raw, trivy_raw).

    Raises ClassifiedErrorException if either tool fails; no partial results.
    `log_stderr(tool, text)` receives capped stderr for server-side logging.
    """
    def _log(tool):
        return (lambda text: log_stderr(tool, text)) if log_stderr else None

    common = dict(
        shutdown_requested=shutdown_requested, popen=popen, clock=clock,
        sleep=sleep, timeout=timeout,
    )
    semgrep_out = os.path.join(tmp_dir, f"{job_id}-semgrep.json")
    semgrep_raw = _run_tool(
        "Semgrep", semgrep_argv(target, semgrep_out), semgrep_env(), semgrep_out,
        SEMGREP_OK_EXIT_CODES, log_stderr=_log("semgrep"), **common,
    )
    trivy_out = os.path.join(tmp_dir, f"{job_id}-trivy.json")
    trivy_raw = _run_tool(
        "Trivy", trivy_argv(target, trivy_out), trivy_env(), trivy_out,
        TRIVY_OK_EXIT_CODES, log_stderr=_log("trivy"), **common,
    )
    return semgrep_raw, trivy_raw
