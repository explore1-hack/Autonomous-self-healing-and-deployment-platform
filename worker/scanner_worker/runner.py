"""Per-job orchestration: claim -> clone -> sanitize -> scan -> normalize -> cleanup -> finish.

The Clone Directory is always removed BEFORE the final status write (Req 8.5).
Cloned code is only read by the static analysis tools; never executed.
"""
import logging
import os
import re
import shutil
from typing import Callable

import redis

from scanner_worker import clone as clone_mod
from scanner_worker import scanners as scanners_mod
from scanner_worker.config import TMP_DIR
from scanner_worker.errors import (
    INTERNAL_ERROR,
    ClassifiedErrorException,
    classified,
    format_error,
)
from scanner_worker.jobstore import (
    Completed,
    Failed,
    Outcome,
    claim_job,
    finish_job,
    utc_now,
)
from scanner_worker.normalizer import normalize_with_summary
from scanner_worker.snippets import capture_snippets

log = logging.getLogger("scanner_worker.runner")


_CRED_RE = re.compile(r"(://)[^/@\s]*@")
_PATH_RE = re.compile(r"/(?:work|opt|tmp|app)(?:/[^\s'\"]*)?")


def scrub_stderr(text: str, limit: int = 500) -> str:
    """Last `limit` chars of tool stderr, container paths and URL credentials removed."""
    out = _CRED_RE.sub(r"\1", text or "")
    out = _PATH_RE.sub("<path>", out)
    return out[-limit:]


def remove_clone_dir(path: str, job_id: str) -> bool:
    """Delete the Clone Directory. Never raises. On failure, log and mark with '.purge'."""
    try:
        shutil.rmtree(path)
        return True
    except OSError:
        pass
    except Exception:  # defensive: cleanup must never raise
        pass
    log.error("clone directory deletion failed", extra={"job_id": job_id})
    try:
        os.rename(path, path + ".purge")  # startup purge removes it (Req 8.3)
    except OSError:
        pass
    return False


def process_one_job(
    r: redis.Redis,
    job_id: str,
    *,
    shutdown_requested: Callable[[], bool] = lambda: False,
    now=utc_now,
    clones_dir: str = clone_mod.CLONES_DIR,
    tmp_dir: str = TMP_DIR,
    run_clone=None,
    run_scans=None,
    popen=None,
    clock=None,
    sleep=None,
) -> str | None:
    """Process one popped Job ID. Returns "completed", "failed", "interrupted"
    (shutdown: record left `running` for the Recovery Sweep) or None if skipped."""
    claim = claim_job(r, job_id, now)
    if claim is None:
        return None  # no Clone Directory is created (Req 2.4)

    run_clone = run_clone or clone_mod.run_clone
    run_scans = run_scans or scanners_mod.run_scans
    passthrough = {
        k: v for k, v in (("popen", popen), ("clock", clock), ("sleep", sleep)) if v is not None
    }

    def log_stderr(tool: str, text: str):
        # Server-side only, never stored on the job.
        log.warning(
            "tool stderr captured: tool=%s text=%s", tool, scrub_stderr(text),
            extra={"job_id": job_id, "tool": tool},
        )

    clone_dir = None
    outcome: Outcome
    try:
        clone_dir = clone_mod.make_clone_dir(clones_dir)
        record = _load_url(r, job_id)
        clone_mod.validate_github_url(record)  # re-validate (Req 4.1)
        run_clone(
            record, clone_dir, shutdown_requested=shutdown_requested,
            log_stderr=log_stderr, **passthrough,
        )
        clone_mod.sanitize_clone(clone_dir)
        semgrep_raw, trivy_raw = run_scans(
            clone_dir, job_id=job_id, tmp_dir=tmp_dir,
            shutdown_requested=shutdown_requested, log_stderr=log_stderr, **passthrough,
        )
        findings, truncated, summary = normalize_with_summary(
            semgrep_raw, trivy_raw, clone_dir
        )
        try:
            snippets = capture_snippets(clone_dir, findings)
        except Exception:  # a snippet failure never fails the job
            log.warning("snippet capture failed", extra={"job_id": job_id})
            snippets = []
        outcome = Completed(
            findings=[f.model_dump() for f in findings],
            findings_truncated=truncated,
            findings_summary=summary,
            snippets=snippets,
        )
    except ClassifiedErrorException as e:
        outcome = Failed(error=format_error(e.error), error_code=e.error.code)
    except ValueError:
        err = classified("invalid_url")
        outcome = Failed(error=format_error(err), error_code=err.code)
    except Exception:
        log.exception("unexpected error", extra={"job_id": job_id})
        err = classified(INTERNAL_ERROR)
        outcome = Failed(error=format_error(err), error_code=err.code)
    finally:
        if clone_dir is not None:
            remove_clone_dir(clone_dir, job_id)

    if isinstance(outcome, Failed) and shutdown_requested():
        # Shutdown killed the subprocess: leave the record `running`; the
        # Recovery Sweep requeues or fails it (design: shutdown decision).
        log.info("shutdown during job, left running for recovery", extra={"job_id": job_id})
        return "interrupted"

    finish_job(r, job_id, claim, outcome, now)
    return "completed" if isinstance(outcome, Completed) else "failed"


def _load_url(r: redis.Redis, job_id: str) -> str:
    """Read repo_url from the claimed Job Record (the worker's only source of the URL)."""
    import json

    from scanner_worker.config import JOB_KEY_FMT

    raw = r.get(JOB_KEY_FMT.format(job_id=job_id))
    if raw is None:
        raise ClassifiedErrorException(classified(INTERNAL_ERROR))
    data = json.loads(raw)
    url = data.get("repo_url") if isinstance(data, dict) else None
    if not isinstance(url, str):
        raise ValueError("missing repo_url")
    return url
