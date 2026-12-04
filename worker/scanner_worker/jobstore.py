"""Redis job-record access: atomic claim and finish via WATCH/MULTI (no Lua).

The synchronous redis client is used. Intermediate writes use SET ... XX KEEPTTL
so an expired key is never recreated and the remaining TTL is preserved. The
24h TTL is refreshed (EXPIRE, same MULTI) only on the terminal write.
"""

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

import redis
from pydantic import ValidationError

from scanner_worker.config import (
    AI_QUEUE_KEY,
    JOB_KEY_FMT,
    JOB_TTL_SECONDS,
    JOBS_QUEUE_KEY,
    SNIPPETS_KEY_FMT,
)
from scanner_worker.models import JobRecord

__all__ = [
    "JOB_KEY_FMT",
    "JOBS_QUEUE_KEY",
    "JOB_TTL_SECONDS",
    "MAX_WATCH_RETRIES",
    "Claim",
    "Completed",
    "Failed",
    "claim_job",
    "finish_job",
    "utc_now",
    "iso",
]

log = logging.getLogger("scanner_worker.jobstore")

# Upper bound on WATCH/MULTI attempts per call. Each retry means another writer
# changed the key between our read and EXEC; 10 consecutive losses is treated
# as a persistent conflict and the call gives up (claim -> None, finish -> False).
MAX_WATCH_RETRIES = 10

Clock = Callable[[], datetime]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    """ISO 8601 UTC with a Z suffix, same format the API uses for created_at."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Claim:
    """Identifies one claim of a job; finish_job writes only if it still matches."""

    attempts: int
    started_at: str


@dataclass(frozen=True)
class Completed:
    findings: list[dict]
    findings_truncated: bool
    findings_summary: dict[str, int]
    snippets: list[dict] = field(default_factory=list)


@dataclass(frozen=True)
class Failed:
    error: str  # stored string, "<code>: <message>"
    error_code: str | None = None  # for logging only


Outcome = Completed | Failed


def _log_transition(job_id: str, prev: str, new: str, error_code: str | None = None) -> None:
    log.info(
        "job status changed",
        extra={"job_id": job_id, "prev_status": prev, "new_status": new, "error_code": error_code},
    )


def _parse(raw: bytes | str) -> tuple[dict, JobRecord] | None:
    """Return (raw dict with Stage 2 defaults filled in, JobRecord) or None if unparseable."""
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            return None
        record = JobRecord.model_validate(data)
    except (ValueError, ValidationError):
        return None
    return {**data, **record.model_dump()}, record


def claim_job(
    r: redis.Redis, job_id: str, now: Clock = utc_now
) -> Claim | None:
    """Atomically move queued -> running. Returns a Claim, or None if skipped."""
    key = JOB_KEY_FMT.format(job_id=job_id)
    extra = {"job_id": job_id}
    with r.pipeline() as pipe:
        for _ in range(MAX_WATCH_RETRIES):
            try:
                pipe.watch(key)
                raw = pipe.get(key)
                if raw is None:
                    pipe.unwatch()
                    log.info("job key missing, skipping", extra=extra)
                    return None
                parsed = _parse(raw)
                if parsed is None:
                    pipe.unwatch()
                    log.error("job record unparseable, skipping", extra=extra)
                    return None
                data, record = parsed
                if record.status != "queued":
                    pipe.unwatch()
                    log.info("job not queued, skipping: status=%s", record.status, extra=extra)
                    return None
                data["status"] = "running"
                data["started_at"] = iso(now())
                data["attempts"] = record.attempts + 1
                pipe.multi()
                pipe.set(key, json.dumps(data), xx=True, keepttl=True)
                result = pipe.execute()
                if not result or not result[0]:
                    # XX failed: key vanished between GET and EXEC (expired).
                    log.info("job key missing, skipping", extra=extra)
                    return None
                _log_transition(job_id, "queued", "running")
                return Claim(attempts=data["attempts"], started_at=data["started_at"])
            except redis.WatchError:
                continue
    log.error("claim gave up after %d WATCH conflicts", MAX_WATCH_RETRIES, extra=extra)
    return None


def finish_job(
    r: redis.Redis,
    job_id: str,
    claim: Claim,
    outcome: Outcome,
    now: Clock = utc_now,
) -> bool:
    """Atomically move running -> completed|failed if the claim still matches.

    Returns True only if the record was written.
    """
    key = JOB_KEY_FMT.format(job_id=job_id)
    extra = {"job_id": job_id}
    with r.pipeline() as pipe:
        for _ in range(MAX_WATCH_RETRIES):
            try:
                pipe.watch(key)
                raw = pipe.get(key)
                if raw is None:
                    pipe.unwatch()
                    log.info("job key gone, discarding update", extra=extra)
                    return False
                parsed = _parse(raw)
                if parsed is None:
                    pipe.unwatch()
                    log.error("job record unparseable, discarding update", extra=extra)
                    return False
                data, record = parsed
                if (
                    record.attempts != claim.attempts
                    or record.started_at != claim.started_at
                    or record.status != "running"
                ):
                    pipe.unwatch()
                    log.info(
                        "job changed since claim, discarding update: status=%s",
                        record.status,
                        extra=extra,
                    )
                    return False
                if isinstance(outcome, Completed):
                    data.update(
                        status="completed",
                        findings=outcome.findings,
                        findings_truncated=outcome.findings_truncated,
                        findings_summary=outcome.findings_summary,
                        error=None,
                        ai_status="pending" if outcome.findings else "skipped",
                    )
                    code = None
                else:
                    data.update(
                        status="failed",
                        error=outcome.error,
                        findings=[],
                    )
                    code = outcome.error_code
                data["finished_at"] = iso(now())
                pipe.multi()
                pipe.set(key, json.dumps(data), xx=True, keepttl=True)
                pipe.expire(key, JOB_TTL_SECONDS)
                if isinstance(outcome, Completed) and outcome.findings:
                    pipe.set(
                        SNIPPETS_KEY_FMT.format(job_id=job_id),
                        json.dumps({"version": 1, "snippets": outcome.snippets}),
                        ex=JOB_TTL_SECONDS,
                    )
                    pipe.rpush(AI_QUEUE_KEY, job_id)
                result = pipe.execute()
                if not result or not result[0]:
                    log.info("job key gone, discarding update", extra=extra)
                    return False
                _log_transition(job_id, "running", data["status"], code)
                return True
            except redis.WatchError:
                continue
    log.error("finish gave up after %d WATCH conflicts", MAX_WATCH_RETRIES, extra=extra)
    return False
