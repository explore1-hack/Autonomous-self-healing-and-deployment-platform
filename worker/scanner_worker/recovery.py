"""Recovery Sweep: re-queue or fail stuck running jobs, re-push lost queued jobs.

Keys are enumerated with SCAN (never KEYS). Each change is a WATCH/MULTI
compare-and-set on the observed status/started_at, so a record that moved on
(finished, re-claimed, expired) between read and EXEC is left untouched.
"""

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone

import redis

from scanner_worker.config import (
    JOB_KEY_FMT,
    JOB_TTL_SECONDS,
    JOBS_QUEUE_KEY,
    MAX_ATTEMPTS,
    QUEUED_LOST_THRESHOLD_SECONDS,
    STUCK_JOB_TIMEOUT_SECONDS,
)
from scanner_worker.jobstore import MAX_WATCH_RETRIES, _log_transition, _parse, iso

__all__ = ["SweepSummary", "recovery_sweep"]

log = logging.getLogger("scanner_worker.recovery")

STUCK_ERROR = "internal_error: Worker stopped while processing the job"

# Lost-pop duplicate guard: only the first N queue entries are searched for the
# job id. A job deeper than this may be pushed again; duplicates are harmless.
LPOS_MAXLEN = 1000


@dataclass
class SweepSummary:
    requeued: int = 0
    failed: int = 0
    repushed: int = 0
    skipped: int = 0


def _parse_ts(value: str | None) -> float | None:
    if not value:
        return None
    try:
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, TypeError):
        return None
    return dt.replace(tzinfo=timezone.utc).timestamp()


def _sweep_key(r: redis.Redis, key: str, now: float, summary: SweepSummary) -> None:
    job_id = key.removeprefix("job:")
    extra = {"job_id": job_id}
    with r.pipeline() as pipe:
        for _ in range(MAX_WATCH_RETRIES):
            try:
                pipe.watch(key)
                raw = pipe.get(key)
                if raw is None:
                    pipe.unwatch()
                    return
                parsed = _parse(raw)
                if parsed is None:
                    pipe.unwatch()
                    log.error("job record unparseable, skipping", extra=extra)
                    summary.skipped += 1
                    return
                data, record = parsed
                action = None
                if record.status == "running":
                    started = _parse_ts(record.started_at)
                    if started is None:
                        pipe.unwatch()
                        log.warning("running job has unparseable started_at, skipping", extra=extra)
                        summary.skipped += 1
                        return
                    if now - started >= STUCK_JOB_TIMEOUT_SECONDS:
                        action = "fail" if record.attempts >= MAX_ATTEMPTS else "requeue"
                elif record.status == "queued":
                    created = _parse_ts(record.created_at)
                    if created is None:
                        pipe.unwatch()
                        log.warning("queued job has unparseable created_at, skipping", extra=extra)
                        summary.skipped += 1
                        return
                    if now - created > QUEUED_LOST_THRESHOLD_SECONDS:
                        # Skip if the id is already waiting in the queue, so a
                        # long backlog does not get a new duplicate each sweep.
                        if r.lpos(JOBS_QUEUE_KEY, job_id, maxlen=LPOS_MAXLEN) is None:
                            action = "repush"
                if action is None:
                    pipe.unwatch()
                    return
                pipe.multi()
                if action == "fail":
                    data.update(
                        status="failed",
                        error=STUCK_ERROR,
                        findings=[],
                        finished_at=iso(datetime.fromtimestamp(now, timezone.utc)),
                    )
                    pipe.set(key, json.dumps(data), xx=True, keepttl=True)
                    pipe.expire(key, JOB_TTL_SECONDS)
                elif action == "requeue":
                    data.update(status="queued", started_at=None)
                    pipe.set(key, json.dumps(data), xx=True, keepttl=True)
                    pipe.rpush(JOBS_QUEUE_KEY, job_id)
                else:  # repush: record unchanged, WATCH guarantees it is still queued
                    pipe.rpush(JOBS_QUEUE_KEY, job_id)
                result = pipe.execute()
                if action != "repush" and (not result or not result[0]):
                    return  # key expired between GET and EXEC; XX wrote nothing
                if action == "fail":
                    summary.failed += 1
                    _log_transition(job_id, "running", "failed", "internal_error")
                elif action == "requeue":
                    summary.requeued += 1
                    _log_transition(job_id, "running", "queued")
                else:
                    summary.repushed += 1
                    log.info("queued job re-pushed (lost pop)", extra={**extra, "prev_status": "queued", "new_status": "queued"})
                return
            except redis.WatchError:
                continue
    log.error("sweep gave up after %d WATCH conflicts", MAX_WATCH_RETRIES, extra=extra)
    summary.skipped += 1


def recovery_sweep(r: redis.Redis, now: float) -> SweepSummary:
    """Run one sweep. `now` is epoch seconds (injected)."""
    summary = SweepSummary()
    for key in r.scan_iter(match="job:*", count=100):
        if isinstance(key, bytes):
            key = key.decode()
        if key.endswith(":snippets") or ":" in key.removeprefix("job:"):
            continue
        _sweep_key(r, key, now, summary)
    return summary
