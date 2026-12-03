"""Recovery sweep: re-queue or fail stuck running jobs, re-push lost queued jobs.

Each key is handled with WATCH/MULTI (compare-and-set on the observed record),
SET ... XX KEEPTTL, bounded retries. Records are parsed with jobstore._parse.
Keys are enumerated with SCAN (never KEYS).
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

log = logging.getLogger("scanner_worker.recovery")

STUCK_ERROR = "internal_error: Worker stopped while processing the job"
# LPOS scan bound for the "already in queue" check; the queue is expected to be tiny.
LPOS_MAXLEN = 10_000


@dataclass
class SweepSummary:
    requeued: int = 0
    failed: int = 0
    repushed: int = 0
    skipped: int = 0


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _sweep_key(r: redis.Redis, key: str, job_id_hint: str, now: datetime, summary: SweepSummary) -> None:
    extra = {"job_id": job_id_hint}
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
                job_id = data.get("job_id") or job_id_hint
                extra = {"job_id": job_id}
                action = None
                if record.status == "running":
                    started = _parse_ts(record.started_at)
                    if started is None:
                        log.error("running job has unparseable started_at, skipping", extra=extra)
                        summary.skipped += 1
                    elif (now - started).total_seconds() >= STUCK_JOB_TIMEOUT_SECONDS:
                        action = "fail" if record.attempts >= MAX_ATTEMPTS else "requeue"
                elif record.status == "queued":
                    created = _parse_ts(record.created_at)
                    if created is None:
                        log.error("queued job has unparseable created_at, skipping", extra=extra)
                        summary.skipped += 1
                    elif (now - created).total_seconds() > QUEUED_LOST_THRESHOLD_SECONDS:
                        # Re-push only if the id is not already in the list, so a job
                        # waiting in the queue is not pushed again on every sweep.
                        if pipe.lpos(JOBS_QUEUE_KEY, job_id, maxlen=LPOS_MAXLEN) is None:
                            action = "repush"
                if action is None:
                    pipe.unwatch()
                    return

                pipe.multi()
                if action == "fail":
                    data.update(status="failed", error=STUCK_ERROR, findings=[], finished_at=iso(now))
                    pipe.set(key, json.dumps(data), xx=True, keepttl=True)
                    pipe.expire(key, JOB_TTL_SECONDS)
                elif action == "requeue":
                    data.update(status="queued", started_at=None)
                    pipe.set(key, json.dumps(data), xx=True, keepttl=True)
                    pipe.rpush(JOBS_QUEUE_KEY, job_id)
                else:  # repush: record unchanged, WATCH still guards against a claim race
                    pipe.rpush(JOBS_QUEUE_KEY, job_id)
                pipe.execute()

                if action == "fail":
                    summary.failed += 1
                    _log_transition(job_id, "running", "failed", "internal_error")
                elif action == "requeue":
                    summary.requeued += 1
                    _log_transition(job_id, "running", "queued")
                else:
                    summary.repushed += 1
                    log.info(
                        "lost queued job re-pushed",
                        extra={"job_id": job_id, "prev_status": "queued", "new_status": "queued"},
                    )
                return
            except redis.WatchError:
                continue
    log.error("sweep gave up after %d WATCH conflicts", MAX_WATCH_RETRIES, extra=extra)
    summary.skipped += 1


def recovery_sweep(r: redis.Redis, now: datetime) -> SweepSummary:
    """Run one sweep over all job records. `now` is a timezone-aware datetime."""
    summary = SweepSummary()
    prefix = JOB_KEY_FMT.format(job_id="")
    for key in r.scan_iter(match=JOB_KEY_FMT.format(job_id="*"), count=100):
        key = key.decode() if isinstance(key, bytes) else key
        try:
            _sweep_key(r, key, key[len(prefix):], now, summary)
        except redis.RedisError:
            raise
        except Exception:  # one bad record must not abort the sweep
            log.exception("sweep error on record", extra={"job_id": key[len(prefix):]})
            summary.skipped += 1
    log.info(
        "recovery sweep done: requeued=%d failed=%d repushed=%d skipped=%d",
        summary.requeued, summary.failed, summary.repushed, summary.skipped,
    )
    return summary
