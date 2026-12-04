"""Startup recovery: stale running AI jobs go back to pending and are re-queued.

Keys are enumerated with SCAN. Each change is a WATCH/MULTI compare-and-set, so
a record that moved on between read and EXEC is left untouched. Only ai_status
changes; Stage 2 fields and done/failed/skipped records are never touched.
"""

import json
import logging
from collections.abc import Callable
from datetime import datetime, timezone

import redis

from ai_triage.config import AI_ATTEMPTS_KEY_FMT, AI_QUEUE_KEY, AI_STUCK_RUNNING_SECONDS
from ai_triage.errors import INTERNAL_ERROR, format_error
from ai_triage.store import MAX_WATCH_RETRIES, log_transition

__all__ = ["recovery_sweep"]

STOPPED_MESSAGE = "AI service stopped while processing the job"
DEFAULT_ATTEMPTS_TTL_SECONDS = 86400  # fallback when the job key has no readable TTL

log = logging.getLogger("ai_triage.recovery")


def _now_epoch(now: float | datetime | Callable[[], float | datetime]) -> float:
    if callable(now):
        now = now()
    return now.timestamp() if isinstance(now, datetime) else float(now)


def _parse_ts(value: object) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc).timestamp()


def _sweep_key(r: redis.Redis, key: str, now: float) -> bool:
    job_id = key.removeprefix("job:")
    extra = {"job_id": job_id}
    with r.pipeline() as pipe:
        for _ in range(MAX_WATCH_RETRIES):
            try:
                pipe.watch(key)
                raw = pipe.get(key)
                if raw is None:
                    pipe.unwatch()
                    return False
                try:
                    data = json.loads(raw)
                except ValueError:
                    data = None
                if not isinstance(data, dict) or data.get("ai_status") != "running":
                    pipe.unwatch()
                    return False
                started = _parse_ts(data.get("ai_started_at"))
                if started is None or now - started < AI_STUCK_RUNNING_SECONDS:
                    pipe.unwatch()
                    return False
                attempts_key = AI_ATTEMPTS_KEY_FMT.format(job_id=job_id)
                prior = pipe.get(attempts_key)
                try:
                    prior_count = int(prior) if prior is not None else 0
                except (TypeError, ValueError):
                    prior_count = 1  # unreadable counter: fail closed, do not re-queue
                if prior_count >= 1:
                    # Second stale observation: stop re-queueing (bounds paid LLM calls).
                    data["ai_status"] = "failed"
                    data["ai_error"] = format_error(INTERNAL_ERROR, STOPPED_MESSAGE)
                    data["ai"] = None
                    pipe.multi()
                    pipe.set(key, json.dumps(data), xx=True, keepttl=True)
                    result = pipe.execute()
                    if not result or not result[0]:
                        return False
                    log_transition(job_id, "running", "failed", INTERNAL_ERROR)
                    return False  # not re-queued, so not counted
                ttl = pipe.ttl(key)
                if not isinstance(ttl, int) or ttl <= 0:
                    ttl = DEFAULT_ATTEMPTS_TTL_SECONDS
                data["ai_status"] = "pending"
                pipe.multi()
                pipe.set(key, json.dumps(data), xx=True, keepttl=True)
                pipe.rpush(AI_QUEUE_KEY, job_id)
                pipe.incr(attempts_key)
                pipe.expire(attempts_key, ttl)
                result = pipe.execute()
                if not result or not result[0]:
                    # XX failed: key expired; the EXEC pushed an id for a dead job,
                    # which the consumer discards (missing record).
                    return False
                log_transition(job_id, "running", "pending")
                return True
            except redis.WatchError:
                continue
    log.error("sweep gave up after %d WATCH conflicts", MAX_WATCH_RETRIES, extra=extra)
    return False


def recovery_sweep(r: redis.Redis, now: float | datetime | Callable[[], float | datetime]) -> int:
    """Run one sweep. Returns the number of jobs set back to pending and re-queued."""
    epoch = _now_epoch(now)
    count = 0
    for key in r.scan_iter(match="job:*", count=100):
        if isinstance(key, bytes):
            key = key.decode()
        if key.endswith(":snippets") or ":" in key.removeprefix("job:"):
            continue
        if _sweep_key(r, key, epoch):
            count += 1
    return count
