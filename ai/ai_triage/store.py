"""AI status transitions on the Job Record via WATCH/MULTI (no Lua).

Mirrors the Worker's jobstore pattern. Every write is SET ... XX KEEPTTL, so an
expired key is never recreated and the remaining TTL is preserved. Only
ai_status, ai_error and ai are ever changed (plus ai_started_at on claim);
every other field is carried through as parsed JSON.
"""

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone

import redis

from ai_triage.config import JOB_KEY_FMT, SNIPPETS_KEY_FMT
from ai_triage.errors import format_error
from ai_triage.models import TriageResult

__all__ = [
    "MAX_WATCH_RETRIES",
    "AiClaim",
    "AiDone",
    "AiFailed",
    "claim_ai_job",
    "finish_ai_job",
    "load_snippets",
    "utc_now",
    "iso",
    "log_transition",
]

log = logging.getLogger("ai_triage.store")

# Bounded WATCH/MULTI attempts; each retry means another writer touched the key.
MAX_WATCH_RETRIES = 10

Clock = Callable[[], datetime] | datetime


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _resolve(now: Clock) -> datetime:
    return now() if callable(now) else now


@dataclass(frozen=True)
class AiClaim:
    """Identifies one claim; finish_ai_job writes only if it still matches."""

    started_at: str


@dataclass(frozen=True)
class AiDone:
    result: TriageResult


@dataclass(frozen=True)
class AiFailed:
    code: str
    message: str


Outcome = AiDone | AiFailed


def log_transition(job_id: str, prev: str | None, new: str, error_code: str | None = None) -> None:
    log.info(
        "ai status changed",
        extra={"job_id": job_id, "prev_ai_status": prev, "new_ai_status": new, "error_code": error_code},
    )


def _parse(raw: bytes | str) -> dict | None:
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def claim_ai_job(r: redis.Redis, job_id: str, now: Clock = utc_now) -> AiClaim | None:
    """Atomically move ai_status pending -> running. Returns a claim token or None."""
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
                data = _parse(raw)
                if data is None:
                    pipe.unwatch()
                    log.error("job record unparseable, skipping", extra=extra)
                    return None
                if data.get("status") != "completed" or data.get("ai_status") != "pending":
                    pipe.unwatch()
                    log.info("job not pending for AI, skipping", extra=extra)
                    return None
                started = iso(_resolve(now))
                data["ai_status"] = "running"
                data["ai_started_at"] = started
                pipe.multi()
                pipe.set(key, json.dumps(data), xx=True, keepttl=True)
                result = pipe.execute()
                if not result or not result[0]:
                    log.info("job key missing, skipping", extra=extra)
                    return None
                log_transition(job_id, "pending", "running")
                return AiClaim(started_at=started)
            except redis.WatchError:
                continue
    log.error("claim gave up after %d WATCH conflicts", MAX_WATCH_RETRIES, extra=extra)
    return None


def finish_ai_job(
    r: redis.Redis,
    job_id: str,
    claim: AiClaim,
    outcome: Outcome,
    now: Clock = utc_now,
) -> bool:
    """Atomically move running -> done|failed if the claim still matches.

    Merges only ai_status, ai_error and ai. Returns True only if written.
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
                data = _parse(raw)
                if data is None:
                    pipe.unwatch()
                    log.error("job record unparseable, discarding update", extra=extra)
                    return False
                if data.get("ai_status") != "running" or data.get("ai_started_at") != claim.started_at:
                    pipe.unwatch()
                    log.info("job changed since claim, discarding update", extra=extra)
                    return False
                if isinstance(outcome, AiDone):
                    data["ai_status"] = "done"
                    data["ai_error"] = None
                    data["ai"] = outcome.result.model_dump(mode="json")
                    code = None
                else:
                    data["ai_status"] = "failed"
                    data["ai_error"] = format_error(outcome.code, outcome.message)
                    data["ai"] = None
                    code = outcome.code
                pipe.multi()
                pipe.set(key, json.dumps(data), xx=True, keepttl=True)
                result = pipe.execute()
                if not result or not result[0]:
                    log.info("job key gone, discarding update", extra=extra)
                    return False
                log_transition(job_id, "running", data["ai_status"], code)
                return True
            except redis.WatchError:
                continue
    log.error("finish gave up after %d WATCH conflicts", MAX_WATCH_RETRIES, extra=extra)
    return False


def load_snippets(r: redis.Redis, job_id: str) -> list[dict]:
    """Read job:{id}:snippets. Missing or invalid yields []; never raises."""
    try:
        raw = r.get(SNIPPETS_KEY_FMT.format(job_id=job_id))
        if raw is None:
            return []
        data = json.loads(raw)
        items = data.get("snippets") if isinstance(data, dict) else None
        if not isinstance(items, list):
            return []
        return [s for s in items if isinstance(s, dict)]
    except Exception:  # noqa: BLE001 - helper must never raise
        return []
