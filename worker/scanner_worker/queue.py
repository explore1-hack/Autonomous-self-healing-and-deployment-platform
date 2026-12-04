"""Main queue loop: BLPOP jobs:queue, one job at a time, periodic Recovery Sweep.

Importing this module has no side effects (no signal handlers, no loop).
"""
import logging
import signal
import time
import uuid
from typing import Callable

import redis

from scanner_worker.config import (
    BLPOP_TIMEOUT_SECONDS,
    JOBS_QUEUE_KEY,
    RECOVERY_SWEEP_INTERVAL_SECONDS,
)
from scanner_worker.recovery import recovery_sweep
from scanner_worker.runner import process_one_job

log = logging.getLogger("scanner_worker.queue")

BACKOFF_START_SECONDS = 1
BACKOFF_MAX_SECONDS = 30

_shutdown_requested = False


def _handle_signal(signum, frame) -> None:
    global _shutdown_requested
    _shutdown_requested = True


def shutdown_requested() -> bool:
    return _shutdown_requested


def install_signal_handlers() -> None:
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)


def is_uuid_v4(value: str) -> bool:
    """True only for the canonical lowercase hyphenated UUID v4 form."""
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        return False
    return parsed.version == 4 and str(parsed) == value


def make_redis_client(redis_url: str) -> redis.Redis:
    return redis.Redis.from_url(
        redis_url,
        decode_responses=True,
        socket_timeout=BLPOP_TIMEOUT_SECONDS + 10,
        socket_connect_timeout=5,
        health_check_interval=30,
    )


def run_queue_loop(
    client_factory: Callable[[], redis.Redis],
    *,
    runner=process_one_job,
    sweep=recovery_sweep,
    shutdown: Callable[[], bool] = shutdown_requested,
    clock: Callable[[], float] = time.monotonic,
    wall_clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    last_sweep: float | None = None,
) -> int:
    """Run until shutdown is requested. Returns 0.

    `last_sweep` is a monotonic timestamp of the last sweep (None = sweep soon).
    """
    backoff = BACKOFF_START_SECONDS
    r: redis.Redis | None = None
    sweep_due_at = None if last_sweep is None else last_sweep + RECOVERY_SWEEP_INTERVAL_SECONDS

    def sweep_due() -> bool:
        return sweep_due_at is None or clock() >= sweep_due_at

    while True:
        if shutdown():
            return 0
        try:
            if r is None:
                r = client_factory()
            if sweep_due():
                sweep(r, wall_clock())
                sweep_due_at = clock() + RECOVERY_SWEEP_INTERVAL_SECONDS
                if shutdown():
                    return 0
            try:
                popped = r.blpop(JOBS_QUEUE_KEY, timeout=BLPOP_TIMEOUT_SECONDS)
            except redis.TimeoutError:
                # Read timeout on an otherwise healthy connection: idle poll.
                backoff = BACKOFF_START_SECONDS
                continue
            backoff = BACKOFF_START_SECONDS
            if popped is None:
                continue
            entry = popped[1]
            if isinstance(entry, bytes):
                entry = entry.decode("utf-8", errors="replace")
            if not is_uuid_v4(entry):
                log.warning("discarded malformed queue entry: %r", entry[:64])
                continue
            runner(r, entry, shutdown_requested=shutdown)
        except (redis.ConnectionError, redis.TimeoutError):
            log.error("redis connection lost, retrying in %ds", backoff)
            r = None
            if shutdown():
                return 0
            sleep(backoff)
            backoff = min(backoff * 2, BACKOFF_MAX_SECONDS)
        except Exception:
            log.exception("unexpected error in queue loop")
            sleep(BACKOFF_START_SECONDS)
