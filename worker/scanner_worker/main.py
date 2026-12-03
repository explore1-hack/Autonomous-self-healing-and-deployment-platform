"""Worker entrypoint: strict startup order, then the queue loop."""
import logging
import os
import shutil
import time

import redis

from scanner_worker import queue as queue_mod
from scanner_worker.clone import CLONES_DIR
from scanner_worker.config import (
    HOME_DIR,
    TMP_DIR,
    WORK_DIR,
    XDG_CACHE_DIR,
    XDG_CONFIG_DIR,
    Settings,
)
from scanner_worker.logging_setup import setup_logging
from scanner_worker.recovery import recovery_sweep

log = logging.getLogger("scanner_worker.main")


def purge_work_dir(work_root: str = WORK_DIR) -> None:
    """Delete everything under work_root (not the root itself). Never follows symlinks."""
    try:
        entries = list(os.scandir(work_root))
    except FileNotFoundError:
        return
    for entry in entries:
        try:
            if entry.is_dir(follow_symlinks=False):
                shutil.rmtree(entry.path)
            else:
                os.unlink(entry.path)
        except OSError:
            log.error("failed to purge entry under work dir: %r", entry.name)


def create_work_dirs(work_root: str = WORK_DIR) -> None:
    os.makedirs(work_root, mode=0o700, exist_ok=True)
    rel = lambda p: os.path.join(work_root, os.path.relpath(p, WORK_DIR))
    for path in (HOME_DIR, XDG_CACHE_DIR, XDG_CONFIG_DIR, TMP_DIR, CLONES_DIR):
        target = rel(path)
        os.makedirs(target, mode=0o700, exist_ok=True)
        os.chmod(target, 0o700)


def main(
    *,
    work_root: str = WORK_DIR,
    client_factory=None,
    run_loop=queue_mod.run_queue_loop,
    sweep=recovery_sweep,
    install_signals: bool = True,
) -> int:
    setup_logging()
    try:
        settings = Settings()
    except Exception:
        # Never include the validation error: it may echo the value.
        log.error("invalid or missing configuration: REDIS_URL")
        return 1
    redis_url = settings.redis_url
    factory = client_factory or (lambda: queue_mod.make_redis_client(redis_url))

    purge_work_dir(work_root)
    create_work_dirs(work_root)

    last_sweep = None
    try:
        sweep(factory(), time.time())
        last_sweep = time.monotonic()
    except (redis.ConnectionError, redis.TimeoutError):
        log.error("startup recovery sweep skipped: redis unavailable")
    except Exception:
        log.exception("startup recovery sweep failed")

    if install_signals:
        queue_mod.install_signal_handlers()
    return run_loop(factory, last_sweep=last_sweep)
