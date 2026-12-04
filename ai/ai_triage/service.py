"""AI triage service: per-job processing and the queue loop.

Logs never contain prompts, snippets, LLM output, the cache key or the API key.
Importing this module has no side effects (no signal handlers, no loop).
"""

import json
import logging
import sys
import time
import uuid
from collections.abc import Callable
from datetime import datetime

import redis
from pydantic import ValidationError

from ai_triage.cache import cache_key, get_cached, store_cached
from ai_triage.config import (
    AI_QUEUE_KEY,
    BLPOP_TIMEOUT_SECONDS,
    JOB_KEY_FMT,
    PROMPT_VERSION,
    Settings,
)
from ai_triage.errors import (
    AI_UNAVAILABLE,
    INTERNAL_ERROR,
    ClassifiedAiError,
)
from ai_triage.llm_client import call_llm
from ai_triage.logging_setup import setup_logging
from ai_triage.models import Finding, Snippet, TriageResult
from ai_triage.prompt import build_prompt, select_triage_set
from ai_triage.recovery import recovery_sweep
from ai_triage.store import (
    AiDone,
    AiFailed,
    claim_ai_job,
    finish_ai_job,
    iso,
    load_snippets,
    utc_now,
)
from ai_triage.validator import validate

log = logging.getLogger("ai_triage.service")

BACKOFF_START_SECONDS = 1
BACKOFF_MAX_SECONDS = 30
SWEEP_INTERVAL_SECONDS = 60

_shutdown_requested = False


def request_shutdown() -> None:
    global _shutdown_requested
    _shutdown_requested = True


def _handle_signal(signum, frame) -> None:  # sets a flag only
    request_shutdown()


def _is_uuid4(value: str) -> bool:
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        return False
    return parsed.version == 4 and str(parsed) == value


def _load_findings(r: redis.Redis, job_id: str) -> list[Finding]:
    raw = r.get(JOB_KEY_FMT.format(job_id=job_id))
    if raw is None:
        raise ValueError("job record missing")
    data = json.loads(raw)
    findings = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(findings, list):
        raise ValueError("job record has no findings")
    return [Finding.model_validate(f) for f in findings]


def _to_snippet_models(snippets: list[dict]) -> list[Snippet]:
    out: list[Snippet] = []
    for s in snippets:
        try:
            out.append(Snippet.model_validate(s))
        except ValidationError:
            continue  # unusable snippet: treated as absent
    return out


def _run_triage(
    r: redis.Redis,
    job_id: str,
    settings: Settings,
    llm_call: Callable,
    now: Callable[[], datetime] | datetime,
    stats: dict,
) -> TriageResult:
    findings = _load_findings(r, job_id)  # stored order; finding_index == position
    snippet_dicts = load_snippets(r, job_id)
    snippet_models = _to_snippet_models(snippet_dicts)

    # select_triage_set works on dicts (or models) and keeps finding_index = stored position.
    triage_set = select_triage_set([f.model_dump() for f in findings], snippet_dicts)
    prompt = build_prompt(triage_set)
    stats["dropped_findings"] = prompt["dropped"]
    # Findings actually sent: build_prompt drops from the END, so the sent ones are
    # exactly stored positions [0, sent). validate() must only accept those indexes.
    sent = len(triage_set) - prompt["dropped"]

    key = cache_key(settings.llm_model, PROMPT_VERSION, prompt["data_section"])
    cached = get_cached(r, key)
    if cached is not None:
        stats["cache_hit"] = True
        return cached.model_copy(update={"cached": True})

    stats["cache_hit"] = False
    started = time.monotonic()
    response = llm_call(prompt, settings)
    stats["latency_ms"] = int((time.monotonic() - started) * 1000)
    if isinstance(response, tuple):
        text, usage = response[0], (response[1] if len(response) > 1 else None)
    else:
        text, usage = response, None
    if isinstance(usage, dict):
        for src, dst in (("prompt_tokens", "prompt_tokens"), ("completion_tokens", "completion_tokens")):
            value = usage.get(src)
            if type(value) is int:
                stats[dst] = value

    items = validate(text, findings[:sent], snippet_models)
    current = now() if callable(now) else now
    result = TriageResult(
        model=settings.llm_model,
        cached=False,
        prompt_version=PROMPT_VERSION,
        items=items,
        generated_at=iso(current),
    )
    store_cached(r, key, result)
    return result


def process_one_job(
    r: redis.Redis,
    job_id,
    settings: Settings,
    *,
    llm_call: Callable = call_llm,
    now: Callable[[], datetime] | datetime = utc_now,
) -> str | None:
    """Process one popped queue entry. Returns "done", "failed", or None (discarded)."""
    if isinstance(job_id, bytes):
        job_id = job_id.decode("utf-8", errors="replace")
    if not _is_uuid4(job_id):
        log.warning("discarding queue entry that is not a UUID v4")
        return None

    claim = claim_ai_job(r, job_id, now)
    if claim is None:
        return None

    extra = {"job_id": job_id}
    stats: dict = {}
    outcome: AiDone | AiFailed
    try:
        if not (settings.llm_api_key and settings.llm_base_url and settings.llm_model):
            outcome = AiFailed(AI_UNAVAILABLE, "LLM not configured")
        else:
            outcome = AiDone(_run_triage(r, job_id, settings, llm_call, now, stats))
    except ClassifiedAiError as exc:
        outcome = AiFailed(exc.code, exc.message)
    except Exception as exc:  # noqa: BLE001 - every claimed job must reach a final state
        # Type name only: exception text may echo prompt, snippet or provider content.
        log.error("unexpected error: %s", type(exc).__name__, extra=extra)
        outcome = AiFailed(INTERNAL_ERROR, "Internal error")

    written = finish_ai_job(r, job_id, claim, outcome, now)

    fields = dict(extra)
    fields.update(stats)
    if isinstance(outcome, AiFailed):
        fields["error_code"] = outcome.code
    log.info("ai job finished (written=%s)", written, extra=fields)
    return "done" if isinstance(outcome, AiDone) else "failed"


def _default_redis_factory(url: str) -> redis.Redis:
    return redis.Redis.from_url(
        url,
        decode_responses=True,
        socket_timeout=BLPOP_TIMEOUT_SECONDS + 10,
        socket_connect_timeout=5,
        health_check_interval=30,
    )


def _connect(
    factory: Callable[[str], redis.Redis],
    url: str,
    sleep: Callable[[float], None],
) -> redis.Redis | None:
    """Connect with 1..30 s exponential backoff. None if shutdown was requested."""
    backoff = BACKOFF_START_SECONDS
    while not _shutdown_requested:
        try:
            client = factory(url)
            client.ping()
            return client
        except redis.RedisError:
            log.error("redis unavailable, retrying in %ds", backoff)
            sleep(backoff)
            backoff = min(backoff * 2, BACKOFF_MAX_SECONDS)
    return None


def main(
    *,
    settings: Settings | None = None,
    redis_factory: Callable[[str], redis.Redis] = _default_redis_factory,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    llm_call: Callable = call_llm,
    wall_now: Callable[[], datetime] = utc_now,
    install_signals: bool = True,
) -> int:
    global _shutdown_requested
    _shutdown_requested = False
    setup_logging()

    if settings is None:
        try:
            settings = Settings()
        except ValidationError:
            log.error("invalid configuration: REDIS_URL is required")
            return 1
    if not (settings.llm_api_key and settings.llm_base_url and settings.llm_model):
        log.warning("LLM not configured; jobs will fail with ai_unavailable")

    if install_signals:
        import signal

        signal.signal(signal.SIGTERM, _handle_signal)
        signal.signal(signal.SIGINT, _handle_signal)

    r = _connect(redis_factory, settings.redis_url, sleep)
    if r is None:
        return 0

    last_sweep: float | None = None
    while not _shutdown_requested:
        popped_id = None
        try:
            if last_sweep is None or clock() - last_sweep >= SWEEP_INTERVAL_SECONDS:
                last_sweep = clock()
                try:
                    count = recovery_sweep(r, wall_now)
                    if count:
                        log.info("recovery sweep re-queued %d job(s)", count)
                except redis.RedisError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log.error("recovery sweep failed: %s", type(exc).__name__)
                if _shutdown_requested:
                    break
            try:
                popped = r.blpop(AI_QUEUE_KEY, timeout=BLPOP_TIMEOUT_SECONDS)
            except redis.TimeoutError:
                continue  # read timeout on a healthy connection: idle poll
            if popped is None:
                continue
            popped_id = popped[1]
            process_one_job(r, popped_id, settings, llm_call=llm_call, now=wall_now)
        except redis.RedisError as exc:
            log.error("redis error in queue loop: %s", type(exc).__name__)
            r = _connect(redis_factory, settings.redis_url, sleep)
            if r is None:
                break
            if popped_id is not None:
                # Best effort: the entry may have been lost before the claim. A duplicate
                # is harmless because the claim is a compare-and-set on ai_status.
                try:
                    r.rpush(AI_QUEUE_KEY, popped_id)
                except redis.RedisError:
                    pass
        except Exception as exc:  # noqa: BLE001
            log.error("unexpected error in queue loop: %s", type(exc).__name__)
            sleep(BACKOFF_START_SECONDS)
    log.info("shutting down")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
