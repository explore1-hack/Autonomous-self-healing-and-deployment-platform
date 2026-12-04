"""Result cache keyed on (model, prompt version, Prompt data section).

Only validated TriageResult JSON is ever stored. Every Redis or parse error is
logged and treated as a miss (get) or a no-op (store); nothing here raises.

`cached=True` is set by the service (AiDone(result=..., cached=True)), not by
this module: get_cached returns the result exactly as stored, and store_cached
always persists it with cached=False.
"""

import hashlib
import json
import logging

from .config import AI_CACHE_KEY_PREFIX, AI_CACHE_TTL_SECONDS
from .models import TriageResult

log = logging.getLogger(__name__)


def cache_key(model: str, prompt_version: str, data_section: str) -> str:
    # A JSON array is an unambiguous encoding of the three strings.
    canonical = json.dumps(
        [model, prompt_version, data_section],
        ensure_ascii=True,
        separators=(",", ":"),
    )
    return AI_CACHE_KEY_PREFIX + hashlib.sha256(canonical.encode("ascii")).hexdigest()


def get_cached(r, key: str) -> TriageResult | None:
    try:
        raw = r.get(key)
        if raw is None:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        return TriageResult.model_validate_json(raw)
    except Exception as exc:  # miss on Redis, decode, parse or schema errors
        log.warning("ai cache read treated as miss: %s", type(exc).__name__)
        return None


def store_cached(r, key: str, result: TriageResult) -> None:
    try:
        value = result.model_copy(update={"cached": False}).model_dump_json()
        r.set(key, value, ex=AI_CACHE_TTL_SECONDS)
    except Exception as exc:
        log.warning("ai cache write skipped: %s", type(exc).__name__)
