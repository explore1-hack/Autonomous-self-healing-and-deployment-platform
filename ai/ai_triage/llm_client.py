"""OpenAI-compatible chat-completions client.

Never logs or embeds the API key, base URL, prompt or response body in errors.
"""

import json
import time
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

from ai_triage.config import (
    LLM_MAX_OUTPUT_TOKENS,
    MAX_RESPONSE_BODY_BYTES,
    RETRY_AFTER_MAX_SECONDS,
    RETRY_DELAY_SECONDS,
    Settings,
)
from ai_triage.errors import (
    AI_UNAVAILABLE,
    LLM_ERROR,
    LLM_RATE_LIMITED,
    LLM_TIMEOUT,
    ClassifiedAiError,
)

_LOCAL_HOSTS = ("localhost", "127.0.0.1")


class _Oversize(Exception):
    pass


def _endpoint(settings: Settings) -> str:
    base = (settings.llm_base_url or "").strip()
    if not (settings.llm_api_key and base and settings.llm_model):
        raise ClassifiedAiError(AI_UNAVAILABLE, "LLM not configured")
    try:
        parsed = urlparse(base)
        host = parsed.hostname
    except ValueError:
        raise ClassifiedAiError(AI_UNAVAILABLE, "LLM not configured") from None
    if not host or not (
        parsed.scheme == "https"
        or (parsed.scheme == "http" and host in _LOCAL_HOSTS)
    ):
        raise ClassifiedAiError(AI_UNAVAILABLE, "LLM base URL must use https")
    return base.rstrip("/") + "/chat/completions"


def _messages(prompt: Any) -> list[dict]:
    """Accept the build_prompt dict, a messages list, or a plain string."""
    if isinstance(prompt, str):
        return [{"role": "user", "content": prompt}]
    if isinstance(prompt, dict):
        prompt = prompt.get("messages")
    if (
        isinstance(prompt, list)
        and prompt
        and all(
            isinstance(m, dict)
            and isinstance(m.get("role"), str)
            and isinstance(m.get("content"), str)
            for m in prompt
        )
    ):
        return prompt
    raise ClassifiedAiError("internal_error", "Internal error")


def _post(client: httpx.Client, url: str, headers: dict, body: dict) -> tuple[int, bytes, httpx.Headers]:
    """POST, streaming at most MAX_RESPONSE_BODY_BYTES of the body."""
    with client.stream("POST", url, headers=headers, content=json.dumps(body)) as resp:
        chunks: list[bytes] = []
        total = 0
        for chunk in resp.iter_bytes():
            total += len(chunk)
            if total > MAX_RESPONSE_BODY_BYTES:
                raise _Oversize()
            chunks.append(chunk)
        return resp.status_code, b"".join(chunks), resp.headers


def _retry_delay(headers: httpx.Headers) -> float:
    raw = headers.get("retry-after")
    if raw is not None:
        try:
            value = float(raw.strip())
            if value == value and value >= 0:  # not NaN
                return min(value, RETRY_AFTER_MAX_SECONDS)
        except ValueError:
            pass
    return RETRY_DELAY_SECONDS


def _bad_response() -> ClassifiedAiError:
    return ClassifiedAiError(LLM_ERROR, "response too large or malformed")


def _extract(body: bytes) -> tuple[str, dict | None]:
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
        content = data["choices"][0]["message"]["content"]
    except (ValueError, KeyError, IndexError, TypeError):
        raise _bad_response() from None
    if not isinstance(content, str):
        raise _bad_response()
    usage = data.get("usage") if isinstance(data, dict) else None
    return content, usage if isinstance(usage, dict) else None


def call_llm(
    prompt: Any,
    settings: Settings,
    client: httpx.Client | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[str, dict | None]:
    url = _endpoint(settings)
    messages = _messages(prompt)
    headers = {
        "Authorization": f"Bearer {settings.llm_api_key}",
        "Content-Type": "application/json",
    }
    body: dict[str, Any] = {
        "model": settings.llm_model,
        "messages": messages,
        "temperature": 0,
        "max_tokens": settings.llm_max_output_tokens or LLM_MAX_OUTPUT_TOKENS,
        "response_format": {"type": "json_object"},
    }

    owns_client = client is None
    if client is None:
        client = httpx.Client(timeout=httpx.Timeout(float(settings.llm_timeout_seconds)))
    try:
        transient_retried = False
        while True:
            failure: ClassifiedAiError
            delay: float = RETRY_DELAY_SECONDS
            try:
                status, raw, resp_headers = _post(client, url, headers, body)
            except _Oversize:
                raise _bad_response() from None
            except httpx.TimeoutException:
                failure = ClassifiedAiError(LLM_TIMEOUT, "LLM request timed out")
            except httpx.HTTPError:
                failure = ClassifiedAiError(LLM_ERROR, "LLM connection failed")
            else:
                if 200 <= status < 300:
                    return _extract(raw)
                if (
                    status == 400
                    and "response_format" in body
                    and b"response_format" in raw.lower()
                ):
                    del body["response_format"]
                    continue
                if status == 429:
                    failure = ClassifiedAiError(
                        LLM_RATE_LIMITED, f"provider rate limited request ({status})"
                    )
                    delay = _retry_delay(resp_headers)
                elif status >= 500:
                    failure = ClassifiedAiError(
                        LLM_ERROR, f"provider server error ({status})"
                    )
                    delay = _retry_delay(resp_headers)
                else:
                    raise ClassifiedAiError(
                        LLM_ERROR, f"provider rejected request ({status})"
                    )
            if transient_retried:
                raise failure
            transient_retried = True
            sleep(delay)
    finally:
        if owns_client:
            client.close()
