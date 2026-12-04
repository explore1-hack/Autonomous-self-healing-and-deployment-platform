import re

from ai_triage.config import MAX_ERROR_CHARS

AI_UNAVAILABLE = "ai_unavailable"
LLM_TIMEOUT = "llm_timeout"
LLM_RATE_LIMITED = "llm_rate_limited"
LLM_ERROR = "llm_error"
INVALID_OUTPUT = "invalid_output"
INTERNAL_ERROR = "internal_error"

ERROR_CODES = (
    AI_UNAVAILABLE,
    LLM_TIMEOUT,
    LLM_RATE_LIMITED,
    LLM_ERROR,
    INVALID_OUTPUT,
    INTERNAL_ERROR,
)


class ClassifiedAiError(Exception):
    def __init__(self, code: str, message: str):
        if code not in ERROR_CODES:
            code, message = INTERNAL_ERROR, "Internal error"
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://\S*")  # includes redis://
_WIN_PATH_RE = re.compile(r"[A-Za-z]:[\\/]\S*")
_PATH_RE = re.compile(r"(?<![\w.])(?:~|\.{1,2})?/[\w.\-~]+(?:/[\w.\-~]*)*")
_BEARER_RE = re.compile(r"(?i)\bbearer\s+\S+")
_KEY_RE = re.compile(
    r"\b(?:sk|pk|rk|key|tok|ghp|gho|xox[a-z])[-_][A-Za-z0-9_\-]{8,}"
    r"|\b[A-Za-z0-9_\-]{32,}\b"
)


def sanitize(text: str) -> str:
    """Strip URLs, redis:// strings, filesystem paths and key-looking strings."""
    out = _URL_RE.sub("[redacted]", text)
    out = _WIN_PATH_RE.sub("[redacted]", out)
    out = _BEARER_RE.sub("[redacted]", out)
    out = _PATH_RE.sub("[redacted]", out)
    out = _KEY_RE.sub("[redacted]", out)
    return out


def format_error(code: str, message: str) -> str:
    """Stored error string: '<code>: <message>' sanitized, capped at 200 chars."""
    if code not in ERROR_CODES:
        code, message = INTERNAL_ERROR, "Internal error"
    return f"{code}: {sanitize(message)}"[:MAX_ERROR_CHARS]
