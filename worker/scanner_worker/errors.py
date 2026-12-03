import os
import re
from dataclasses import dataclass

from scanner_worker.config import MAX_ERROR_CHARS

INVALID_URL = "invalid_url"
REPO_NOT_FOUND = "repo_not_found"
REPO_PRIVATE = "repo_private"
CLONE_TIMEOUT = "clone_timeout"
REPO_TOO_LARGE = "repo_too_large"
SCAN_TIMEOUT = "scan_timeout"
SCAN_ERROR = "scan_error"
INTERNAL_ERROR = "internal_error"

ERROR_MESSAGES: dict[str, str] = {
    INVALID_URL: "Invalid repository URL",
    REPO_NOT_FOUND: "Repository not found or is private",
    REPO_PRIVATE: "Repository is private or requires authentication",
    CLONE_TIMEOUT: "Clone exceeded the time limit",
    REPO_TOO_LARGE: "Repository exceeds the size or file limit",
    SCAN_TIMEOUT: "Scan exceeded the time limit",
    SCAN_ERROR: "Scan failed",
    INTERNAL_ERROR: "Internal error",
}


@dataclass(frozen=True)
class ClassifiedError:
    code: str
    message: str


class ClassifiedErrorException(Exception):
    def __init__(self, error: ClassifiedError):
        super().__init__(f"{error.code}: {error.message}")
        self.error = error


def classified(code: str) -> ClassifiedError:
    """Build a ClassifiedError with the fixed message for `code`."""
    if code not in ERROR_MESSAGES:
        code = INTERNAL_ERROR
    return ClassifiedError(code, ERROR_MESSAGES[code])


_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://\S*")
_PATH_RE = re.compile(r"/(?:work|opt|app|tmp)(?:/\S*)?")
_MIN_ENV_VALUE_LEN = 4


def sanitize(text: str) -> str:
    """Strip URLs (incl. credentialed URLs and redis:// strings), container
    paths and environment values from text."""
    out = _URL_RE.sub("[redacted]", text)
    out = _PATH_RE.sub("[redacted]", out)
    values = sorted(
        {v for v in os.environ.values() if len(v) >= _MIN_ENV_VALUE_LEN},
        key=len,
        reverse=True,
    )
    for v in values:
        out = out.replace(v, "[redacted]")
    return out


def format_error(err: ClassifiedError) -> str:
    """Stored error string: '<code>: <message>' capped at 200 chars."""
    return f"{err.code}: {sanitize(err.message)}"[:MAX_ERROR_CHARS]
