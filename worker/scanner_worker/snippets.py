"""Code snippet capture for AI triage.

Files in the clone are read as data only: never executed, imported or built.
Snippets are redacted (credential patterns, high-entropy tokens) before they
leave the worker. ``capture_snippets`` never raises.
"""

import logging
import math
import os
import re
import stat
from collections import Counter

from scanner_worker.config import (
    SNIPPET_CONTEXT_LINES,
    SNIPPET_MAX_BYTES,
    TRIAGE_MAX_FINDINGS,
)
from scanner_worker.models import Finding

log = logging.getLogger(__name__)

MAX_FILE_BYTES = 1024 * 1024
BINARY_CHECK_BYTES = 8192
ENTROPY_MIN_LENGTH = 20
ENTROPY_THRESHOLD = 4.0  # bits per character
REDACTED = "[REDACTED]"

SECRET_PATTERNS = [
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
        re.DOTALL,
    ),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"gh[po]_[A-Za-z0-9]+"),
    re.compile(r"xox[abprs]-[A-Za-z0-9-]+"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+"),
    re.compile(
        r"(?i)\b(?:password|passwd|secret|api_key|apikey|token)\b\s*[:=]\s*\S+"
    ),
]

_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{%d,}" % ENTROPY_MIN_LENGTH)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Trivy misconfiguration ids look like "AVD-AWS-0086" / "DS002" / "KSV001".
_MISCONFIG_ID_RE = re.compile(r"^[A-Z][A-Z0-9-]*\d+$")


def _entropy(token: str) -> float:
    n = len(token)
    return -sum((c / n) * math.log2(c / n) for c in Counter(token).values())


def _redact(text: str) -> str:
    for pattern in SECRET_PATTERNS:
        text = pattern.sub(REDACTED, text)
    return _TOKEN_RE.sub(
        lambda m: REDACTED if _entropy(m.group(0)) >= ENTROPY_THRESHOLD else m.group(0),
        text,
    )


def _truncate_utf8(text: str, max_bytes: int) -> str:
    data = text.encode("utf-8")
    if len(data) <= max_bytes:
        return text
    return data[:max_bytes].decode("utf-8", errors="ignore")


def _is_trivy_secret(f: Finding) -> bool:
    # The normalized Finding carries no explicit type. Trivy vulnerabilities
    # have line None; misconfig ids are uppercase+digits; anything else from
    # Trivy with a line is treated as a secret (fail closed).
    return f.tool == "trivy" and not _MISCONFIG_ID_RE.match(f.rule)


def _resolve(clone_dir: str, rel: str) -> str | None:
    if not rel or "\x00" in rel or "\\" in rel or rel.startswith("/"):
        return None
    if re.match(r"^[A-Za-z]:", rel):
        return None
    parts = rel.split("/")
    if any(p in ("..", "") for p in parts):
        return None
    root = os.path.abspath(clone_dir)
    path = os.path.abspath(os.path.join(root, *parts))
    if os.path.commonpath([root, path]) != root or path == root:
        return None
    return path


def _capture_one(clone_dir: str, index: int, f: Finding) -> dict | None:
    path = _resolve(clone_dir, f.file)
    if path is None:
        return None
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    if st.st_size > MAX_FILE_BYTES:
        return None
    with open(path, "rb") as fh:
        data = fh.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES or b"\x00" in data[:BINARY_CHECK_BYTES]:
        return None
    lines = data.decode("utf-8", errors="replace").splitlines()
    if not lines or f.line is None or f.line < 1 or f.line > len(lines):
        return None
    start = max(1, f.line - SNIPPET_CONTEXT_LINES)
    end = min(len(lines), f.line + SNIPPET_CONTEXT_LINES)
    text = "\n".join(lines[start - 1 : end])
    text = _CONTROL_RE.sub("", text.replace("\r", ""))
    text = _truncate_utf8(_redact(text), SNIPPET_MAX_BYTES)
    return {
        "finding_index": index,
        "file": f.file,
        "start_line": start,
        "end_line": end,
        "text": text,
    }


def capture_snippets(clone_dir: str, findings: list[Finding]) -> list[dict]:
    out: list[dict] = []
    try:
        for index, f in enumerate(findings[:TRIAGE_MAX_FINDINGS]):
            try:
                if f.line is None or _is_trivy_secret(f):
                    continue
                snippet = _capture_one(clone_dir, index, f)
                if snippet is not None:
                    out.append(snippet)
            except Exception as exc:  # one finding never affects the others
                log.warning("snippet capture failed: %s", type(exc).__name__)
    except Exception as exc:
        log.warning("snippet capture aborted: %s", type(exc).__name__)
    return out
