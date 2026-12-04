"""Strict validator for untrusted LLM output.

Pure text processing: never applies a diff, executes anything or fetches URLs.
`validate` raises only ClassifiedAiError("invalid_output", ...).
"""
import json
import re
from collections.abc import Iterable

from ai_triage.config import (
    MAX_DIFF_BYTES,
    MAX_EXPLANATION_CHARS,
    MAX_RAW_OUTPUT_BYTES,
)
from ai_triage.errors import INVALID_OUTPUT, ClassifiedAiError
from ai_triage.models import Finding, Snippet, TriageItem

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")  # keeps \t and \n
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$")
_MISCONFIG_ID_RE = re.compile(r"^[A-Z][A-Z0-9-]*\d+$")  # same rule as the worker


def _clean(text: str) -> str:
    return _CONTROL_RE.sub("", text)


def _is_secret_finding(f: Finding) -> bool:
    return f.tool == "trivy" and f.line is not None and not _MISCONFIG_ID_RE.match(f.rule)


def _safe_relative_path(path: str) -> bool:
    if not path or "\x00" in path or "\\" in path or path.startswith("/"):
        return False
    if re.match(r"^[A-Za-z]:", path) or ":" in path.split("/")[0]:
        return False
    return all(seg not in ("", ".", "..") for seg in path.split("/"))


def _parse_unified_diff(diff: str, expected_file: str, start: int, end: int) -> str | None:
    """Return `diff` unchanged if it is a safe single-file, single-hunk unified
    diff for `expected_file` whose old range lies in [start, end]; else None."""
    try:
        if not isinstance(diff, str) or not diff or "\x00" in diff:
            return None
        if len(diff.encode("utf-8")) > MAX_DIFF_BYTES:
            return None
        if not _safe_relative_path(expected_file):
            return None
        lines = diff.split("\n")
        if lines and lines[-1] == "":
            lines.pop()  # one trailing newline is fine
        if len(lines) < 4:
            return None
        if lines[0] != f"--- a/{expected_file}" or lines[1] != f"+++ b/{expected_file}":
            return None
        m = _HUNK_RE.match(lines[2])
        if not m:
            return None
        old_start = int(m.group(1))
        old_n = 1 if m.group(2) is None else int(m.group(2))
        new_n = 1 if m.group(4) is None else int(m.group(4))
        old_seen = new_seen = 0
        for line in lines[3:]:
            if line.startswith("\\"):  # "\ No newline at end of file"
                continue
            tag = line[:1]
            if tag == " ":
                old_seen += 1
                new_seen += 1
            elif tag == "-":
                old_seen += 1
            elif tag == "+":
                new_seen += 1
            else:
                return None  # includes second hunk/file headers and blank lines
        if old_seen != old_n or new_seen != new_n:
            return None
        if old_n == 0:
            if not (start - 1 <= old_start <= end):
                return None
        elif old_start < start or old_start + old_n - 1 > end:
            return None
        return diff
    except Exception:
        return None


def _fail(msg: str) -> ClassifiedAiError:
    return ClassifiedAiError(INVALID_OUTPUT, msg)


def validate(
    raw_text: str,
    triage_set: list[Finding],
    snippets: Iterable[Snippet] | None = None,
) -> list[TriageItem]:
    """Validate raw LLM output; return sorted TriageItems or raise
    ClassifiedAiError('invalid_output', ...)."""
    try:
        return _validate(raw_text, triage_set, snippets)
    except ClassifiedAiError:
        raise
    except Exception:
        raise _fail("malformed output") from None


def _validate(raw_text, triage_set, snippets) -> list[TriageItem]:
    if not isinstance(raw_text, str):
        raise _fail("output is not text")
    if len(raw_text.encode("utf-8", "replace")) > MAX_RAW_OUTPUT_BYTES:
        raise _fail("output too large")
    try:
        data = json.loads(raw_text)
    except (ValueError, RecursionError):
        raise _fail("output is not a single JSON object") from None
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        raise _fail("output does not match schema")

    snip_by_index: dict[int, Snippet] = {}
    for s in snippets or []:
        snip_by_index.setdefault(s.finding_index, s)

    seen: set[int] = set()
    items: list[TriageItem] = []
    for raw in data["items"]:
        if not isinstance(raw, dict):
            continue
        idx, rank, expl = raw.get("finding_index"), raw.get("rank"), raw.get("explanation")
        if type(idx) is not int or not (0 <= idx < len(triage_set)):
            continue
        if type(rank) is not int or rank < 1:
            continue
        if not isinstance(expl, str):
            continue
        expl = _clean(expl)
        if not expl.strip():
            continue
        if idx in seen:
            continue
        seen.add(idx)
        expl = expl[:MAX_EXPLANATION_CHARS]

        diff_out: str | None = None
        diff = raw.get("diff")
        finding = triage_set[idx]
        snip = snip_by_index.get(idx)
        if isinstance(diff, str) and snip is not None and not _is_secret_finding(finding):
            diff_out = _parse_unified_diff(
                _clean(diff), finding.file, snip.start_line, snip.end_line
            )
        items.append(TriageItem(finding_index=idx, rank=rank, explanation=expl, diff=diff_out))

    if not items:
        raise _fail("no usable items")
    items.sort(key=lambda i: (i.rank, i.finding_index))
    return items
