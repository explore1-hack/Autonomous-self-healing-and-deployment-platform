"""Findings normalizer: raw Semgrep/Trivy JSON -> one list of Finding.

Pure: no file, network, clock or process access. Paths are handled with
PurePosixPath string logic only.

Conventions (measured against real semgrep 1.187.0 / trivy 0.77.0 output):
- Semgrep ``check_id`` looks like ``opt.semgrep-rules.<rule-id>`` (prefix from
  the --config path). ``rule`` is the LAST dot-separated segment; rule ids in
  the baked ruleset contain no dots.
- Semgrep ``path`` is absolute under the scan root; Trivy ``Target`` is relative
  to it. Both forms are accepted: an absolute path must lie under
  ``clone_dir_prefix`` (prefix stripped), a relative path is kept. Any ``..``
  segment, or an absolute path outside the prefix, drops the finding.
- Trivy misconfigurations use ``ID`` (no AVDID); missing StartLine -> line None.
  Only entries with Status "FAIL" (or no Status) are emitted.
- Secret redaction is structural: Trivy ``Match``/``Code``/``Secret`` and
  Semgrep ``extra.lines`` are never read.

Runner contract (summary): ``findings_summary`` must come from the FULL
pre-truncation list (Req 7.14). Call ``normalize_with_summary()`` once; it
returns ``(findings_capped, truncated, summary)``. ``normalize()`` keeps the
two-value signature from the design and is equivalent minus the summary.
``summarize()`` is exposed for callers that hold a full list.
"""

import unicodedata
from pathlib import PurePosixPath

from scanner_worker.config import MAX_FINDINGS, MAX_MESSAGE_CHARS
from scanner_worker.models import Finding

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
_TRIVY_SEVERITY = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}

_SKIP = (KeyError, TypeError, AttributeError, ValueError)


def _map_semgrep_severity(value) -> str:
    return _SEMGREP_SEVERITY.get(value, "info") if isinstance(value, str) else "info"


def _map_trivy_severity(value) -> str:
    return _TRIVY_SEVERITY.get(value, "info") if isinstance(value, str) else "info"


def _clean_message(text: str) -> str:
    if not isinstance(text, str):
        raise TypeError("message must be str")
    stripped = "".join(c for c in text if unicodedata.category(c) != "Cc")
    return stripped[:MAX_MESSAGE_CHARS]


def _clean_line(value) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return value


def _relativize(raw_path, prefix: str) -> str | None:
    """Return a safe posix-relative path, or None if it must be dropped."""
    if not isinstance(raw_path, str) or not raw_path:
        return None
    if len(raw_path) >= 2 and raw_path[0].isascii() and raw_path[0].isalpha() and raw_path[1] == ":":
        return None  # Windows drive path: absolute, never valid in a Linux clone
    path = PurePosixPath(raw_path.replace("\\", "/"))
    if path.is_absolute():
        try:
            path = path.relative_to(PurePosixPath(prefix.replace("\\", "/")))
        except ValueError:
            return None
        if path.is_absolute():
            return None
    if ".." in path.parts:
        return None
    result = path.as_posix()
    if result in ("", "."):
        return None
    return result


def _items(container, key):
    value = container.get(key) if isinstance(container, dict) else None
    return value if isinstance(value, list) else []


def _from_semgrep(raw, prefix: str) -> list[Finding]:
    out: list[Finding] = []
    for item in _items(raw, "results"):
        try:
            check_id = item["check_id"]
            if not isinstance(check_id, str) or not check_id:
                continue
            rule = check_id.rsplit(".", 1)[-1]
            file = _relativize(item["path"], prefix)
            if file is None or not rule:
                continue
            extra = item["extra"]
            message = _clean_message(extra["message"])
            start = item.get("start")
            line = _clean_line(start.get("line")) if isinstance(start, dict) else None
            out.append(
                Finding(
                    tool="semgrep",
                    severity=_map_semgrep_severity(extra.get("severity")),
                    file=file,
                    line=line,
                    rule=rule,
                    message=message,
                )
            )
        except _SKIP:
            continue
    return out


def _vuln_message(vuln: dict) -> str:
    pkg = vuln["PkgName"]
    if not isinstance(pkg, str) or not pkg:
        raise TypeError("PkgName")
    text = pkg
    installed = vuln.get("InstalledVersion")
    if isinstance(installed, str) and installed:
        text += f": installed {installed}"
    fixed = vuln.get("FixedVersion")
    if isinstance(fixed, str) and fixed:
        text += f", fixed in {fixed}"
    return _clean_message(text)


def _from_trivy(raw, prefix: str) -> list[Finding]:
    out: list[Finding] = []
    for result in _items(raw, "Results"):
        try:
            file = _relativize(result["Target"], prefix)
        except _SKIP:
            continue
        if file is None:
            continue

        for vuln in _items(result, "Vulnerabilities"):
            try:
                rule = vuln["VulnerabilityID"]
                if not isinstance(rule, str) or not rule:
                    continue
                out.append(
                    Finding(
                        tool="trivy",
                        severity=_map_trivy_severity(vuln.get("Severity")),
                        file=file,
                        line=None,
                        rule=rule,
                        message=_vuln_message(vuln),
                    )
                )
            except _SKIP:
                continue

        # Secrets: only RuleID, Severity, StartLine, Title are read.
        for secret in _items(result, "Secrets"):
            try:
                rule = secret["RuleID"]
                if not isinstance(rule, str) or not rule:
                    continue
                out.append(
                    Finding(
                        tool="trivy",
                        severity=_map_trivy_severity(secret.get("Severity")),
                        file=file,
                        line=_clean_line(secret.get("StartLine")),
                        rule=rule,
                        message=_clean_message(secret["Title"]),
                    )
                )
            except _SKIP:
                continue

        for mis in _items(result, "Misconfigurations"):
            try:
                status = mis.get("Status")
                if status is not None and status != "FAIL":
                    continue
                rule = mis["ID"]
                if not isinstance(rule, str) or not rule:
                    continue
                cause = mis.get("CauseMetadata")
                line = _clean_line(cause.get("StartLine")) if isinstance(cause, dict) else None
                out.append(
                    Finding(
                        tool="trivy",
                        severity=_map_trivy_severity(mis.get("Severity")),
                        file=file,
                        line=line,
                        rule=rule,
                        message=_clean_message(mis["Message"]),
                    )
                )
            except _SKIP:
                continue
    return out


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.tool, f.file, f.line, f.rule)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def _sort_key(f: Finding):
    return (
        SEVERITY_RANK[f.severity],
        f.file,
        (f.line is None, f.line or 0),
        f.tool,
        f.rule,
    )


def summarize(findings: list[Finding]) -> dict[str, int]:
    """Zero-filled five-key severity count. Pass the FULL pre-truncation list."""
    summary = {k: 0 for k in SEVERITY_RANK}
    for f in findings:
        summary[f.severity] += 1
    return summary


def normalize_full(semgrep_raw, trivy_raw, clone_dir_prefix: str) -> list[Finding]:
    """Deduped, ordered list with NO cap applied."""
    raw = _from_semgrep(semgrep_raw, clone_dir_prefix) + _from_trivy(
        trivy_raw, clone_dir_prefix
    )
    return sorted(_dedupe(raw), key=_sort_key)


def normalize_with_summary(
    semgrep_raw, trivy_raw, clone_dir_prefix: str
) -> tuple[list[Finding], bool, dict[str, int]]:
    """Returns (findings capped at MAX_FINDINGS, truncated, summary of full list)."""
    full = normalize_full(semgrep_raw, trivy_raw, clone_dir_prefix)
    return full[:MAX_FINDINGS], len(full) > MAX_FINDINGS, summarize(full)


def normalize(
    semgrep_raw, trivy_raw, clone_dir_prefix: str
) -> tuple[list[Finding], bool]:
    """Returns (findings, truncated). Use normalize_with_summary() when the
    summary of the full list is also needed."""
    findings, truncated, _ = normalize_with_summary(
        semgrep_raw, trivy_raw, clone_dir_prefix
    )
    return findings, truncated
