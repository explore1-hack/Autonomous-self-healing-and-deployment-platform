"""Pure report builder: payload, fingerprint, and self-contained HTML (no I/O)."""
import hashlib
import html
import json
from datetime import datetime, timezone

from app.models import SEVERITIES, JobRecord

SEMGREP_VERSION = "1.187.0"
TRIVY_VERSION = "0.77.0"
SCANNER_VERSIONS = {"semgrep": SEMGREP_VERSION, "trivy": TRIVY_VERSION}
REPORT_TITLE = "RepoExorcist Scan Report"


def _fmt_generated_at(generated_at) -> str:
    if isinstance(generated_at, datetime):
        if generated_at.tzinfo is None:
            generated_at = generated_at.replace(tzinfo=timezone.utc)
        return generated_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(generated_at)


def build_report_payload(record: JobRecord, generated_at) -> dict:
    ai = None
    if record.ai_status == "done" and record.ai is not None:
        ai = {
            "model": record.ai.model,
            "cached": record.ai.cached,
            "items": [
                {
                    "finding_index": i.finding_index,
                    "rank": i.rank,
                    "explanation": i.explanation,
                    "diff": i.diff,
                }
                for i in record.ai.items
            ],
        }
    return {
        "title": REPORT_TITLE,
        "generated_at": _fmt_generated_at(generated_at),
        "job_id": record.job_id,
        "repo_url": record.repo_url,
        "status": record.status,
        "created_at": record.created_at,
        "started_at": record.started_at,
        "finished_at": record.finished_at,
        "scanner_versions": dict(SCANNER_VERSIONS),
        "findings_summary": {s: record.findings_summary.get(s, 0) for s in SEVERITIES},
        "findings_truncated": record.findings_truncated,
        "findings": [
            {
                "tool": f.tool,
                "severity": f.severity,
                "file": f.file,
                "line": f.line,
                "rule": f.rule,
                "message": f.message,
            }
            for f in record.findings
        ],
        "ai_status": record.ai_status,
        "ai_error": record.ai_error,
        "ai": ai,
    }


def fingerprint(payload: dict) -> str:
    body = {k: v for k, v in payload.items() if k != "fingerprint"}
    canonical = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _e(v) -> str:
    return html.escape(str(v), quote=True)


def _opt(v) -> str:
    return "-" if v is None else _e(v)


_STYLE = """
body{font-family:system-ui,Arial,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#111}
table{border-collapse:collapse;width:100%;font-size:.9rem}
th,td{border:1px solid #ccc;padding:.3rem .5rem;text-align:left;vertical-align:top;word-break:break-word}
th{background:#f0f0f0}
pre{background:#f6f6f6;border:1px solid #ddd;padding:.6rem;white-space:pre-wrap;word-break:break-word}
code{word-break:break-all}
section{margin-bottom:1.5rem}
@media print{body{margin:0;max-width:none}pre,tr{page-break-inside:avoid}}
"""


def _kv_rows(pairs) -> str:
    return "".join(f"<tr><th>{_e(k)}</th><td>{v}</td></tr>" for k, v in pairs)


def render_html(payload: dict) -> str:
    fp = payload.get("fingerprint") or fingerprint(payload)
    sv = payload.get("scanner_versions") or {}
    summary = payload.get("findings_summary") or {}
    findings = payload.get("findings") or []

    meta = _kv_rows(
        [
            ("Job ID", _opt(payload.get("job_id"))),
            ("Repository", _opt(payload.get("repo_url"))),
            ("Status", _opt(payload.get("status"))),
            ("Created", _opt(payload.get("created_at"))),
            ("Started", _opt(payload.get("started_at"))),
            ("Finished", _opt(payload.get("finished_at"))),
            ("Generated (UTC)", _opt(payload.get("generated_at"))),
            ("Semgrep", _opt(sv.get("semgrep"))),
            ("Trivy", _opt(sv.get("trivy"))),
        ]
    )

    summary_head = "".join(f"<th>{_e(s)}</th>" for s in SEVERITIES)
    summary_row = "".join(f"<td>{_opt(summary.get(s, 0))}</td>" for s in SEVERITIES)

    trunc = ""
    if payload.get("findings_truncated"):
        trunc = "<p><strong>Note:</strong> the findings list is truncated.</p>"

    if findings:
        rows = "".join(
            "<tr>"
            f"<td>{i}</td><td>{_opt(f.get('tool'))}</td><td>{_opt(f.get('severity'))}</td>"
            f"<td>{_opt(f.get('file'))}</td><td>{_opt(f.get('line'))}</td>"
            f"<td>{_opt(f.get('rule'))}</td><td>{_opt(f.get('message'))}</td>"
            "</tr>"
            for i, f in enumerate(findings)
        )
        table = (
            "<table><thead><tr><th>#</th><th>Tool</th><th>Severity</th><th>File</th>"
            "<th>Line</th><th>Rule</th><th>Message</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
    else:
        table = "<p>No findings.</p>"

    ai = payload.get("ai")
    if ai:
        items = sorted(ai.get("items") or [], key=lambda it: it.get("rank", 0))
        parts = [
            f"<p>Model: {_opt(ai.get('model'))} (cached: {_opt(ai.get('cached'))})</p>"
        ]
        for it in items:
            idx = it.get("finding_index")
            ref = ""
            if isinstance(idx, int) and 0 <= idx < len(findings):
                f = findings[idx]
                ref = (
                    f"<p>Finding #{_e(idx)}: {_opt(f.get('rule'))} in "
                    f"{_opt(f.get('file'))}:{_opt(f.get('line'))}</p>"
                )
            else:
                ref = f"<p>Finding #{_opt(idx)}</p>"
            diff = it.get("diff")
            diff_html = f"<pre>{_e(diff)}</pre>" if diff is not None else ""
            parts.append(
                f"<article><h3>Rank {_opt(it.get('rank'))}</h3>{ref}"
                f"<p>{_opt(it.get('explanation'))}</p>{diff_html}</article>"
            )
        ai_html = "".join(parts)
    else:
        err = payload.get("ai_error")
        ai_html = f"<p>AI status: {_opt(payload.get('ai_status'))}</p>"
        if err:
            ai_html += f"<p>AI error: {_e(err)}</p>"

    return (
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{_e(payload.get('title', REPORT_TITLE))}</title>"
        f"<style>{_STYLE}</style></head><body>"
        f"<h1>{_e(payload.get('title', REPORT_TITLE))}</h1>"
        "<p><small>This inline style block is permitted only because this downloaded "
        "file is not served under the page Content-Security-Policy.</small></p>"
        f"<section><h2>Job</h2><table>{meta}</table></section>"
        "<section><h2>Severity summary</h2><table><thead><tr>"
        f"{summary_head}</tr></thead><tbody><tr>{summary_row}</tr></tbody></table></section>"
        f"<section><h2>Findings</h2>{trunc}{table}</section>"
        f"<section><h2>AI triage</h2>{ai_html}</section>"
        "<section><h2>Proof</h2>"
        f"<p>SHA-256 fingerprint: <code>{_e(fp)}</code></p>"
        "<p>To recompute: remove the <code>fingerprint</code> field from the JSON report, "
        "serialize with sorted keys, separators <code>,</code> and <code>:</code>, "
        "UTF-8, and take the SHA-256 hex digest.</p></section>"
        "</body></html>\n"
    )
