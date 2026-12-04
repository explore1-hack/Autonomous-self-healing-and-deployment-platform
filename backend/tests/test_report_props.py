"""Property tests for report escaping and fingerprint. Validates: Requirements 4.1, 6.5, 7.1, 7.4, 8.1, 8.4"""
import os

os.environ["REDIS_URL"] = "redis://localhost:6379"

import hashlib  # noqa: E402
import html  # noqa: E402
import json  # noqa: E402
from datetime import datetime, timezone  # noqa: E402

from hypothesis import given, settings, strategies as st  # noqa: E402

from app import report  # noqa: E402
from app.models import JobRecord  # noqa: E402

GEN = datetime(2024, 1, 15, 12, 5, 0, tzinfo=timezone.utc)
text = st.text(
    alphabet=st.characters(blacklist_categories=("Cs",)), max_size=40
) | st.sampled_from(["<script>x</script>", '"><img src=x onerror=1>', "&amp;", "</pre><script>"])
# Marker prefix that never occurs in the static template, so raw absence is checkable.
marked = text.map(lambda t: '<i x="' + t)


@st.composite
def records(draw):
    n = draw(st.integers(0, 3))
    findings = [
        {"tool": "semgrep", "severity": "high", "file": draw(marked), "line": draw(st.none() | st.integers(0, 9999)),
         "rule": draw(marked), "message": draw(marked)}
        for _ in range(n)
    ]
    ai = None
    if n and draw(st.booleans()):
        ai = {
            "model": "m", "cached": False, "prompt_version": "v1", "generated_at": "t",
            "items": [
                {"finding_index": i, "rank": i + 1, "explanation": draw(marked),
                 "diff": draw(st.none() | marked)}
                for i in range(n)
            ],
        }
    return JobRecord(
        job_id="id", repo_url=draw(marked), status="completed", created_at="2024-01-15T12:00:00Z",
        findings=findings, ai_status="done" if ai else "failed",
        ai_error=None if ai else draw(marked), ai=ai,
    )


def _strings(rec):
    out = [rec.repo_url]
    for f in rec.findings:
        out += [f.file, f.rule, f.message]
    if rec.ai:
        for i in rec.ai.items:
            out += [i.explanation] + ([i.diff] if i.diff is not None else [])
    if rec.ai_error:
        out.append(rec.ai_error)
    return out


# Feature: dashboard, Property 1: Untrusted text never appears unescaped in the HTML report
@settings(max_examples=150, deadline=None)
@given(records())
def test_property_1_text_is_escaped(rec):
    out = report.render_html(report.build_report_payload(rec, GEN))
    for s in _strings(rec):
        assert s not in out
        assert html.escape(s, quote=True) in out
    assert "<script" not in out and "<img" not in out


# Feature: dashboard, Property 4: Fingerprint recompute round trip
@settings(max_examples=150, deadline=None)
@given(records())
def test_property_4_fingerprint_recomputes(rec):
    p = report.build_report_payload(rec, GEN)
    p["fingerprint"] = report.fingerprint(p)
    stored = json.loads(json.dumps(p, ensure_ascii=False))
    body = {k: v for k, v in stored.items() if k != "fingerprint"}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert stored["fingerprint"] == hashlib.sha256(canon.encode("utf-8")).hexdigest()
    assert report.fingerprint(p) == report.fingerprint(p)
