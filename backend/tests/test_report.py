"""Report builder and report endpoints. Validates: Requirements 4-8 (dashboard)."""
import os

os.environ["REDIS_URL"] = "redis://localhost:6379"

from app.config import Settings  # noqa: E402
from pydantic_settings import SettingsConfigDict  # noqa: E402

Settings.model_config = SettingsConfigDict(env_file=None)

import hashlib  # noqa: E402
import html  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import uuid  # noqa: E402
from datetime import datetime, timezone  # noqa: E402
from unittest.mock import AsyncMock, patch  # noqa: E402

import fakeredis.aioredis  # noqa: E402
import pytest  # noqa: E402
import redis.exceptions  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import report  # noqa: E402
from app.main import app  # noqa: E402
from app.models import JobRecord  # noqa: E402

HOSTILE = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "</pre><script>",
    "&amp;",
]
GEN = datetime(2024, 1, 15, 12, 5, 0, tzinfo=timezone.utc)
EXPECTED_KEYS = [
    "title", "generated_at", "job_id", "repo_url", "status", "created_at",
    "started_at", "finished_at", "scanner_versions", "findings_summary",
    "findings_truncated", "findings", "ai_status", "ai_error", "ai",
]


def _data(**extra):
    d = {
        "job_id": str(uuid.uuid4()),
        "repo_url": "https://github.com/owner/repo",
        "status": "completed",
        "created_at": "2024-01-15T12:00:00Z",
        "started_at": "2024-01-15T12:00:01Z",
        "finished_at": "2024-01-15T12:00:09Z",
        "attempts": 3,
        "findings": [
            {"tool": "semgrep", "severity": "high", "file": "a.py", "line": 3,
             "rule": "r.one", "message": "bad thing"},
            {"tool": "trivy", "severity": "low", "file": "b.txt", "line": None,
             "rule": "CVE-1", "message": "old lib"},
        ],
        "findings_summary": {"critical": 0, "high": 1, "medium": 0, "low": 1, "info": 0},
    }
    d.update(extra)
    return d


def _ai(**over):
    a = {
        "model": "gpt-test", "cached": False, "prompt_version": "v1",
        "items": [
            {"finding_index": 0, "rank": 1, "explanation": "because", "diff": "--- a\n+++ b\n"},
            {"finding_index": 1, "rank": 2, "explanation": "meh", "diff": None},
        ],
        "generated_at": "2024-01-15T12:01:00Z",
    }
    a.update(over)
    return a


def _rec(**extra):
    return JobRecord(**_data(**extra))


def _fp_of(payload):
    body = {k: v for k, v in payload.items() if k != "fingerprint"}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


# ---------- payload ----------

def test_payload_key_order_and_content():
    p = report.build_report_payload(_rec(ai_status="done", ai=_ai()), GEN)
    assert list(p) == EXPECTED_KEYS
    assert p["generated_at"] == "2024-01-15T12:05:00Z"
    assert p["scanner_versions"] == {"semgrep": report.SEMGREP_VERSION, "trivy": report.TRIVY_VERSION}
    assert "attempts" not in p
    assert p["findings_summary"]["high"] == 1
    assert list(p["findings"][0]) == ["tool", "severity", "file", "line", "rule", "message"]
    assert p["ai"]["model"] == "gpt-test"
    assert p["ai"]["items"][0] == {
        "finding_index": 0, "rank": 1, "explanation": "because", "diff": "--- a\n+++ b\n"
    }


def test_payload_has_no_snippets():
    rec = _rec(ai_status="done", ai=_ai())
    s = json.dumps(report.build_report_payload(rec, GEN))
    assert "snippet" not in s and "prompt_version" not in s


@pytest.mark.parametrize("st,err", [("failed", "llm_unavailable: x"), ("skipped", None), ("pending", None)])
def test_payload_ai_not_done(st, err):
    p = report.build_report_payload(_rec(ai_status=st, ai_error=err), GEN)
    assert p["ai"] is None and p["ai_status"] == st and p["ai_error"] == err


# ---------- escaping ----------

@pytest.mark.parametrize("bad", HOSTILE)
def test_hostile_text_escaped_everywhere(bad):
    data = _data(
        repo_url=bad,
        findings=[{"tool": "semgrep", "severity": "high", "file": bad, "line": 1,
                   "rule": bad, "message": bad}],
        findings_summary={"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
        ai_status="done",
        ai=_ai(items=[{"finding_index": 0, "rank": 1, "explanation": bad, "diff": bad}]),
    )
    out = report.render_html(report.build_report_payload(JobRecord(**data), GEN))
    _assert_clean(out, bad)
    err_rec = _rec(status="failed", ai_status="failed", ai_error=bad)
    _assert_clean(report.render_html(report.build_report_payload(err_rec, GEN)), bad)


def _assert_clean(out, bad):
    assert "<script" not in out
    assert "<img" not in out
    assert "onerror=" not in out.replace(html.escape(bad), "")
    assert html.escape(bad) in out
    if bad != "&amp;":
        assert bad not in out
    else:
        assert "&amp;amp;" in out


# ---------- fingerprint ----------

def test_fingerprint_format_deterministic_and_canonical():
    p = report.build_report_payload(_rec(ai_status="done", ai=_ai()), GEN)
    fp = report.fingerprint(p)
    assert re.fullmatch(r"[0-9a-f]{64}", fp)
    assert fp == report.fingerprint(p) == _fp_of(p)
    assert report.fingerprint({**p, "fingerprint": "zzz"}) == fp


def test_fingerprint_changes_on_any_single_field():
    p = report.build_report_payload(_rec(ai_status="done", ai=_ai()), GEN)
    base = report.fingerprint(p)
    mutations = {
        "title": "x", "generated_at": "2025", "job_id": "x", "repo_url": "x",
        "status": "failed", "created_at": "x", "started_at": "x", "finished_at": "x",
        "scanner_versions": {"semgrep": "0", "trivy": "0"},
        "findings_summary": {"critical": 9}, "findings_truncated": True,
        "findings": [], "ai_status": "failed", "ai_error": "e", "ai": None,
    }
    for k, v in mutations.items():
        assert report.fingerprint({**p, k: v}) != base, k
    q = json.loads(json.dumps(p))
    q["findings"][0]["message"] += "!"
    assert report.fingerprint(q) != base
    q = json.loads(json.dumps(p))
    q["ai"]["items"][0]["diff"] += "!"
    assert report.fingerprint(q) != base


# ---------- endpoints ----------

@pytest.fixture
def fake():
    return fakeredis.aioredis.FakeRedis(decode_responses=True)


@pytest.fixture
def client(fake):
    app.state.repo._client = fake
    with TestClient(app) as c:
        yield c


def _put(client, fake, data):
    client.portal.call(fake.set, f"job:{data['job_id']}", json.dumps(data))


@pytest.mark.parametrize("st", ["queued", "running"])
@pytest.mark.parametrize("ext", ["json", "html"])
def test_unfinished_returns_409(client, fake, st, ext):
    d = _data(status=st)
    _put(client, fake, d)
    r = client.get(f"/jobs/{d['job_id']}/report.{ext}")
    assert r.status_code == 409 and "error" in r.json()


@pytest.mark.parametrize("st", ["completed", "failed"])
def test_json_report_headers_and_fingerprint(client, fake, st):
    d = _data(status=st, ai_status="done", ai=_ai())
    _put(client, fake, d)
    r = client.get(f"/jobs/{d['job_id']}/report.json")
    assert r.status_code == 200
    assert r.headers["content-disposition"] == f'attachment; filename="scan-report-{d["job_id"]}.json"'
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"
    body = r.json()
    assert "attempts" not in body
    assert body["fingerprint"] == _fp_of(body)


@pytest.mark.parametrize("st", ["completed", "failed"])
def test_html_report_headers(client, fake, st):
    d = _data(status=st, repo_url="https://github.com/owner/repo")
    _put(client, fake, d)
    r = client.get(f"/jobs/{d['job_id']}/report.html")
    assert r.status_code == 200
    assert r.headers["content-disposition"] == f'attachment; filename="scan-report-{d["job_id"]}.html"'
    assert r.headers["cache-control"] == "no-store"
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "script-src" not in csp
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "<script" not in r.text


@pytest.mark.parametrize("ext", ["json", "html"])
def test_error_statuses(client, ext):
    assert client.get(f"/jobs/{uuid.uuid4()}/report.{ext}").status_code == 404
    r = client.get(f"/jobs/not-a-uuid/report.{ext}")
    assert r.status_code == 422 and set(r.json()) == {"error"}
    with patch.object(app.state.repo, "get", new=AsyncMock(side_effect=redis.exceptions.ConnectionError("x"))):
        r = client.get(f"/jobs/{uuid.uuid4()}/report.{ext}")
    assert r.status_code == 503
    assert r.json() == {"error": "Service temporarily unavailable"}
