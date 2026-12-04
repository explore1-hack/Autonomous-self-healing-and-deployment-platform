"""
Stage 2 API tests: new Job Record fields in POST/GET /jobs.

Validates: Requirements 10.1-10.6
"""
import os

os.environ["REDIS_URL"] = "redis://localhost:6379"

from app.config import Settings  # noqa: E402
from pydantic_settings import SettingsConfigDict  # noqa: E402

Settings.model_config = SettingsConfigDict(env_file=None)

import json  # noqa: E402
import uuid  # noqa: E402
from unittest.mock import AsyncMock, patch  # noqa: E402

import fakeredis.aioredis  # noqa: E402
import pytest  # noqa: E402
import redis.exceptions  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

VALID = {"repo_url": "https://github.com/owner/repo"}
ZERO = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
PUBLIC_KEYS = {
    "job_id", "repo_url", "status", "created_at", "error", "findings",
    "findings_truncated", "findings_summary", "started_at", "finished_at",
    "ai_status", "ai_error", "ai",
}
AI_NULLS = {"ai_status": None, "ai_error": None, "ai": None}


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


def _raw(client, fake, job_id):
    return json.loads(client.portal.call(fake.get, f"job:{job_id}"))


def _base(**extra):
    d = {
        "job_id": str(uuid.uuid4()),
        "repo_url": "https://github.com/owner/repo",
        "status": "queued",
        "created_at": "2024-01-15T12:00:00Z",
    }
    d.update(extra)
    return d


def test_post_stores_initial_stage2_fields_and_get_has_thirteen_keys(client, fake):
    job_id = client.post("/jobs", json=VALID).json()["job_id"]
    raw = _raw(client, fake, job_id)
    assert raw["error"] is None
    assert raw["findings"] == []
    assert raw["findings_truncated"] is False
    assert raw["findings_summary"] == ZERO
    assert raw["attempts"] == 0
    assert raw["started_at"] is None
    assert raw["finished_at"] is None

    body = client.get(f"/jobs/{job_id}").json()
    assert set(body) == PUBLIC_KEYS
    assert "attempts" not in body


def test_stage1_record_defaults(client, fake):
    rec = _base()
    _put(client, fake, rec)
    body = client.get(f"/jobs/{rec['job_id']}").json()
    assert set(body) == PUBLIC_KEYS
    assert body["error"] is None
    assert body["findings"] == []
    assert body["findings_truncated"] is False
    assert body["findings_summary"] == ZERO
    assert body["started_at"] is None
    assert body["finished_at"] is None


def test_partial_summary_filled_to_five_keys(client, fake):
    rec = _base(findings_summary={"high": 2})
    _put(client, fake, rec)
    body = client.get(f"/jobs/{rec['job_id']}").json()
    assert body["findings_summary"] == {**ZERO, "high": 2}


def test_completed_record_returned_as_stored(client, fake):
    rec = _base(
        status="completed",
        error=None,
        findings=[
            {"tool": "semgrep", "severity": "high", "file": "a.py", "line": 3,
             "rule": "r1", "message": "m1"},
            {"tool": "trivy", "severity": "low", "file": "b.txt", "line": None,
             "rule": "r2", "message": "m2"},
        ],
        findings_truncated=True,
        findings_summary={"critical": 0, "high": 1, "medium": 0, "low": 1, "info": 0},
        started_at="2024-01-15T12:00:01Z",
        finished_at="2024-01-15T12:00:09Z",
        attempts=1,
    )
    _put(client, fake, rec)
    body = client.get(f"/jobs/{rec['job_id']}").json()
    expected = {**AI_NULLS, **{k: v for k, v in rec.items() if k != "attempts"}}
    assert body == expected


def test_failed_record_returned_as_stored(client, fake):
    rec = _base(
        status="failed",
        error="repo_not_found: Repository not found or is private",
        findings=[],
        findings_truncated=False,
        findings_summary=ZERO,
        started_at="2024-01-15T12:00:01Z",
        finished_at="2024-01-15T12:00:02Z",
        attempts=1,
    )
    _put(client, fake, rec)
    body = client.get(f"/jobs/{rec['job_id']}").json()
    assert body == {**AI_NULLS, **{k: v for k, v in rec.items() if k != "attempts"}}


def test_unknown_uuid_returns_404(client):
    resp = client.get(f"/jobs/{uuid.uuid4()}")
    assert resp.status_code == 404
    assert "error" in resp.json()


def test_malformed_id_returns_422_error_body(client):
    resp = client.get("/jobs/not-a-uuid")
    assert resp.status_code == 422
    body = resp.json()
    assert set(body) == {"error"}


def test_redis_failure_returns_503(client):
    with patch.object(
        app.state.repo, "get",
        AsyncMock(side_effect=redis.exceptions.ConnectionError("down")),
    ):
        resp = client.get(f"/jobs/{uuid.uuid4()}")
    assert resp.status_code == 503
    assert resp.json() == {"error": "Service temporarily unavailable"}
