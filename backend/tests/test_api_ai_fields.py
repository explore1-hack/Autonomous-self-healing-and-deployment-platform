"""
AI triage fields in GET /jobs/{id}: ai_status, ai_error, ai.

Validates: Requirements 8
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


def _base(**extra):
    d = {
        "job_id": str(uuid.uuid4()),
        "repo_url": "https://github.com/owner/repo",
        "status": "completed",
        "created_at": "2024-01-15T12:00:00Z",
    }
    d.update(extra)
    return d


def _ai(cached):
    return {
        "model": "gpt-test",
        "cached": cached,
        "prompt_version": "v1",
        "items": [
            {"finding_index": 0, "rank": 1, "explanation": "bad", "diff": "--- a\n+++ b\n"},
            {"finding_index": 1, "rank": 2, "explanation": "meh", "diff": None},
        ],
        "generated_at": "2024-01-15T12:01:00Z",
    }


@pytest.mark.parametrize("cached", [True, False])
def test_done_record_returns_full_ai_as_stored(client, fake, cached):
    rec = _base(ai_status="done", ai_error=None, ai=_ai(cached))
    _put(client, fake, rec)
    resp = client.get(f"/jobs/{rec['job_id']}")
    assert resp.status_code == 200
    body = resp.json()
    assert body["ai_status"] == "done"
    assert body["ai_error"] is None
    assert body["ai"] == rec["ai"]
    assert body["ai"]["items"][1]["diff"] is None


def test_item_without_diff_key_returns_null_diff(client, fake):
    ai = _ai(False)
    del ai["items"][1]["diff"]
    rec = _base(ai_status="done", ai=ai)
    _put(client, fake, rec)
    body = client.get(f"/jobs/{rec['job_id']}").json()
    assert body["ai"]["items"][1]["diff"] is None


@pytest.mark.parametrize("st", ["pending", "running", "skipped"])
def test_non_terminal_or_skipped_status_as_stored(client, fake, st):
    rec = _base(ai_status=st)
    _put(client, fake, rec)
    body = client.get(f"/jobs/{rec['job_id']}").json()
    assert body["ai_status"] == st
    assert body["ai_error"] is None
    assert body["ai"] is None


def test_failed_returns_ai_error(client, fake):
    rec = _base(ai_status="failed", ai_error="llm_unavailable: timeout")
    _put(client, fake, rec)
    body = client.get(f"/jobs/{rec['job_id']}").json()
    assert body["ai_status"] == "failed"
    assert body["ai_error"] == "llm_unavailable: timeout"
    assert body["ai"] is None


def test_record_without_ai_fields_returns_nulls(client, fake):
    rec = _base()
    _put(client, fake, rec)
    body = client.get(f"/jobs/{rec['job_id']}").json()
    assert body["ai_status"] is None
    assert body["ai_error"] is None
    assert body["ai"] is None


def test_snippets_key_never_in_response(client, fake):
    rec = _base(ai_status="done", ai=_ai(False))
    _put(client, fake, rec)
    secret = "SECRET_SNIPPET_CONTENT"
    client.portal.call(
        fake.set, f"job:{rec['job_id']}:snippets", json.dumps({"0": secret})
    )
    resp = client.get(f"/jobs/{rec['job_id']}")
    assert resp.status_code == 200
    assert "snippets" not in resp.json()
    assert secret not in resp.text


def test_status_codes_unchanged(client):
    assert client.get(f"/jobs/{uuid.uuid4()}").status_code == 404
    assert client.get("/jobs/not-a-uuid").status_code == 422
    with patch.object(
        app.state.repo, "get",
        AsyncMock(side_effect=redis.exceptions.ConnectionError("down")),
    ):
        assert client.get(f"/jobs/{uuid.uuid4()}").status_code == 503
