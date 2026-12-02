"""
Unit tests for GET /jobs/{job_id} Redis failure handling.

Validates: Requirements 4.5, 5.2, 5.3
"""
import os

os.environ["REDIS_URL"] = "redis://localhost:6379"

from app.config import Settings  # noqa: E402
from pydantic_settings import SettingsConfigDict  # noqa: E402

Settings.model_config = SettingsConfigDict(env_file=None)

import uuid  # noqa: E402
from unittest.mock import AsyncMock, patch  # noqa: E402

import fakeredis.aioredis  # noqa: E402
import pytest  # noqa: E402
import redis.exceptions  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

VALID = {"repo_url": "https://github.com/owner/repo"}
EXPECTED = {"error": "Service temporarily unavailable"}


@pytest.fixture
def fake():
    return fakeredis.aioredis.FakeRedis(decode_responses=True)


@pytest.fixture
def client(fake):
    app.state.repo._client = fake
    with TestClient(app) as c:
        yield c


@pytest.mark.parametrize(
    "exc",
    [
        pytest.param(redis.exceptions.ConnectionError("down"), id="connection-error"),
        pytest.param(redis.exceptions.TimeoutError("slow"), id="timeout-error"),
    ],
)
def test_redis_error_returns_503(client, exc):
    job_id = str(uuid.uuid4())
    with patch.object(app.state.repo, "get", AsyncMock(side_effect=exc)):
        resp = client.get(f"/jobs/{job_id}")
    assert resp.status_code == 503
    body = resp.json()
    assert body == EXPECTED
    assert "detail" not in body


def test_malformed_id_returns_422_without_touching_redis(client):
    mock_get = AsyncMock(side_effect=redis.exceptions.ConnectionError("down"))
    with patch.object(app.state.repo, "get", mock_get):
        resp = client.get("/jobs/not-a-uuid")
    assert resp.status_code == 422
    body = resp.json()
    assert "error" in body
    assert "detail" not in body
    mock_get.assert_not_called()


def test_api_recovers_after_failure(client):
    job_id = client.post("/jobs", json=VALID).json()["job_id"]

    with patch.object(
        app.state.repo,
        "get",
        AsyncMock(side_effect=redis.exceptions.ConnectionError("down")),
    ):
        assert client.get(f"/jobs/{job_id}").status_code == 503

    resp = client.get(f"/jobs/{job_id}")
    assert resp.status_code == 200
    assert resp.json()["job_id"] == job_id
