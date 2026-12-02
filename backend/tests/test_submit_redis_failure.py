"""
Unit tests for POST /jobs Redis failure handling.

Validates: Requirements 3.5, 5.2, 5.3
"""
import os

os.environ["REDIS_URL"] = "redis://localhost:6379"

from app.config import Settings  # noqa: E402
from pydantic_settings import SettingsConfigDict  # noqa: E402

Settings.model_config = SettingsConfigDict(env_file=None)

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
    with patch.object(
        app.state.repo, "save_and_enqueue", AsyncMock(side_effect=exc)
    ):
        resp = client.post("/jobs", json=VALID)
    assert resp.status_code == 503
    body = resp.json()
    assert body == EXPECTED
    assert "detail" not in body


def test_pipeline_failure_leaves_no_partial_state(client, fake):
    real_pipeline = fake.pipeline

    def failing_pipeline(*args, **kwargs):
        pipe = real_pipeline(*args, **kwargs)
        pipe.execute = AsyncMock(
            side_effect=redis.exceptions.ConnectionError("down")
        )
        return pipe

    with patch.object(fake, "pipeline", failing_pipeline):
        resp = client.post("/jobs", json=VALID)

    assert resp.status_code == 503
    assert resp.json() == EXPECTED

    async def inspect():
        return await fake.llen("jobs:queue"), [k async for k in fake.scan_iter("job:*")]

    qlen, keys = client.portal.call(inspect)
    assert qlen == 0
    assert keys == []


def test_api_recovers_after_failure(client, fake):
    with patch.object(
        app.state.repo,
        "save_and_enqueue",
        AsyncMock(side_effect=redis.exceptions.ConnectionError("down")),
    ):
        assert client.post("/jobs", json=VALID).status_code == 503

    resp = client.post("/jobs", json=VALID)
    assert resp.status_code == 202
    assert "job_id" in resp.json()
