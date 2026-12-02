"""
Unit tests for GET /health.

Feature: github-repo-scanner-foundation
Validates: Requirements 1.1, 1.2, 1.3, 1.4, 1.5
"""
import os
from unittest.mock import AsyncMock

os.environ["REDIS_URL"] = "redis://localhost:6379"

from app.config import Settings  # noqa: E402
from pydantic_settings import SettingsConfigDict  # noqa: E402

Settings.model_config = SettingsConfigDict(env_file=None)

import fakeredis.aioredis  # noqa: E402
import redis.exceptions  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402


def test_health_ok_when_redis_reachable() -> None:
    app.state.repo._client = fakeredis.aioredis.FakeRedis(decode_responses=True)
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "redis": "ok"}


def test_health_redis_unavailable_when_ping_raises(monkeypatch) -> None:
    app.state.repo._client = fakeredis.aioredis.FakeRedis(decode_responses=True)
    with TestClient(app) as client:
        # Patch after startup so the lifespan ping is unaffected.
        monkeypatch.setattr(
            app.state.repo,
            "ping",
            AsyncMock(side_effect=redis.exceptions.ConnectionError("down")),
        )
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "redis": "unavailable"}
