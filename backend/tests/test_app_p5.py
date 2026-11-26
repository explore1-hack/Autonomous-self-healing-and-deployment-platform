"""
Property-based tests for non-existent job IDs returning 404.

Feature: github-repo-scanner-foundation
Property 5: Non-existent job IDs return 404 with error field

Validates: Requirements 4.3, 4.4
"""
import os

# Set REDIS_URL before importing app.main so Settings() succeeds.
# Also override the env_file so pydantic-settings does not read the workspace
# .env (which contains API_PORT=8000 — an extra field that Settings forbids).
os.environ["REDIS_URL"] = "redis://localhost:6379"

# Patch Settings.model_config to disable .env file loading before app.main
# is imported (app = create_app() runs at module level in app/main.py).
from app.config import Settings  # noqa: E402
from pydantic_settings import SettingsConfigDict  # noqa: E402

Settings.model_config = SettingsConfigDict(env_file=None)

import fakeredis.aioredis  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from app.main import app  # noqa: E402


@settings(max_examples=100)
@given(uuid_str=st.uuids(version=4).map(str))
def test_non_existent_job_id_returns_404_with_error_field(uuid_str: str) -> None:
    """
    **Property 5: Non-existent job IDs return 404 with error field**

    For any UUID v4 string not previously returned by POST /jobs, a
    GET /jobs/{job_id} request SHALL return HTTP 404 and a JSON body
    containing an 'error' field.

    **Validates: Requirements 4.3, 4.4**
    """
    # Inject a fresh empty FakeRedis instance — no jobs stored
    fake_redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    app.state.repo._client = fake_redis

    with TestClient(app) as client:
        response = client.get(f"/jobs/{uuid_str}")

        assert response.status_code == 404, (
            f"Expected 404 for non-existent job_id '{uuid_str}', "
            f"got {response.status_code}: {response.text}"
        )

        body = response.json()
        assert "error" in body, (
            f"Expected 'error' key in 404 response body for job_id '{uuid_str}', "
            f"got: {body}"
        )
