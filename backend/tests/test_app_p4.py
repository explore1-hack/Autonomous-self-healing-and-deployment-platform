"""
Property-based tests for job ID UUID v4 validity.

Feature: github-repo-scanner-foundation
Property 4: Submitted job IDs are valid UUID v4

Validates: Requirement 3.1
"""
import os
import uuid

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

# Generator for valid owner/repo segments:
# characters from [A-Za-z0-9_.\-], non-empty, not "." or ".."
valid_segment = st.from_regex(r"[A-Za-z0-9_.\-]+", fullmatch=True).filter(
    lambda s: s not in (".", "..")
)


@settings(max_examples=100)
@given(owner=valid_segment, repo=valid_segment)
def test_submitted_job_ids_are_valid_uuid_v4(owner: str, repo: str) -> None:
    """
    **Property 4: Submitted job IDs are valid UUID v4**

    For any valid GitHub URL submitted via POST /jobs, the job_id in the 202
    response SHALL be a string parseable as UUID v4 where
    str(uuid.UUID(job_id, version=4)) == job_id.

    **Validates: Requirement 3.1**
    """
    # Fresh FakeRedis per example to avoid state leaking between examples
    fake_redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    app.state.repo._client = fake_redis

    url = f"https://github.com/{owner}/{repo}"

    with TestClient(app) as client:
        # Step 1: POST /jobs with the generated URL
        post_response = client.post("/jobs", json={"repo_url": url})
        assert post_response.status_code == 202, (
            f"Expected 202 from POST /jobs, got {post_response.status_code}: "
            f"{post_response.text}"
        )
        post_body = post_response.json()
        assert "job_id" in post_body, (
            f"Expected 'job_id' in POST response, got: {post_body}"
        )
        job_id = post_body["job_id"]

        # Step 2: Assert job_id is parseable as UUID v4 (must not raise)
        try:
            parsed = uuid.UUID(job_id, version=4)
        except ValueError as exc:
            raise AssertionError(
                f"job_id '{job_id}' could not be parsed as UUID v4: {exc}"
            )

        # Step 3: Assert canonical lowercase form matches
        assert str(parsed) == job_id, (
            f"job_id '{job_id}' is not in canonical UUID v4 form "
            f"(expected '{str(parsed)}')"
        )
