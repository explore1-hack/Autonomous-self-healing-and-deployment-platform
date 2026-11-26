"""
Property-based tests for job round-trip data integrity.

Feature: github-repo-scanner-foundation
Property 3: Submitted job is retrievable with correct fields

Validates: Requirements 3.1, 3.2, 4.1, 4.2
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

from datetime import datetime  # noqa: E402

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
def test_submitted_job_is_retrievable_with_correct_fields(
    owner: str, repo: str
) -> None:
    """
    **Property 3: Submitted job is retrievable with correct fields**

    After POST /jobs with a valid URL, GET /jobs/{job_id} SHALL return:
    - job_id matching the value from the POST response
    - repo_url matching the submitted URL
    - status == "queued"
    - created_at present and parseable as an ISO 8601 UTC timestamp

    **Validates: Requirements 3.1, 3.2, 4.1, 4.2**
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

        # Step 2: GET /jobs/{job_id}
        get_response = client.get(f"/jobs/{job_id}")
        assert get_response.status_code == 200, (
            f"Expected 200 from GET /jobs/{job_id}, got {get_response.status_code}: "
            f"{get_response.text}"
        )
        body = get_response.json()

        # Step 3: Assert job_id matches
        assert body["job_id"] == job_id, (
            f"Expected job_id '{job_id}', got '{body['job_id']}'"
        )

        # Step 4: Assert repo_url matches
        assert body["repo_url"] == url, (
            f"Expected repo_url '{url}', got '{body['repo_url']}'"
        )

        # Step 5: Assert status is "queued"
        assert body["status"] == "queued", (
            f"Expected status 'queued', got '{body['status']}'"
        )

        # Step 6: Assert created_at is a parseable ISO 8601 UTC timestamp
        assert "created_at" in body, (
            f"Expected 'created_at' in GET response body, got: {body}"
        )
        try:
            datetime.strptime(body["created_at"], "%Y-%m-%dT%H:%M:%SZ")
        except ValueError as exc:
            raise AssertionError(
                f"created_at '{body['created_at']}' is not a valid ISO 8601 UTC "
                f"timestamp (%Y-%m-%dT%H:%M:%SZ): {exc}"
            )
