"""
Property-based tests for malformed job IDs returning 422.

Feature: github-repo-scanner-foundation
Property 6: Malformed job IDs return 422

Validates: Requirement 4.5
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


def _is_valid_uuid4(s: str) -> bool:
    """Return True only if s is a canonical UUID v4 string."""
    try:
        val = uuid.UUID(s, version=4)
        return str(val) == s
    except (ValueError, AttributeError):
        return False


# Characters safe to use in a URL path segment (no percent-encoding needed).
# Exclude: space, control characters, and anything httpx would encode.
_PATH_SAFE_CHARS = (
    "abcdefghijklmnopqrstuvwxyz"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789"
    "-._~!$&'()*+,;=:@"
)

# Non-UUID strings strategy:
# 1. Arbitrary safe-for-URL text that isn't a valid UUID v4
# 2. Hard-coded well-known non-UUID examples
non_uuid_strings = st.one_of(
    st.text(
        alphabet=_PATH_SAFE_CHARS,
        min_size=1,
        max_size=50,
    ).filter(
        # '.' and '..' are dot-segments: the HTTP client/router normalizes
        # GET /jobs/. to GET /jobs/ before routing (405), so the handler is
        # never reached. This is a path-normalization artifact, not an app bug.
        lambda s: s not in (".", "..") and not _is_valid_uuid4(s)
    ),
    st.just("not-a-uuid"),
    st.just("12345"),
    st.just("xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"),
    st.just("00000000-0000-0000-0000-000000000000"),
    st.just(""),
)


@settings(max_examples=100)
@given(malformed_id=non_uuid_strings)
def test_malformed_job_id_returns_422(malformed_id: str) -> None:
    """
    **Property 6: Malformed job IDs return 422**

    For any string that is not a valid UUID v4 format,
    GET /jobs/{job_id} SHALL return HTTP 422.

    **Validates: Requirement 4.5**
    """
    # Inject a fresh FakeRedis instance — content doesn't matter for this check
    fake_redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    app.state.repo._client = fake_redis

    with TestClient(app) as client:
        # Empty string hits a different route (405 or 404 at the router level),
        # so we skip it — the FastAPI router won't even reach our handler.
        if malformed_id == "":
            return

        response = client.get(
            f"/jobs/{malformed_id}",
            follow_redirects=False,
        )

        assert response.status_code == 422, (
            f"Expected 422 for malformed job_id '{malformed_id}', "
            f"got {response.status_code}: {response.text}"
        )
