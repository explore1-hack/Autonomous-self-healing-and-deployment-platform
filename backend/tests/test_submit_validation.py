"""
Unit tests for POST /jobs validation failures.

Validates: Requirements 2.2-2.12
"""
import os

os.environ["REDIS_URL"] = "redis://localhost:6379"

from app.config import Settings  # noqa: E402
from pydantic_settings import SettingsConfigDict  # noqa: E402

Settings.model_config = SettingsConfigDict(env_file=None)

import fakeredis.aioredis  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402


@pytest.fixture
def client():
    app.state.repo._client = fakeredis.aioredis.FakeRedis(decode_responses=True)
    with TestClient(app) as c:
        yield c


INVALID_URLS = [
    pytest.param("https://github.com/owner/repo\n", id="trailing-newline"),
    pytest.param("https://github.com/owner/repo/", id="trailing-slash"),
    pytest.param("https://github.com//owner/repo", id="doubled-slash-before-owner"),
    pytest.param("https://github.com/owner//repo", id="doubled-slash-between"),
    pytest.param("https://github.com/owner/repo?x=1", id="query-string"),
    pytest.param("https://github.com/owner/repo#frag", id="fragment"),
    pytest.param("https://github.com/owner/repo;params", id="semicolon-params"),
    pytest.param("https://github.com/owner/répo", id="non-ascii"),
    pytest.param("https://github.com/owner/re po", id="embedded-space"),
    pytest.param("https://github.com/owner/re\tpo", id="embedded-tab"),
    pytest.param("http://github.com/owner/repo", id="scheme-http"),
    pytest.param("git://github.com/owner/repo", id="scheme-git"),
    pytest.param("https://gitlab.com/owner/repo", id="host-gitlab"),
    pytest.param("https://github.com.evil.com/owner/repo", id="host-suffix-lookalike"),
    pytest.param("https://evil-github.com/owner/repo", id="host-prefix-lookalike"),
    pytest.param("https://user:pass@github.com/owner/repo", id="credentials"),
    pytest.param("https://github.com:443/owner/repo", id="port"),
    pytest.param("https://github.com/owner/" + "a" * 200, id="length-over-200"),
    pytest.param("https://github.com/./repo", id="owner-dot"),
    pytest.param("https://github.com/../repo", id="owner-dotdot"),
    pytest.param("https://github.com/owner/.", id="repo-dot"),
    pytest.param("https://github.com/owner/..", id="repo-dotdot"),
    pytest.param("", id="empty-string"),
]


def _assert_error(resp):
    assert resp.status_code == 422
    body = resp.json()
    assert "error" in body
    assert "detail" not in body


@pytest.mark.parametrize("url", INVALID_URLS)
def test_invalid_repo_url_rejected(client, url):
    _assert_error(client.post("/jobs", json={"repo_url": url}))


def test_missing_repo_url_field(client):
    _assert_error(client.post("/jobs", json={}))


@pytest.mark.parametrize(
    "url",
    [
        pytest.param("https://github.com/owner/repo", id="plain"),
        pytest.param("https://github.com/owner/repo.git", id="dot-git"),
    ],
)
def test_valid_url_accepted(client, url):
    resp = client.post("/jobs", json={"repo_url": url})
    assert resp.status_code == 202
    assert "job_id" in resp.json()
