"""
Dashboard static serving and static-content checks.

Validates: dashboard spec task 2.2
"""
import os

os.environ["REDIS_URL"] = "redis://localhost:6379"

from app.config import Settings  # noqa: E402
from pydantic_settings import SettingsConfigDict  # noqa: E402

Settings.model_config = SettingsConfigDict(env_file=None)

import re  # noqa: E402

import fakeredis.aioredis  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.main import PAGE_CSP, STATIC_DIR, app  # noqa: E402

EXPECTED_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'"
)


@pytest.fixture
def client():
    app.state.repo._client = fakeredis.aioredis.FakeRedis(decode_responses=True)
    with TestClient(app) as c:
        yield c


def _assert_headers(resp):
    assert resp.headers["content-security-policy"] == EXPECTED_CSP
    assert resp.headers["x-content-type-options"] == "nosniff"


def test_csp_constant_is_exact():
    assert PAGE_CSP == EXPECTED_CSP


def test_index_html(client):
    r = client.get("/")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert "/static/app.js" in r.text
    assert "/static/style.css" in r.text
    _assert_headers(r)


def test_app_js(client):
    r = client.get("/static/app.js")
    assert r.status_code == 200
    assert "javascript" in r.headers["content-type"]
    _assert_headers(r)


def test_style_css(client):
    r = client.get("/static/style.css")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/css")
    _assert_headers(r)


@pytest.mark.parametrize(
    "path",
    [
        "/static/nope.js",
        "/static/",
        "/static/../main.py",
        "/static/%2e%2e/main.py",
        "/static/main.py",
    ],
)
def test_unknown_and_traversal_404(client, path):
    r = client.get(path)
    assert r.status_code == 404
    assert "def create_app" not in r.text
    assert "import " not in r.text


def test_existing_api_routes(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    r = client.post("/jobs", json={"repo_url": "https://github.com/owner/repo"})
    assert r.status_code == 202
    assert "job_id" in r.json()


def test_index_html_has_no_inline_script_or_style():
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    for m in re.finditer(r"<script\b([^>]*)>(.*?)</script>", html, re.S | re.I):
        assert m.group(2).strip() == "", "inline script body found"
    assert not re.search(r"<style\b", html, re.I)
    assert not re.search(r"\sstyle\s*=", html, re.I)


@pytest.mark.parametrize(
    "token",
    ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("],
)
def test_app_js_has_no_dangerous_sinks(token):
    js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    assert token not in js
