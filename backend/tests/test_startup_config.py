"""
Unit tests for startup configuration handling.

Feature: github-repo-scanner-foundation
Validates: Requirements 5.1, 6.2
"""
import importlib
import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic_settings import SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[1]


def _import_app_main(monkeypatch):
    """Import app.main with a dummy REDIS_URL (module import runs create_app())."""
    if "app.main" not in sys.modules:
        _no_env_file(monkeypatch)
        monkeypatch.setenv("REDIS_URL", "redis://localhost:6379")
        importlib.import_module("app.main")
    return sys.modules["app.main"]


def _no_env_file(monkeypatch) -> None:
    from app.config import Settings

    monkeypatch.setattr(
        Settings, "model_config", SettingsConfigDict(env_file=None), raising=True
    )


def test_subprocess_exits_nonzero_without_redis_url(tmp_path) -> None:
    env = {k: v for k, v in os.environ.items() if k.upper() != "REDIS_URL"}
    env["PYTHONPATH"] = str(BACKEND_DIR)
    # tmp_path has no .env, so Settings cannot pick up REDIS_URL from a file.
    result = subprocess.run(
        [sys.executable, "-c", "import app.main"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode != 0
    assert "configuration error" in result.stderr.lower()
    assert "redis_url" in result.stderr.lower()


def test_create_app_exits_and_logs_error_without_redis_url(
    monkeypatch, caplog
) -> None:
    main = _import_app_main(monkeypatch)
    _no_env_file(monkeypatch)
    monkeypatch.delenv("REDIS_URL", raising=False)

    with caplog.at_level(logging.ERROR):
        with pytest.raises(SystemExit) as exc_info:
            main.create_app()

    assert exc_info.value.code == 1
    assert any(
        r.levelno == logging.ERROR and "Configuration error" in r.getMessage()
        for r in caplog.records
    )


def test_create_app_succeeds_with_redis_url(monkeypatch) -> None:
    main = _import_app_main(monkeypatch)
    _no_env_file(monkeypatch)
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:1")

    assert isinstance(main.create_app(), FastAPI)


def test_unreachable_redis_does_not_stop_startup(monkeypatch) -> None:
    main = _import_app_main(monkeypatch)
    _no_env_file(monkeypatch)
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:1")

    app = main.create_app()
    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "redis": "unavailable"}


def test_env_file_with_undeclared_keys_loads(monkeypatch, tmp_path) -> None:
    """Regression: undeclared keys such as API_PORT must not break Settings."""
    from app.config import Settings

    monkeypatch.delenv("REDIS_URL", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("REDIS_URL=redis://127.0.0.1:1\nAPI_PORT=8000\n")

    settings = Settings(_env_file=env_file)

    assert settings.redis_url == "redis://127.0.0.1:1"


def test_env_file_without_redis_url_still_fails(monkeypatch, tmp_path) -> None:
    from pydantic import ValidationError

    from app.config import Settings

    monkeypatch.delenv("REDIS_URL", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("API_PORT=8000\n")

    with pytest.raises(ValidationError):
        Settings(_env_file=env_file)
