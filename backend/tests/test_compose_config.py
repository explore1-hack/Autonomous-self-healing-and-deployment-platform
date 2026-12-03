"""Unit tests for docker-compose.yml, backend/Dockerfile and .dockerignore.

Validates: Requirements 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7, 7.8
"""

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_PATH = ROOT / "docker-compose.yml"
DOCKERFILE_PATH = ROOT / "backend" / "Dockerfile"
DOCKERIGNORE_PATH = ROOT / "backend" / ".dockerignore"


@pytest.fixture(scope="module")
def compose():
    return yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def dockerfile_lines():
    lines = DOCKERFILE_PATH.read_text(encoding="utf-8").splitlines()
    return [l.strip() for l in lines if l.strip() and not l.strip().startswith("#")]


def test_api_and_redis_services_exist(compose):
    assert "api" in compose["services"]
    assert "redis" in compose["services"]


def test_no_service_mounts_docker_socket(compose):
    for name, svc in compose["services"].items():
        for vol in svc.get("volumes", []):
            assert "docker.sock" not in str(vol), f"{name} mounts docker socket"


def test_api_env_file_contains_dotenv(compose):
    env_file = compose["services"]["api"]["env_file"]
    if isinstance(env_file, str):
        env_file = [env_file]
    assert ".env" in env_file


def test_api_depends_on_redis_healthy(compose):
    dep = compose["services"]["api"]["depends_on"]
    assert dep["redis"]["condition"] == "service_healthy"


def test_api_port_mapping_configurable_default_8000(compose):
    assert "${API_PORT:-8000}:8000" in compose["services"]["api"]["ports"]


def test_redis_healthcheck(compose):
    hc = compose["services"]["redis"]["healthcheck"]
    assert hc["test"] == ["CMD", "redis-cli", "ping"]
    assert hc["interval"] == "5s"
    assert hc["timeout"] == "3s"
    assert hc["retries"] == 5


def test_redis_not_published_to_host(compose):
    assert "ports" not in compose["services"]["redis"]


def test_redis_command_enables_appendonly(compose):
    cmd = compose["services"]["redis"]["command"]
    if isinstance(cmd, list):
        cmd = " ".join(cmd)
    assert "--appendonly yes" in cmd


def test_redis_named_volume_at_data_declared_top_level(compose):
    vols = compose["services"]["redis"]["volumes"]
    named = [v.split(":")[0] for v in vols if str(v).endswith(":/data")]
    assert named, "redis must mount a named volume at /data"
    for name in named:
        assert not name.startswith((".", "/")), "volume must be named, not a bind"
        assert name in (compose.get("volumes") or {})


def test_no_hardcoded_secrets_in_compose(compose):
    services = compose["services"]
    for name in ("api", "redis"):
        assert "environment" not in services[name], f"{name} defines inline environment"
    # The worker gets REDIS_URL only via compose interpolation from .env.
    assert services["worker"]["environment"]["REDIS_URL"] == "${REDIS_URL}"


def test_dockerfile_base_image():
    first = [
        l for l in DOCKERFILE_PATH.read_text(encoding="utf-8").splitlines()
        if l.strip().upper().startswith("FROM ")
    ][0]
    assert first.split()[1] == "python:3.13-slim"


def test_dockerfile_non_root_user_before_cmd(dockerfile_lines):
    user_idx = [i for i, l in enumerate(dockerfile_lines) if l.upper().startswith("USER ")]
    cmd_idx = [i for i, l in enumerate(dockerfile_lines) if l.upper().startswith("CMD")]
    assert user_idx and cmd_idx
    last_user = dockerfile_lines[user_idx[-1]].split()[1]
    assert last_user not in ("root", "0")
    assert user_idx[-1] < cmd_idx[0]


def test_dockerfile_does_not_copy_env(dockerfile_lines):
    for l in dockerfile_lines:
        if l.upper().startswith(("COPY ", "ADD ")):
            tokens = l.split()[1:]
            assert not any(re.fullmatch(r"(\./)?\.env(\..*)?", t) for t in tokens), l


def test_dockerignore_contains_env():
    entries = [l.strip() for l in DOCKERIGNORE_PATH.read_text(encoding="utf-8").splitlines()]
    assert ".env" in entries
