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


def test_api_has_no_env_file_and_only_redis_url(compose):
    api = compose["services"]["api"]
    assert "env_file" not in api
    assert api["environment"] == {"REDIS_URL": "${REDIS_URL}"}


def test_no_service_uses_env_file(compose):
    for name, svc in compose["services"].items():
        assert "env_file" not in svc, name


AI_ENV_KEYS = {
    "REDIS_URL", "LLM_API_KEY", "LLM_BASE_URL", "LLM_MODEL", "LLM_PROVIDER",
    "TRIAGE_MAX_FINDINGS", "SNIPPET_CONTEXT_LINES", "SNIPPET_MAX_BYTES",
    "LLM_MAX_INPUT_CHARS", "LLM_MAX_OUTPUT_TOKENS", "LLM_TIMEOUT_SECONDS",
    "AI_CACHE_TTL_SECONDS",
}


def test_ai_service_hardening(compose):
    ai = compose["services"]["ai"]
    assert ai["build"] == "./ai"
    user = str(ai["user"])
    assert user.split(":")[0] not in ("root", "0", "")
    assert ai["read_only"] is True
    assert len(ai["tmpfs"]) == 1
    size = re.search(r"size=(\d+)([kmg]?)", ai["tmpfs"][0])
    assert size, "tmpfs needs a size"
    mult = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[size.group(2)]
    assert int(size.group(1)) * mult <= 64 * 1024**2
    assert ai["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in ai["security_opt"]
    assert ai["mem_limit"] and ai["cpus"] and ai["pids_limit"]
    assert "ports" not in ai and "expose" not in ai
    assert "volumes" not in ai
    assert "docker.sock" not in str(ai)
    assert "env_file" not in ai
    assert set(ai["networks"]) == {"internal", "egress"}
    assert ai["depends_on"]["redis"]["condition"] == "service_healthy"
    assert ai["restart"] == "unless-stopped"


def test_ai_environment_only_interpolated(compose):
    env = compose["services"]["ai"]["environment"]
    assert set(env) == AI_ENV_KEYS
    for key, value in env.items():
        assert re.fullmatch(r"\$\{" + key + r"(:-[^}]*)?\}", str(value)), (key, value)


def test_llm_api_key_only_in_ai_service(compose):
    for name, svc in compose["services"].items():
        if name != "ai":
            assert "LLM_API_KEY" not in str(svc), name


def test_redis_only_on_internal_network(compose):
    redis = compose["services"]["redis"]
    assert list(redis["networks"]) == ["internal"]
    assert "ports" not in redis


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
    assert "environment" not in services["redis"]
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
