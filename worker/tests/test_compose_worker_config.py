"""Compose hardening checks for the worker service (Req 11, 12, 14.5)."""
from pathlib import Path

import pytest
import yaml

COMPOSE = Path(__file__).resolve().parents[2] / "docker-compose.yml"


@pytest.fixture(scope="module")
def raw():
    return COMPOSE.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def cfg(raw):
    return yaml.safe_load(raw)


@pytest.fixture(scope="module")
def worker(cfg):
    return cfg["services"]["worker"]


def test_services_exact(cfg):
    assert set(cfg["services"]) == {"api", "redis", "worker", "ai"}


def test_worker_build_and_env(worker):
    assert worker["build"] == "./worker"
    assert "env_file" not in worker
    assert worker["environment"] == {"REDIS_URL": "${REDIS_URL}"}
    assert "ports" not in worker
    assert "volumes" not in worker


def test_no_docker_socket_or_host_bind(cfg, raw):
    assert "docker.sock" not in raw
    for name, svc in cfg["services"].items():
        for vol in svc.get("volumes", []):
            assert isinstance(vol, str), (name, vol)
            source = vol.split(":")[0]
            assert not source.startswith(("/", ".", "~")), (name, vol)
            assert source in cfg.get("volumes", {}), (name, vol)
        if name != "redis":
            assert "volumes" not in svc, name
    assert cfg["services"]["redis"]["volumes"] == ["redis_data:/data"]
    assert set(cfg.get("volumes", {})) == {"redis_data"}


def test_worker_hardening(worker):
    assert worker["read_only"] is True
    assert worker["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in worker["security_opt"]


def test_work_tmpfs_only_writable_mount(worker):
    tmpfs = worker["tmpfs"]
    assert len(tmpfs) == 1
    path, _, opts = tmpfs[0].partition(":")
    assert path == "/work"
    options = set(opts.split(","))
    assert {"size=512m", "uid=10001", "gid=10001", "mode=0700"} <= options
    assert "volumes" not in worker


def test_worker_limits(worker):
    assert str(worker["mem_limit"]).lower() == "2048m"
    assert float(worker["cpus"]) == 1.0
    assert worker["pids_limit"] == 256


def test_worker_lifecycle(worker):
    assert worker["depends_on"]["redis"]["condition"] == "service_healthy"
    assert worker["restart"] == "unless-stopped"
    assert worker.get("stop_grace_period")


def test_networks(cfg, worker):
    assert set(worker["networks"]) == {"internal", "egress"}
    assert len(worker["networks"]) == 2
    assert cfg["networks"]["internal"]["internal"] is True
    redis = cfg["services"]["redis"]
    assert list(redis["networks"]) == ["internal"]
    assert "ports" not in redis
    assert set(cfg["services"]["api"]["networks"]) == {"internal", "egress"}
