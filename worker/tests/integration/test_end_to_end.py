"""End-to-end integration tests with real git, Semgrep and Trivy on a tiny fixture repo.

Only runs inside the worker image (needs git/semgrep/trivy on PATH plus
/opt/trivy-db and /opt/semgrep-rules); otherwise every test is skipped.
Excluded from the default run by pytest.ini (`-m "not integration"`).

Clone approach (chosen: bypass `run_clone`): the real clone path forbids every
protocol except https (`protocol.allow=never`, `GIT_ALLOW_PROTOCOL=https`; see
IMAGE_CHECKS.md check 07), so a local `file://` clone is rejected by design and
we do not weaken that. Instead the fixture is committed with git, and its
working tree is copied into a fresh clone directory. The real `sanitize_clone`,
`run_scans`, `normalize_with_summary` and `process_one_job` then run unchanged.
Fixture code is never executed, built, installed or imported.

Validates: Requirements 6.1, 6.2, 6.3, 6.9, 12.4, 14.6
"""
import json
import os
import shutil
import subprocess
import uuid

import fakeredis
import pytest

from scanner_worker import clone as clone_mod
from scanner_worker.config import (
    HOME_DIR,
    SEMGREP_RULES_PATH,
    TMP_DIR,
    TRIVY_DB_DIR,
    XDG_CACHE_DIR,
    XDG_CONFIG_DIR,
)
from scanner_worker.normalizer import normalize_with_summary
from scanner_worker.runner import process_one_job
from scanner_worker.scanners import run_scans

pytestmark = pytest.mark.integration

REPO_URL = "https://github.com/owner/fixture"
SEMGREP_PREFIX = "opt.semgrep-rules."


def _fake_aws_key() -> str:
    # Built at runtime so no key-shaped literal is in the source. Not one of
    # AWS's published EXAMPLE values (Trivy skips those).
    return "AKIA" + "Q7XK" + "2MZP" + "4WJD" + "9HRT"


APP_PY = '''import hashlib


def digest(data):
    return hashlib.md5(data).hexdigest()


def lookup(cursor, name):
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)
'''

DOCKERFILE = "FROM ubuntu:latest\nRUN echo hello\n"
POM_XML = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
  </dependencies>
</project>
"""


@pytest.fixture(scope="module", autouse=True)
def _require_image_env():
    missing = [t for t in ("git", "semgrep", "trivy") if shutil.which(t) is None]
    if missing:
        pytest.skip(f"tools not on PATH: {', '.join(missing)} (runs only inside the worker image)")
    for p in (TRIVY_DB_DIR, SEMGREP_RULES_PATH):
        if not os.path.isdir(p):
            pytest.skip(f"{p} missing (runs only inside the worker image)")
    # Worker startup normally creates these; tool env points at them.
    try:
        for d in (HOME_DIR, TMP_DIR, XDG_CACHE_DIR, XDG_CONFIG_DIR):
            os.makedirs(d, mode=0o700, exist_ok=True)
    except OSError as e:
        pytest.skip(f"cannot create worker scratch dirs: {e}")


@pytest.fixture(scope="module")
def fixture_repo(tmp_path_factory):
    repo = tmp_path_factory.mktemp("fixture-repo")
    (repo / "app.py").write_text(APP_PY)
    (repo / "requirements.txt").write_text("django==2.2.0\n")
    (repo / "Dockerfile").write_text(DOCKERFILE)
    (repo / "deploy_config.txt").write_text(f"aws_access_key_id = {_fake_aws_key()}\n")
    (repo / "pom.xml").write_text(POM_XML)

    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    base = ["git", "-c", "core.hooksPath=" + os.devnull,
            "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid"]
    for args in (["init", "-q"], ["add", "."], ["commit", "-q", "--no-verify", "-m", "fixture"]):
        subprocess.run(base + args, cwd=repo, env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    return repo


def _copy_fixture(repo, dest):
    shutil.copytree(repo, dest, symlinks=True, dirs_exist_ok=True)


@pytest.fixture
def scanned(fixture_repo, tmp_path):
    clone_dir = tmp_path / "clone"
    clone_dir.mkdir()
    _copy_fixture(fixture_repo, clone_dir)
    clone_mod.sanitize_clone(str(clone_dir))
    assert not (clone_dir / ".git").exists()
    semgrep_raw, trivy_raw = run_scans(str(clone_dir), job_id="itest")
    findings, truncated, summary = normalize_with_summary(semgrep_raw, trivy_raw, str(clone_dir))
    return findings, truncated, summary, trivy_raw


def test_scan_and_normalize_real_tools(scanned):
    findings, truncated, summary, _ = scanned
    assert not truncated
    assert sum(summary.values()) == len(findings)

    semgrep = [f for f in findings if f.tool == "semgrep"]
    assert semgrep, "expected at least one Semgrep finding"
    assert all(not f.rule.startswith(SEMGREP_PREFIX) and "." not in f.rule for f in semgrep)
    assert any(f.file == "app.py" for f in semgrep)

    trivy = [f for f in findings if f.tool == "trivy"]
    assert any(f.file == "requirements.txt" and f.rule.startswith(("CVE-", "GHSA-", "PYSEC-"))
               for f in trivy), "expected a Trivy vulnerability for django==2.2.0"
    assert any(f.file == "Dockerfile" and f.rule.startswith("DS") for f in trivy), \
        "expected a Trivy misconfiguration (offline, embedded checks)"
    secrets = [f for f in trivy if f.file == "deploy_config.txt"]
    assert secrets, "expected a Trivy secret finding"

    key = _fake_aws_key()
    assert key not in json.dumps([f.model_dump() for f in findings])

    for f in findings:
        assert not os.path.isabs(f.file) and ".." not in f.file.split("/")


def test_java_without_java_db_does_not_fail(scanned, record_property):
    """pom.xml with log4j-core 2.14.1 and no Java DB (--skip-java-db-update).

    The scan must still succeed (run_scans raised nothing in the fixture). Trivy
    resolves Maven packages from pom.xml without the Java DB; what it reports is
    recorded as a test property and printed rather than asserted, since it
    depends on the baked DB.
    """
    findings, _, _, trivy_raw = scanned
    targets = [r.get("Target") for r in trivy_raw.get("Results", [])]
    pom = [f for f in findings if f.file == "pom.xml"]
    summary = f"pom.xml in Trivy targets={'pom.xml' in targets}; findings={[f.rule for f in pom]}"
    record_property("java_behavior", summary)
    print("JAVA BEHAVIOR:", summary)
    assert isinstance(trivy_raw, dict)


def test_process_one_job_end_to_end(fixture_repo, tmp_path):
    r = fakeredis.FakeRedis(decode_responses=True)
    job_id = str(uuid.uuid4())
    key = f"job:{job_id}"
    r.set(key, json.dumps({"job_id": job_id, "repo_url": REPO_URL, "status": "queued",
                           "created_at": "2026-01-02T00:00:00Z"}))
    clones = tmp_path / "clones"
    clones.mkdir()

    def copy_clone(url, clone_dir, **kw):
        assert url == REPO_URL
        _copy_fixture(fixture_repo, clone_dir)

    result = process_one_job(r, job_id, clones_dir=str(clones), run_clone=copy_clone)
    assert result == "completed"

    rec = json.loads(r.get(key))
    assert rec["status"] == "completed"
    assert rec["error"] is None
    assert rec["findings"]
    summary = rec["findings_summary"]
    assert set(summary) == {"critical", "high", "medium", "low", "info"}
    counts = {k: 0 for k in summary}
    for f in rec["findings"]:
        counts[f["severity"]] += 1
    if not rec["findings_truncated"]:
        assert counts == summary
    assert {f["tool"] for f in rec["findings"]} == {"semgrep", "trivy"}
    assert _fake_aws_key() not in json.dumps(rec)
    assert list(clones.iterdir()) == [], "clone directory must be removed"
