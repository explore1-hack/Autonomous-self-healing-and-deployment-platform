# Design Document

## Overview

The Worker is a long-running, single-threaded Python process that consumes Job IDs from the Stage 1 Redis queue (`jobs:queue`), shallow-clones the requested repository into a tmpfs scratch volume, runs Semgrep and Trivy against the clone with no network dependency, normalizes both tools' raw JSON into one Findings Schema, and writes status/results back to the Job Record. It runs as its own Docker Compose service (`worker`) built from a separate image (`worker/Dockerfile`) that bundles Python, git, Semgrep, Trivy, a curated Semgrep ruleset, and a pre-fetched Trivy vulnerability database (1782 MB, baked read-only at `/opt/trivy-db` and used in place, never copied into the tmpfs). The container is the sandbox: non-root, read-only root filesystem, one tmpfs volume, no Docker socket, no published ports, CPU/memory/pid limits. The Stage 1 API is extended to surface the new Job Record fields; `backend/Dockerfile` and the Stage 1 spec are unchanged.

**Deviation from tech steering and requirements (user-directed):** tech steering pins Python 3.13, and the Assumptions in requirements.md say the worker uses the newest CPython that the pinned Semgrep supports. By explicit user instruction the worker image instead uses `python:3.12-slim` with `semgrep==1.187.0` pinned (Semgrep 1.187.0 declares support for Python 3.10-3.14, so 3.12 is within its supported range). Both the 3.13 steering value and the requirements wording are deviated from on purpose; requirements.md is not edited by this design. `backend/Dockerfile` stays `python:3.11-slim`, unchanged.

---

## Architecture

```
                         Docker Compose
┌─────────────────────────────────────────────────────────────────┐
│  egress network (bridge, default)        internal network       │
│  ┌────────────┐                          (internal: true)       │
│  │   api      │◄── host:8000 published   ┌──────────────────┐  │
│  │ (Stage 1,  │───────────┐               │      redis       │  │
│  │  extended) │           │               │ (no published    │  │
│  └─────┬──────┘           │               │  port, no expose │  │
│        │ internal         │               │  to egress)      │  │
│        └──────────────────┼──────────────►└────────┬─────────┘  │
│                            │ egress (HTTPS           │           │
│                            │  to github.com)         │ internal  │
│                      ┌─────▼──────┐                  │           │
│                      │   worker   │◄─────────────────┘           │
│                      │ (new)      │                               │
│                      │ tmpfs /work│                               │
│                      └────────────┘                               │
└─────────────────────────────────────────────────────────────────┘

Worker internal pipeline (per Job):
  BLPOP jobs:queue
    → validate Job ID (UUID v4) → load Job Record → CAS claim (queued→running)
    → re-validate repo_url (Req 4.1)
    → clone module: git clone --depth 1 into Clone Directory under /work
    → pre-scan sanitize: delete symlinks, delete .git, strip special files
    → size/file-count cap check
    → scanners module: run Semgrep, then Trivy (sequential, each own timeout)
    → normalizer: raw Semgrep JSON + raw Trivy JSON → List[Finding]
    → CAS finish (running→completed|failed), write findings/summary, refresh TTL
    → finally: delete Clone Directory
  Between jobs: recovery sweep scheduling (≤60s interval)
```

### Component map

```
worker/
  Dockerfile
  requirements.txt
  .dockerignore
  semgrep-rules/
    sql_injection_python.yml
    sql_injection_js.yml
    hardcoded_secret_generic.yml
    hardcoded_secret_aws_key.yml
    dynamic_eval_python.yml
    dynamic_eval_js.yml
    weak_hash_python.yml
    weak_hash_js.yml
  app/
    __init__.py
    config.py          # Settings (REDIS_URL only), directory layout constants
    logging_setup.py   # JSON line formatter
    models.py           # JobRecord, Finding (worker's own copy of the contract)
    jobstore.py         # Redis job-record read/write + CAS operations
    queue.py             # BLPOP loop, signal handling
    clone.py             # git invocation, sanitization, cap enforcement
    scanners.py          # Semgrep + Trivy subprocess invocation
    normalizer.py        # pure Semgrep/Trivy JSON → Finding normalization
    errors.py            # error code enum, classification, message sanitizing
    recovery.py           # stuck-job sweep
    runner.py             # per-job orchestration (clone→scan→normalize→finish)
    __main__.py            # enables `python -m scanner_worker`; calls main.main()
    main.py                # process entrypoint: startup sequence + main loop
  pytest.ini
  tests/
    test_normalizer_unit.py
    test_normalizer_property.py
    test_clone_subprocess.py
    test_scanners_subprocess.py
    test_jobstore_fakeredis.py
    test_recovery_fakeredis.py
    test_queue_fakeredis.py
    test_compose_worker_config.py
    test_cleanup.py                # REQUIRED: clone dir removed on success/failure/timeout/exception
    test_schema_fields.py          # hard-coded field-name lists for worker JobRecord and Finding
    integration/
      test_end_to_end.py           # marked `integration`, real git/semgrep/trivy, tiny fixture repo
```

### Shared Job Record contract: deliberate duplication, hard-coded field-name tests

**Decision: `worker/scanner_worker/models.py` independently defines the worker's `JobRecord` and `Finding`, and `backend/app/models.py` independently defines the stored `JobRecord`, the public `JobStatusResponse`, and `Finding`. No test imports both packages.**

Rejected alternatives: (1) making the worker build context include `backend/` and importing `app.models` directly, which would force a repo-root build context (or `additional_contexts`) and couple the worker's Python version and dependencies to the backend's (3.12 vs 3.11 here); (2) a repo-root contract test that imports both packages and compares them, which was dropped because it needs both packages importable in one interpreter with different dependency sets and entangles the two test suites.

Instead, each side has its own test with the expected field names written out as literal lists:

- Worker side, `worker/tests/test_schema_fields.py`, asserts `list(JobRecord.model_fields) == ["job_id", "repo_url", "status", "created_at", "error", "findings", "findings_truncated", "findings_summary", "started_at", "finished_at", "attempts"]` and `list(Finding.model_fields) == ["tool", "severity", "file", "line", "rule", "message"]`.
- Backend side, `backend/tests/test_schema_fields.py`, asserts the same `JobRecord` list (stored record, includes `attempts`), the same `Finding` list, and that `JobStatusResponse` has the `JobRecord` list minus `attempts`.

The duplication is deliberate. The two tests must be updated together in the same change whenever the schema changes, and neither test imports the other package. A schema change that touches only one side fails that side's test; a change that updates one hard-coded list but not the other is caught in review because both lists are literal and appear in the same diff. Neither test runs inside an image build, and the worker build context stays scoped to `worker/`.

---

## Components and Interfaces

### 1. `worker/scanner_worker/config.py`

```python
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    redis_url: str
    model_config = SettingsConfigDict(env_file=None)  # worker never reads .env; REDIS_URL only, from environment

WORK_DIR = "/work"
HOME_DIR = "/work/home"
TMP_DIR = "/work/tmp"
TRIVY_DB_DIR = "/opt/trivy-db"                  # read-only, baked at build time; used in place, never written
SEMGREP_RULES_PATH = "/opt/semgrep-rules"       # read-only, baked at build time

STUCK_JOB_TIMEOUT_SECONDS = 900
QUEUED_LOST_THRESHOLD_SECONDS = 300   # lost-pop re-queue threshold (see Recovery Sweep)
SEMGREP_PER_FILE_TIMEOUT_SECONDS = 10  # Semgrep's own --timeout (per rule/per file)
MAX_ATTEMPTS = 2
RECOVERY_SWEEP_INTERVAL_SECONDS = 60
CLONE_TIMEOUT_SECONDS = 120
SCAN_TIMEOUT_SECONDS = 300          # whole-process timeout for each of Semgrep and Trivy independently (process-group kill)
BLPOP_TIMEOUT_SECONDS = 5
CLONE_SIZE_CAP_BYTES = 100 * 1024 * 1024
CLONE_FILE_CAP = 10_000
```

Missing `REDIS_URL` fails the same way as Stage 1: log and `sys.exit(1)` before the main loop starts.

### 2. `worker/scanner_worker/jobstore.py` — Redis access and atomic transitions

**Decision: WATCH/MULTI with a bounded retry loop, not Lua scripts.** Lua scripting in tests would require `fakeredis` with the `lupa` extra (`pip install fakeredis[lua]`), an extra native dependency pulled in only for tests; WATCH/MULTI is plain `redis-py` semantics, needs no extra, and is directly portable to `fakeredis`'s sync client, which supports WATCH/MULTI/EXEC. The worker uses the **synchronous** `redis` client (not `redis.asyncio`), justified in Testing Strategy.

Consumer pop end: **Stage 1 uses `RPUSH jobs:queue <job_id>`** (`backend/app/repository.py`), so to preserve FIFO order the worker **must pop from the opposite end**, i.e. `BLPOP jobs:queue <timeout>`.

```python
import json
import time
from dataclasses import dataclass
import redis

JOB_KEY_FMT = "job:{job_id}"
JOBS_QUEUE_KEY = "jobs:queue"
JOB_TTL_SECONDS = 86400

class ConflictError(Exception):
    """Raised when a CAS attempt loses the race; caller should skip or retry per call site."""

def claim_job(r: redis.Redis, job_id: str) -> dict | None:
    """Atomically transition queued -> running. Returns the updated record dict,
    or None if the job no longer exists, isn't queued, or lost the race."""
    key = JOB_KEY_FMT.format(job_id=job_id)
    with r.pipeline() as pipe:
        while True:
            try:
                pipe.watch(key)
                raw = pipe.get(key)
                if raw is None:
                    pipe.unwatch()
                    return None
                record = json.loads(raw)
                if record.get("status") != "queued":
                    pipe.unwatch()
                    return None
                record["status"] = "running"
                record["started_at"] = _now_iso()
                record["attempts"] = record.get("attempts", 0) + 1
                pipe.multi()
                pipe.set(key, json.dumps(record), keepttl=True)
                pipe.execute()
                return record
            except redis.WatchError:
                continue  # another worker/sweep changed it; re-read and retry

def finish_job(r: redis.Redis, job_id: str, expected_attempts: int,
               expected_started_at: str, update: dict) -> bool:
    """Atomically transition running -> completed|failed, but ONLY if the job's
    attempts/started_at still match the values observed at claim time (prevents
    a stale worker from overwriting a job the Recovery Sweep already re-queued
    or failed out from under it). Returns True if the write happened."""
    key = JOB_KEY_FMT.format(job_id=job_id)
    with r.pipeline() as pipe:
        while True:
            try:
                pipe.watch(key)
                raw = pipe.get(key)
                if raw is None:
                    pipe.unwatch()
                    return False  # key expired/deleted; discard per Req 3.8
                record = json.loads(raw)
                if (record.get("attempts") != expected_attempts
                        or record.get("started_at") != expected_started_at
                        or record.get("status") != "running"):
                    pipe.unwatch()
                    return False  # recovered/overwritten since claim; discard
                record.update(update)
                record["finished_at"] = _now_iso()
                pipe.multi()
                # XX semantics: SET ... KEEPTTL then EXPIRE refresh only on terminal states.
                pipe.set(key, json.dumps(record), xx=True, keepttl=True)
                pipe.expire(key, JOB_TTL_SECONDS)  # refresh to 24h on completed/failed (Req 3.7)
                pipe.execute()
                return True
            except redis.WatchError:
                continue
```

`SET ... XX` guarantees the key is never resurrected if it expired between the read and the write (Req 3.8). `KEEPTTL` preserves the remaining TTL on intermediate writes; the explicit `EXPIRE` to 86400 only happens on the terminal write, matching Req 3.7's "refresh to 24h when the job reaches completed or failed."

#### Recovery Sweep — key sequence

```python
def recovery_sweep(r: redis.Redis, now: float) -> None:
    for key in r.scan_iter(match="job:*", count=100):   # non-blocking cursor iteration
        with r.pipeline() as pipe:
            while True:
                try:
                    pipe.watch(key)
                    raw = pipe.get(key)
                    if raw is None:
                        pipe.unwatch(); break
                    record = json.loads(raw)
                    action = _decide(record, now)        # None | "requeue" | "fail" | "requeue_lost"
                    if action is None:
                        pipe.unwatch(); break
                    pipe.multi()
                    if action == "fail":
                        record["status"] = "failed"
                        record["error"] = "internal_error: Worker stopped while processing the job"
                        record["finished_at"] = _now_iso()
                        pipe.set(key, json.dumps(record), xx=True, keepttl=True)
                        pipe.expire(key, JOB_TTL_SECONDS)
                    else:  # "requeue" or "requeue_lost"
                        record["status"] = "queued"
                        record["started_at"] = None
                        pipe.set(key, json.dumps(record), xx=True, keepttl=True)
                        pipe.rpush(JOBS_QUEUE_KEY, record["job_id"])  # same end as original enqueue
                    pipe.execute()
                    break
                except redis.WatchError:
                    continue

def _decide(record: dict, now: float) -> str | None:
    status = record.get("status")
    if status == "running":
        started = _parse_iso(record.get("started_at"))
        if started is None or (now - started) < STUCK_JOB_TIMEOUT_SECONDS:
            return None
        return "fail" if record.get("attempts", 0) >= MAX_ATTEMPTS else "requeue"
    if status == "queued" and _LOST_QUEUE_RECOVERY_ENABLED:
        created = _parse_iso(record.get("created_at"))
        if created is not None and (now - created) > QUEUED_LOST_THRESHOLD_SECONDS:
            return "requeue_lost"
    return None
```

**Design decision flagged for the user — "lost pop" recovery:** a job can be `BLPOP`-ped (removed from `jobs:queue`) and then lost if the worker crashes before `claim_job` runs. The job record stays `status=queued` forever with no queue entry and no `started_at`, so the "stuck running" sweep never finds it. This design **includes** a bounded, simple mitigation: the Recovery Sweep also re-pushes any `queued` job whose `created_at` is older than `QUEUED_LOST_THRESHOLD_SECONDS` (`QUEUED_LOST_THRESHOLD_SECONDS = 300`, i.e. 5 minutes, which is well above normal queue latency, where a job is normally claimed within seconds of enqueue) onto `jobs:queue`. This is safe because `claim_job`'s CAS only transitions a job that is still `status=queued`; a duplicate re-push of a job that was already claimed and is now `running` is a no-op pop (BLPOP returns the ID, the worker re-reads the record, sees `status != queued`, and skips it per Req 2.3). The only cost is a harmless extra BLPOP cycle. Because the threshold is measured from `created_at`, a job that legitimately waits more than 300 seconds behind a long queue may be pushed a second time; the duplicate entry is skipped by the same CAS check. If the user prefers not to risk re-queuing a job that is merely waiting behind a long queue, this can be disabled by raising the threshold or removing it; it is called out here as a deliberate, separable decision.

### 3. `worker/scanner_worker/queue.py` + `worker/scanner_worker/main.py` — main loop and signals

```python
import signal

_shutdown_requested = False

def _handle_signal(signum, frame):
    global _shutdown_requested
    _shutdown_requested = True

def install_signal_handlers():
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

def main_loop(r, redis_url):
    backoff = 1
    last_sweep = 0.0
    while True:
        if _shutdown_requested:
            return 0
        try:
            popped = r.blpop(JOBS_QUEUE_KEY, timeout=BLPOP_TIMEOUT_SECONDS)
            backoff = 1  # reset on success
        except redis.ConnectionError:
            log_error("redis connection lost, retrying", backoff=backoff)
            time.sleep(backoff)
            backoff = min(backoff * 2, 30)
            continue
        if popped is None:
            if time.monotonic() - last_sweep >= RECOVERY_SWEEP_INTERVAL_SECONDS:
                recovery_sweep(r, time.time()); last_sweep = time.monotonic()
            continue  # loop back to shutdown check + BLPOP
        _, job_id = popped
        if not _is_uuid_v4(job_id):
            log_warning("discarded malformed queue entry", entry=job_id[:64])
            continue
        process_one_job(r, job_id)   # runner.py; internally finally-cleans the Clone Directory
        if time.monotonic() - last_sweep >= RECOVERY_SWEEP_INTERVAL_SECONDS:
            recovery_sweep(r, time.time()); last_sweep = time.monotonic()
```

**Startup sequence (`main.py`), strict order:**

1. Load `Settings()`; exit 1 on failure.
2. Purge stale state: delete every entry under `/work` (covers leftover Clone Directories and scanner scratch files from a killed previous run — Req 8.4). There is no exemption: nothing under `/work` is kept across starts, and `/opt/trivy-db` is outside `/work`.
3. Create `HOME_DIR`, `TMP_DIR`, and tool-specific cache/config subdirectories (git config dir, Semgrep cache dir) under `/work`.
4. Run the startup Recovery Sweep (Req 9.1).
5. Install signal handlers, enter `main_loop`.

There is no Trivy DB copy step. Trivy reads `/opt/trivy-db` in place (see "Trivy DB access strategy" in section 5). If the contingent fallback F1 is adopted, one extra step is added after step 3: create `/work/trivy-cache` with a `db` symlink to `/opt/trivy-db/db` (a symlink only, no data copied).

**Shutdown during a Job — decision:** when `_shutdown_requested` becomes true while `process_one_job` is running, the current job is **not** explicitly re-queued by the shutdown path. The Worker lets the in-flight clone/scan subprocess finish or be cancelled by its own timeout, runs its `finally` cleanup (delete Clone Directory), and returns — the job is left in `status=running`. Justification: the job is already correctly recoverable by the Stuck Job mechanism (Req 9) once `STUCK_JOB_TIMEOUT_SECONDS` elapses, so a second, shutdown-specific requeue path would duplicate that logic and risk a race against a `finish_job` write that is still in flight. To honor "finish cleanup of the current Job, then exit... within the SIGTERM/SIGINT handling" (Req 1.5) without waiting a full scan timeout, the per-stage subprocess wrappers (clone and each scanner) poll `_shutdown_requested` between timeout checks and, if set, terminate the subprocess **immediately** via its process group rather than waiting for its normal timeout — so a shutdown request shortens the remaining work to roughly the next poll tick, cleanup still runs in the `finally`, and the job's Redis record is left as `running` for the next worker's Recovery Sweep to pick up.

### 4. `worker/scanner_worker/clone.py` — Clone module

**Decision: re-validation uses the identical validator logic as `backend/app/models.py`'s `validate_github_url`, duplicated (not imported) into `worker/scanner_worker/clone.py`** for the same build-context reason as the Job Record contract (see the Shared Job Record contract section); covered by its own unit tests mirroring Stage 1's URL property tests.

Git invocation — argv, no shell, URL passed after `--`:

```python
import os, subprocess, signal

def clone_argv(url: str, dest: str) -> list[str]:
    return [
        "git",
        "-c", "core.hooksPath=/dev/null",
        "-c", "credential.helper=",
        "-c", "protocol.allow=never",        # deny file/ssh/git/ext by default
        "-c", "protocol.https.allow=always", # explicit https allow
        "-c", "core.symlinks=false",
        "clone",
        "--depth", "1",
        "--single-branch",
        "--no-tags",
        "--no-recurse-submodules",
        "--",
        url,
        dest,
    ]

def base_env() -> dict[str, str]:
    """Common allow-list for every git/Semgrep/Trivy subprocess. Nothing else is inherited."""
    return {
        "HOME": HOME_DIR,                 # /work/home
        "XDG_CACHE_HOME": "/work/cache",
        "XDG_CONFIG_HOME": "/work/config",
        "TMPDIR": TMP_DIR,                # /work/tmp
        "PATH": os.environ["PATH"],
    }

CLONE_ENV = {
    **base_env(),
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_ALLOW_PROTOCOL": "https",
}

def run_clone(url: str, dest: str) -> ClonedOrError:
    proc = subprocess.Popen(
        clone_argv(url, dest),
        env=CLONE_ENV,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,   # new process group, enables killpg
        shell=False,
    )
    try:
        out, err = proc.communicate(timeout=CLONE_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        return ClassifiedError("clone_timeout", "Clone exceeded the time limit")
    ...
```

`protocol.allow=never` + `protocol.https.allow=always` is the standard git mechanism to deny `file`, `ssh`, `git`, and `ext` while allowing only `https`; combined with `GIT_ALLOW_PROTOCOL=https` as defense in depth (both are documented git mechanisms — `protocol.<name>.allow` config and the `GIT_ALLOW_PROTOCOL` environment variable). `core.symlinks=false` makes git materialize symlinks as plain text files containing the link target rather than real filesystem symlinks, which is defense in depth under the sanitization pass below. **VERIFY AT BUILD** (not verifiable at design time, it depends on the git binary in the Debian slim image): confirm `-c protocol.allow=never -c protocol.https.allow=always` combination behaves as expected against the pinned git version (git protocol allowlist semantics have been stable since git 2.x but should be smoke-tested in CI with `git -c protocol.allow=never -c protocol.https.allow=always clone -- file:///tmp/x /tmp/y` asserting failure).

**Size/file-count cap watcher:** a polling loop (no extra thread needed — `communicate(timeout=...)` already blocks on the main thread, so the cap check runs via a `Timer`-free approach: `subprocess.Popen` plus a loop that calls `proc.poll()` every 1 second up to `CLONE_TIMEOUT_SECONDS`, measuring the Clone Directory each tick) walks the directory with `os.walk(dest, followlinks=False)`, summing `os.lstat(path).st_size` for every non-symlink entry (so partial/mid-clone measurement never dereferences a symlink) and counting files; if either `CLONE_SIZE_CAP_BYTES` or `CLONE_FILE_CAP` is exceeded, the loop calls `os.killpg(proc.pid, signal.SIGTERM)` then `SIGKILL` after a short grace period, and the job fails with `repo_too_large`. The same measurement runs once more after `git` exits successfully, since a fast clone could exceed the cap between the last poll and process exit.

**Pre-scan sanitization** (runs after a successful, in-cap clone, before Semgrep/Trivy):

```python
def sanitize_clone(dest: str) -> None:
    shutil.rmtree(os.path.join(dest, ".git"), ignore_errors=True)
    for root, dirs, files in os.walk(dest, followlinks=False):
        for name in dirs + files:
            path = os.path.join(root, name)
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                os.remove(path)                       # delete symlinks, never follow
            elif not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                os.remove(path)                        # FIFOs, sockets, devices
    # dirs list is mutated in-place by os.walk only for pruning traversal;
    # removed symlinked directories are skipped on the next iteration naturally
    # because followlinks=False never descends into them to begin with.
```

Path depth is bounded implicitly by the 10000-file cap and the 100 MiB cap already enforced during clone; no separate depth counter is required, but the walk itself never follows a symlinked directory (`followlinks=False`), so a symlink cycle cannot cause unbounded recursion even before the symlink is deleted.

**Error classification (git stderr → Error Code), matched by substring on stderr, never on paths/env:**

| Condition (stderr pattern, case-insensitive) | Error Code | Stored message |
|---|---|---|
| `repository not found` | `repo_not_found` | "Repository not found or is private" |
| `could not read username`, `authentication failed`, `terminal prompts disabled` | `repo_private` | "Repository is private or requires authentication" |
| (no distinguishing text — GitHub returns identical 404-style output for missing vs private to unauthenticated clients, per Req 5.11) | `repo_not_found` (default when ambiguous) | "Repository not found or is private" |
| timeout elapsed | `clone_timeout` | "Clone exceeded the time limit" |
| size/file cap exceeded | `repo_too_large` | "Repository exceeds the size or file limit" |
| any other non-zero exit | `internal_error` | "Internal error" (full stderr logged server-side with job_id, never stored in the record) |

Stored error strings never include `dest`, `url` (the URL itself is already validated/safe and short, but is omitted from the error body to avoid echoing attacker-controlled text verbatim), environment values, or `REDIS_URL`.

### 5. `worker/scanner_worker/scanners.py` — Scanners module

**Semgrep invocation:**

```python
def semgrep_argv() -> list[str]:
    return [
        "semgrep", "scan",
        "--config", SEMGREP_RULES_PATH,
        "--json",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",              # clone has no .git / .gitignore semantics we want honored
        "--timeout", str(SEMGREP_PER_FILE_TIMEOUT_SECONDS),   # 10 s per rule per file (Semgrep-internal)
        "--max-target-bytes", "5000000",   # 5 MB per-file cap, mitigates minified-file / regex-DoS blowup
        "--jobs", "1",
        CLONE_DIR_PLACEHOLDER,
    ]

SEMGREP_ENV = {
    **base_env(),                  # HOME, XDG_CACHE_HOME, XDG_CONFIG_HOME, TMPDIR, PATH
    "SEMGREP_SEND_METRICS": "off",
}
```

`--config <local dir>`, `--json`, `--metrics=off`, and `--disable-version-check` are documented current `semgrep scan` flags (verified against the Semgrep CLI reference, semgrep.dev/docs; see Open Items for the exact `--max-target-bytes` and per-rule timeout flag spelling, which should be re-checked with `semgrep scan --help` at image build time since Semgrep's flag surface has changed across releases). **Two different Semgrep timeouts.** Semgrep's own `--timeout 10` bounds the time spent running one rule on one file, which limits rule/regex DoS from a single pathological file (that rule/file pair is skipped and Semgrep continues). The 300-second `SCAN_TIMEOUT_SECONDS` is the worker's whole-process timeout, enforced by killing the Semgrep process group, and bounds the entire scan regardless of what Semgrep does internally. `--jobs 1` keeps Semgrep single-threaded, consistent with the worker's 1.0 CPU limit and avoiding surprises under `pids_limit`. A local `--config` directory means Semgrep never calls the registry; no additional offline flag is required beyond not passing `--config` values that reference `p/...` registry rulesets.

**Trivy invocation:**

```python
def trivy_argv(cache_dir: str = TRIVY_DB_DIR) -> list[str]:
    # cache_dir is the read-only image copy of the DB (/opt/trivy-db); the Worker never writes to it.
    return [
        "trivy", "fs",
        "--cache-dir", cache_dir,
        "--cache-backend", "memory",   # no cache file is written next to the read-only DB
        "--scanners", "vuln,secret,misconfig",
        "--format", "json",
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-check-update",      # skip misconfig/check bundle update (offline)
        "--offline-scan",
        "--timeout", f"{SCAN_TIMEOUT_SECONDS}s",
        "--no-progress",
        "--quiet",
        "--disable-telemetry",
        "--skip-version-check",
        CLONE_DIR_PLACEHOLDER,
    ]

TRIVY_ENV = {
    **base_env(),                  # HOME, XDG_CACHE_HOME, XDG_CONFIG_HOME, TMPDIR, PATH
}
```

**Trivy flags verified against v0.77.0 (checked 2026-12-02).** The `trivy filesystem` CLI reference on trivy.dev (latest docs) lists every flag used above: `--scanners` (allowed values `vuln,misconfig,secret,license`), `-f/--format` (allowed value `json`), `--skip-db-update`, `--skip-java-db-update`, `--skip-check-update` ("skip fetching rego check updates"), `--offline-scan`, `--no-progress`, `--disable-telemetry`, `--skip-version-check`, and the inherited `--cache-dir`, `-q/--quiet`, and `--timeout`. **`--cache-backend` (checked 2026-12-02 against the same `trivy filesystem` reference):** the flag exists on `trivy fs`, is labelled `[EXPERIMENTAL]`, its documented example value is a `redis://` URL, and its default is `memory`. So `memory` is an accepted value and is already the default; passing it explicitly documents intent. What the reference does not state, and what was therefore not confirmed, is that a `fs` scan with the memory backend opens `trivy.db` strictly read-only and writes nothing else into `--cache-dir`; that is verified in the image build task (see "Trivy DB access strategy"). `--skip-check-update` is the current name of the check-bundle skip flag (older releases called it `--skip-policy-update`), and it is required here because `--scanners misconfig` is requested; without it Trivy would try to fetch the check bundle from the network when its cache is cold, and with it Trivy uses the checks embedded in the binary. The air-gapped behavior of these flags (the database must already be present in `--cache-dir`) is documented in the Trivy air-gap guide. What is not verified at design time: the exact misconfiguration behavior when the check bundle is absent from the cache (see Open Items).

**Trivy DB access strategy (ordered; decided empirically in the image build task, 1.4).** The measured DB is 1782 MB (`worker/trivy_db_sizes.txt`), far above the 512 MiB `/work` tmpfs, so it is never copied. The image holds it read-only (root-owned, world-readable, not writable by UID 10001) at `/opt/trivy-db`, and the Worker never writes there.

1. **P (primary, normative in Req 6.3):** `--cache-dir /opt/trivy-db --cache-backend memory`. The build task runs a real `trivy fs` scan as UID 10001 on a read-only root filesystem against a small fixture, with a 30 minute time box.
2. **F1 (if Trivy cannot open or use the DB read-only):** a cache directory `/work/trivy-cache` whose `db` entry is a symlink to the read-only `/opt/trivy-db/db`, with the writable parts (fanal and similar) on `/work`. The Worker creates the symlink at startup; no data is copied. Trivy is then run with `--cache-dir /work/trivy-cache`.
3. **F2 (if F1 also fails):** a named Docker volume mounted at `/opt/trivy-db`, initialised from the image content by Docker on first use and writable by UID 10001. **This is a requirement change:** it adds a second writable mount, which contradicts Req 11.4 ("exactly one writable volume") and the compose test, so it needs the user's approval. If F2 is reached, the task stops and asks the user instead of proceeding.

The chosen strategy and the evidence are recorded in `worker/IMAGE_CHECKS.md`.

**Output capture, both tools:** write stdout to a file under `/work/tmp/<job_id>-<tool>.json` via `subprocess.Popen(..., stdout=open(path, "wb"))` rather than a pipe, bounding memory by capping the *file* size instead of an in-memory buffer: a background check (poll loop, same pattern as the clone cap) kills the process if the output file exceeds 50 MiB before the tool would otherwise finish, and the job fails `scan_error`. This avoids the deadlock risk of a `PIPE` filling its OS buffer while also avoiding unbounded memory growth from `communicate()`.

**Env allow-list:** every subprocess call passes an explicit `env=` dict (never `env=None`/inherited). The keys are exactly:

| Variable | git | Semgrep | Trivy |
|---|---|---|---|
| `HOME` (`/work/home`) | yes | yes | yes |
| `XDG_CACHE_HOME` (`/work/cache`) | yes | yes | yes |
| `XDG_CONFIG_HOME` (`/work/config`) | yes | yes | yes |
| `TMPDIR` (`/work/tmp`) | yes | yes | yes |
| `PATH` | yes | yes | yes |
| `GIT_TERMINAL_PROMPT=0`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ALLOW_PROTOCOL=https` | yes | no | no |
| `SEMGREP_SEND_METRICS=off` | no | yes | no |

No `REDIS_URL` is ever placed in a scanner or git subprocess environment.

**Exit-code handling:**
- Semgrep: exit 0 = findings or no findings, both success; non-zero (e.g. 1 for findings-as-blocking in some modes, 2+ for internal errors) is treated per the one-tool-fails policy as `scan_error` unless the cause was the externally-applied timeout (the worker's 300 s process-group kill), which is `scan_timeout`. Since `--json` output mode does not use exit code 1 to mean "findings found" (that is a `semgrep ci` policy concept), any non-zero exit from `semgrep scan` in this invocation is treated as an error. **VERIFY AT BUILD**: confirm exit-code semantics against the pinned Semgrep version's `--json`-mode behavior specifically (not `semgrep ci`).
- Trivy: exit 0 = success (with or without findings); non-zero = error, classified `scan_error` (or `scan_timeout` if the timeout fired first).

**One-tool-fails policy:** Semgrep and Trivy run **sequentially**; if the first fails, the second is not run, and the job fails immediately with the first tool's error code, naming the tool in the (sanitized, non-path) error detail, e.g. `"scan_error: Semgrep scan failed"`. If Semgrep succeeds and Trivy fails, same outcome with Trivy's code. No partial findings are ever stored (Req 6.8).

### 6. Semgrep ruleset (`worker/semgrep-rules/`)

8 rules, each with a unique `id`, `severity`, `languages`, and `message`, covering exactly: SQL injection, hardcoded secrets, dynamic code evaluation, weak hashing — for Python and JS/TS.

**Full example 1 — `sql_injection_python.yml`:**

```yaml
rules:
  - id: python-sql-injection-string-format
    message: >
      Possible SQL injection: a SQL string built with string concatenation,
      f-strings, or % / .format() formatting is passed to a database execute
      call. Use parameterized queries instead.
    severity: ERROR
    languages: [python]
    patterns:
      - pattern-either:
          - pattern: $CURSOR.execute($QUERY % ...)
          - pattern: $CURSOR.execute(f"...")
          - pattern: $CURSOR.execute("..." + ... )
          - pattern: $CURSOR.execute("...".format(...))
    metadata:
      category: security
      cwe: "CWE-89"
```

**Full example 2 — `weak_hash_python.yml`:**

```yaml
rules:
  - id: python-weak-hash-md5-sha1
    message: >
      MD5 or SHA1 used for hashing. These algorithms are cryptographically
      broken; use hashlib.sha256 or a dedicated password-hashing function
      (e.g. bcrypt, argon2) for security-sensitive hashing.
    severity: WARNING
    languages: [python]
    pattern-either:
      - pattern: hashlib.md5(...)
      - pattern: hashlib.sha1(...)
    metadata:
      category: security
      cwe: "CWE-327"
```

**Remaining 6 rules (table):**

| id | languages | severity | intent |
|---|---|---|---|
| `javascript-sql-injection-string-concat` | js, ts | ERROR | flags `db.query`/`connection.execute` calls built from `+`-concatenated or template-literal strings containing a variable |
| `generic-hardcoded-secret-assignment` | python, js, ts | ERROR | flags assignment of a string literal ≥8 chars to an identifier matching `password\|secret\|api[_-]?key\|token` (case-insensitive) |
| `aws-access-key-id-literal` | python, js, ts | ERROR | regex pattern for the AWS access key ID literal shape `AKIA[0-9A-Z]{16}` found in source |
| `python-dynamic-eval-exec` | python | ERROR | flags `eval(...)` / `exec(...)` where the argument is not a string literal (i.e., built from a variable) |
| `javascript-dynamic-eval` | js, ts | ERROR | flags `eval(...)`, `new Function(...)`, or `child_process.exec(...)` with a non-literal argument |
| `javascript-weak-hash-md5-sha1` | js, ts | WARNING | flags `crypto.createHash('md5')` / `crypto.createHash('sha1')` |

**Build-time validation:** the worker Dockerfile runs `semgrep --validate --config /opt/semgrep-rules` as a build step; the build fails if any rule YAML is invalid, guaranteeing the baked ruleset is loadable before the image is published.

### 7. `worker/scanner_worker/normalizer.py` — Normalizer

Pure function, no I/O:

```python
from dataclasses import dataclass
from pathlib import PurePosixPath

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

@dataclass(frozen=True)
class Finding:
    tool: str          # "semgrep" | "trivy"
    severity: str       # one of SEVERITY_RANK keys
    file: str            # posix-relative path, no leading "./" or ".."
    line: int | None
    rule: str
    message: str

def normalize(semgrep_raw: dict, trivy_raw: dict, clone_dir_prefix: str) -> tuple[list[Finding], bool]:
    """Returns (findings, truncated). Pure: no filesystem/network/clock access.
    clone_dir_prefix is a string prefix to strip, compared with PurePosixPath logic only."""
    raw_findings = []
    raw_findings += _from_semgrep(semgrep_raw, clone_dir_prefix)
    raw_findings += _from_trivy(trivy_raw, clone_dir_prefix)
    deduped = _dedupe(raw_findings)                 # key: (tool, file, line, rule), keep first
    ordered = sorted(deduped, key=_sort_key)
    truncated = len(ordered) > 1000
    return ordered[:1000], truncated

def _sort_key(f: Finding):
    return (SEVERITY_RANK[f.severity], f.file, (f.line is None, f.line or 0), f.tool, f.rule)
```

**Semgrep mapping:**

| Semgrep field | Finding field | Rule |
|---|---|---|
| `results[].check_id` | `rule` | verbatim |
| `results[].path` | `file` | relativized against `clone_dir_prefix`; dropped if absolute-and-outside or contains `..` segment |
| `results[].start.line` | `line` | null if missing or < 1 |
| `results[].extra.severity` | `severity` | `ERROR`→`high`, `WARNING`→`medium`, `INFO`→`low`, else→`info` |
| `results[].extra.message` | `message` | control chars stripped, truncated to 500 |

**Trivy mapping:**

| Trivy source | Finding field | Rule |
|---|---|---|
| `Results[].Target` | `file` (base) | combined with per-item path info when present; relativized/validated same as Semgrep |
| `Results[].Vulnerabilities[].VulnerabilityID` | `rule` | verbatim |
| `Results[].Vulnerabilities[].Severity` | `severity` | `CRITICAL`→`critical`, `HIGH`→`high`, `MEDIUM`→`medium`, `LOW`→`low`, `UNKNOWN`/other→`info` |
| `Results[].Vulnerabilities[]` | `line` | always `null` (vulnerabilities have no line) |
| `Results[].Vulnerabilities[].{PkgName,InstalledVersion,FixedVersion}` | `message` | `"{PkgName}: installed {InstalledVersion}"` + `", fixed in {FixedVersion}"` if present |
| `Results[].Secrets[].RuleID` | `rule` | verbatim |
| `Results[].Secrets[].StartLine` | `line` | as given, null if < 1 |
| `Results[].Secrets[].Severity` | `severity` | same table as vulnerabilities |
| `Results[].Secrets[].Title` (never `.Match`/`.Code`) | `message` | title text only; `Match`/`Code` fields are never read, guaranteeing no secret value leaks into a Finding |
| `Results[].Misconfigurations[].ID` | `rule` | verbatim |
| `Results[].Misconfigurations[].CauseMetadata.StartLine` | `line` | null if absent/< 1 |
| `Results[].Misconfigurations[].Severity` | `severity` | same table |
| `Results[].Misconfigurations[].Message` | `message` | as given, truncated |

**Path safety:** relativization is pure string/`PurePosixPath` manipulation against the `clone_dir_prefix` argument — no `os.path.realpath`/filesystem access. A path is dropped (finding skipped) if, after stripping the prefix, it is still absolute, or any path segment equals `..`.

**Malformed result handling:** each raw result list item is processed in a `try/except (KeyError, TypeError)`; a failure skips only that item and continues, consistent with Req 7.15.

**Secret redaction:** enforced structurally — the Trivy-secrets branch of the mapping code has no reference to `Match` or `Code` anywhere in its field list, so redaction is a property of what fields are read, not a post-hoc scrub.

**1000-cap + truncation + summary:** `normalize()` returns the truncation flag; `runner.py` separately computes `findings_summary` (a dict of all five severities, zero-filled) from the **full pre-truncation list** before slicing, per Req 7.14.

### 8. Failure classification (`worker/scanner_worker/errors.py`)

| Error Code | Trigger | Message |
|---|---|---|
| `invalid_url` | repo_url fails worker-side re-validation | "Invalid repository URL" |
| `repo_not_found` | git: "repository not found", or ambiguous 404-style failure | "Repository not found or is private" |
| `repo_private` | git: auth-required patterns | "Repository is private or requires authentication" |
| `clone_timeout` | clone exceeds 120s | "Clone exceeded the time limit" |
| `repo_too_large` | size/file cap exceeded | "Repository exceeds the size or file limit" |
| `scan_timeout` | Semgrep or Trivy exceeds 300s | "Scan exceeded the time limit" |
| `scan_error` | non-zero exit, unparseable JSON, or output-size cap hit | "Scan failed" |
| `internal_error` | any unclassified exception | "Internal error" |

Stored format: `f"{code}: {message}"`, hard-truncated to 200 chars. `errors.py` exposes `sanitize(text: str) -> str` used wherever a tool-derived string might end up in a message: strips any substring matching `/work/\S*`, `/opt/\S*`, `redis://\S*`, and collapses to the generic message table above rather than ever interpolating raw tool stderr/stdout into the stored field — the table messages are fixed strings, not templates, so no sanitization gap is possible for the stored `error` field itself (sanitize() exists for defense in depth in case a future code path interpolates detail).

### 9. `worker/Dockerfile` and Compose

**Multi-stage Dockerfile** (Trivy is taken from the official image pinned to release 0.77.0, the current stable release on 2026-12-02, via a multi-stage copy; the digest is the multi-arch index digest of tag `0.77.0` read from Docker Hub on that date):

```dockerfile
# ---- stage: trivy-db ----
FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivydb
RUN trivy fs --download-db-only --cache-dir /opt/trivy-db \
    && test -f /opt/trivy-db/db/trivy.db   # build-time sanity check

# ---- stage: deps ----
FROM python:3.12-slim AS deps
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# ---- final ----
FROM python:3.12-slim
# Runaway-growth guard for the baked Trivy DB (measured: 1782 MB). Not a tmpfs-fit check:
# the DB is used read-only from the image and never copied into /work.
ARG TRIVY_DB_MAX_MB=2500
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=deps /install /usr/local
COPY --from=trivydb /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=trivydb /opt/trivy-db /opt/trivy-db
COPY semgrep-rules /opt/semgrep-rules
# Read-only for the Worker: root-owned, world-readable, not writable by anyone but root
RUN chown -R root:root /opt/trivy-db /opt/semgrep-rules \
    && chmod -R a+rX,go-w /opt/trivy-db /opt/semgrep-rules

# Build-time smoke checks: fail the build on toolchain incompatibility
RUN semgrep --version && trivy --version && git --version
RUN semgrep --validate --config /opt/semgrep-rules
RUN trivy fs --help | grep -q -- '--skip-check-update' \
    && trivy fs --help | grep -q -- '--skip-java-db-update' \
    && trivy fs --help | grep -q -- '--offline-scan'
RUN git -c protocol.allow=never -c protocol.https.allow=always clone -- file:///nonexistent /tmp/x 2>&1 | grep -qi 'not allowed'

# Build-time size check for the baked Trivy DB (plain /bin/sh)
RUN size="$(du -sm /opt/trivy-db | cut -f1)" \
    && echo "trivy-db size: ${size} MB (max ${TRIVY_DB_MAX_MB} MB)" \
    && if [ "$size" -le "$TRIVY_DB_MAX_MB" ]; then \
         echo "trivy-db size check passed"; \
       else \
         echo "ERROR: trivy-db is ${size} MB, over the ${TRIVY_DB_MAX_MB} MB runaway-growth guard" >&2; \
         exit 1; \
       fi

RUN groupadd -g 10001 worker && useradd -u 10001 -g 10001 -M -s /usr/sbin/nologin worker
ENV HOME=/work/home \
    XDG_CACHE_HOME=/work/cache \
    XDG_CONFIG_HOME=/work/config \
    TMPDIR=/work/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
COPY scanner_worker /app/scanner_worker
WORKDIR /app
USER worker
ENTRYPOINT ["python3", "-m", "scanner_worker"]
```

The `python -m scanner_worker` entrypoint runs `scanner_worker/__main__.py`, which calls `main.main()`. Requirements pin `semgrep==1.187.0`, `redis`, `pydantic`, and `pydantic-settings`; test-only packages (`pytest`, `hypothesis`, `fakeredis`, `pyyaml`) go in a separate `requirements-dev.txt` that is not installed in the image.

**Size caps (sanity guards, not a tmpfs-fit check).** The Trivy DB is used read-only from the image layer and is never copied into `/work`, so it does not compete with clones for the 512 MiB tmpfs. A real build measured it at 1782 MB (`worker/trivy_db_sizes.txt`: `trivy.db` 1782 MB, `metadata.json` 153 bytes, no java-db, checks bundle, or fanal). Two defaults guard against runaway growth, and the build task records and reports the actual values for both:

| Guard | Default | Where checked |
|---|---|---|
| `TRIVY_DB_MAX_MB` | 2500 | Dockerfile `du -sm /opt/trivy-db` step, fails the build with a clear message |
| Image size | at most 3500 MB uncompressed | after the build, from `docker image inspect --format '{{.Size}}'` (bytes), recorded in `worker/IMAGE_CHECKS.md` |

The image is expected to be about 2.5 to 3 GB uncompressed, and the build downloads about 1.8 GB for the DB. Docker Hub rate limits are not expected to matter.

**Memory note.** The DB is memory-mapped and read from the image layer, not from tmpfs. Its pages count toward the container's cgroup memory as page cache, which is reclaimable under pressure. The 2048 MiB `mem_limit` and the 512 MiB `/work` tmpfs are unchanged.

**docker-compose.yml additions (full diff intent):**

```yaml
services:
  api:
    build: ./backend
    ports:
      - "${API_PORT:-8000}:8000"
    env_file:
      - .env
    networks:
      - egress      # keeps the published port reachable; default/bridge-equivalent
      - internal    # to reach redis
    depends_on:
      redis:
        condition: service_healthy

  redis:
    image: redis:7-alpine
    command: redis-server --appendonly yes
    networks:
      - internal     # internal only — no route out, not on egress
    volumes:
      - redis_data:/data
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 5s
      timeout: 3s
      retries: 5

  worker:
    build: ./worker
    read_only: true
    tmpfs:
      - /work:size=512m,uid=10001,gid=10001,mode=0700
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 2048m
    cpus: 1.0
    pids_limit: 256
    environment:
      REDIS_URL: ${REDIS_URL}
    networks:
      - internal    # redis
      - egress      # outbound https to github.com
    depends_on:
      redis:
        condition: service_healthy
    restart: unless-stopped
    stop_grace_period: 150s

networks:
  internal:
    internal: true
  egress: {}

volumes:
  redis_data:
```

Notes:
- `environment: REDIS_URL: ${REDIS_URL}` is **Compose variable interpolation from the shell/`.env` file Compose itself auto-loads** (Compose reads a `.env` file in the project directory for interpolation purposes by default), not the `env_file:` directive — this satisfies "no `env_file`" while still sourcing the value from the project's `.env`, and matches Req 11.7.
- `stop_grace_period: 150s` exceeds the worst-case single-job processing time (clone 120s + 2×300s scan, though sequential-tool-fail-fast means usually much less) is intentionally generous but still bounded; `docker compose stop` sends SIGTERM then SIGKILL after this grace period, giving the shutdown-polling subprocess wrappers (section 3) room to cut a long-running scan short and still clean up — 150s is chosen because normal shutdown during idle BLPOP exits within the 5s poll tick, and shutdown during a job is expected to complete within a few seconds of the next subprocess poll tick, not the full grace period; the grace period is a safety ceiling, not the expected exit latency.
- `pids_limit`, `mem_limit`, `cpus` are plain Compose top-level service keys honored by `docker compose up` directly (no `deploy:` / Swarm-only block required); `deploy.resources.limits` is ignored by `docker compose up` outside Swarm mode, which is why this design uses the non-`deploy` keys.
- Build-worker-specific `.dockerignore` (`worker/.dockerignore`): excludes `tests/`, `.hypothesis`, `__pycache__`, `*.pyc`, `.pytest_cache`, `.git`, `*.md` — mirrors Stage 1's rationale, scoped to `worker/`.

**Stage 1 compose test impact (`backend/tests/test_compose_config.py`):** every existing assertion keys off `compose["services"]["api"]` or `compose["services"]["redis"]` and does not enumerate the full service list, so adding `worker` does not break any existing assertion. **One required change:** `test_redis_not_published_to_host` already asserts no `ports` key on redis (still true) — no change needed there. Adding `networks:` to `api` and `redis` is new structure the existing tests do not inspect, so no existing assertion needs editing. A **new** test file `worker/tests/test_compose_worker_config.py` (or an addition to a copied/extended compose test module, kept inside `worker/tests` per the "worker build context should not need backend" principle, but reading the repo-root `docker-compose.yml` by relative path from the repo root — this is a test-time read, not a build-context dependency, so it is fine to keep outside the worker image) asserts the Requirement 11/12 properties.

### 10. Logging (`worker/scanner_worker/logging_setup.py`)

JSON-lines formatter, one object per line to stdout:

```python
import json, logging, sys, time

class JsonFormatter(logging.Formatter):
    def format(self, record):
        payload = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)),
            "level": record.levelname,
            "message": record.getMessage(),
        }
        if hasattr(record, "job_id"):
            payload["job_id"] = record.job_id
        if hasattr(record, "prev_status"):
            payload["prev_status"] = record.prev_status
            payload["new_status"] = record.new_status
            payload["error_code"] = getattr(record, "error_code", None)
        return json.dumps(payload)
```

Status-change log call site (used by `claim_job`/`finish_job`/recovery callers): `logger.info("status changed", extra={"job_id": job_id, "prev_status": prev, "new_status": new, "error_code": code})`. No `repo_url` is logged verbatim in status-change entries beyond what's already validated-safe; no stack traces or tool stdout/stderr are logged with `job_id` at any level above WARNING unless explicitly sanitized by `errors.sanitize`.

### 11. API changes (`backend/app/models.py`, `backend/app/main.py`)

The API keeps two distinct models. `JobRecord` is the stored shape and includes `attempts`. `JobStatusResponse` is the public response model of `GET /jobs/{job_id}` and has no `attempts`. No part of the API returns `JobRecord` directly.

```python
class Finding(BaseModel):
    tool: str
    severity: str
    file: str
    line: int | None
    rule: str
    message: str

class JobRecord(BaseModel):
    """Stored in Redis. Includes `attempts`. Never returned directly by an endpoint."""
    job_id: str
    repo_url: str
    status: str
    created_at: str
    error: str | None = None
    findings: list[Finding] = []
    findings_truncated: bool = False
    findings_summary: dict[str, int] = {
        "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
    }
    started_at: str | None = None
    finished_at: str | None = None
    attempts: int = 0

class JobStatusResponse(BaseModel):
    """Public response model of GET /jobs/{job_id}. No `attempts` (Req 10.6)."""
    job_id: str
    repo_url: str
    status: str
    created_at: str
    error: str | None
    findings: list[Finding]
    findings_truncated: bool
    findings_summary: dict[str, int]
    started_at: str | None
    finished_at: str | None

    @classmethod
    def from_record(cls, record: JobRecord) -> "JobStatusResponse":
        return cls(**record.model_dump(exclude={"attempts"}))

@app.get(
    "/jobs/{job_id}",
    response_model=JobStatusResponse,      # the public model, not JobRecord
    responses={404: {...}, 422: {...}, 503: {...}},   # unchanged from Stage 1
)
async def get_job_status(job_id: str) -> JobStatusResponse:
    record = await repo.get_job(job_id)    # returns JobRecord; 404/422/503 handling unchanged
    return JobStatusResponse.from_record(record)
```

The separate `JobStatusResponse` model is used instead of `response_model_exclude={"attempts"}`, so the public contract is a named model that a test can pin, and adding a field to `JobRecord` never leaks it by default. `POST /jobs` constructs `JobRecord` with the new fields at their defaults (`error` null, `findings` empty, `findings_truncated` false, `attempts` 0, `started_at` and `finished_at` null), so existing call sites that pass only `job_id`, `repo_url`, `status`, and `created_at` keep working. Stage 1 records already in Redis load through `JobRecord.model_validate_json(raw)`, which fills the missing keys from the field defaults, satisfying Req 3.2 and 10.2 with no migration step; the status response for such a record therefore has `error` null, `findings` empty, `findings_truncated` false, an all-zero `findings_summary`, and null `started_at` and `finished_at`. The Stage 1 response codes (200, 404, 422, 503) are unchanged. `backend/Dockerfile` is unchanged.
**Stage 1 tests needing updates:** `test_app_p3.py`, `test_app_p4.py`, `test_app_p5.py`, `test_app_p6.py` (any that assert the exact response body of `GET /jobs/{job_id}`, which is now `JobStatusResponse` with the six new fields and still without `attempts`) and `test_models_p1.py`, `test_models_p2.py` (any that construct/validate `JobRecord` with only the four Stage 1 fields and assert the model's field set) — per the Impact Note already present in `requirements.md`. `test_compose_config.py` does not require changes (see Section 9 above). A new `backend/tests/test_schema_fields.py` is added (see "Shared Job Record contract").

### 12. `worker/scanner_worker/runner.py` — per-job orchestration and cleanup

Cleanup runs in a `finally` that sits before the final status write, so the Clone Directory is gone before the job is reported as done (Req 8.5):

```python
def process_one_job(r, job_id):
    claimed = claim_job(r, job_id)           # None -> skipped, no Clone Directory created (Req 2.4)
    if claimed is None:
        return
    clone_dir = None
    try:
        clone_dir = make_clone_dir()          # mkdtemp under /work, mode 0700
        update = run_pipeline(claimed, clone_dir)   # clone, sanitize, scan, normalize -> completed update
    except ClassifiedErrorException as e:
        update = failed_update(e.code, e.message)
    except Exception:
        logger.exception("unexpected error", extra={"job_id": job_id})
        update = failed_update("internal_error", "Internal error")
    finally:
        if clone_dir is not None:
            remove_clone_dir(clone_dir, job_id)
    finish_job(r, job_id, claimed["attempts"], claimed["started_at"], update)

def remove_clone_dir(path: str, job_id: str) -> bool:
    try:
        shutil.rmtree(path)
        return True
    except OSError:
        logger.error("clone directory deletion failed", extra={"job_id": job_id})
        try:
            os.rename(path, path + ".purge")   # mark for the startup purge (Req 8.3)
        except OSError:
            pass                                # the startup purge removes every clone dir anyway
        return False
```

The `.purge` suffix is the mark: the startup purge deletes every entry under `/work` (nothing is exempt), so a marked or unmarked leftover is removed at the next start, and the suffix makes leftovers identifiable in logs and tests.
---

## Data Models

### Job Record (extended, stored in Redis at `job:{job_id}`)

| Field | Type | Stage | Description |
|---|---|---|---|
| `job_id` | string | 1 | UUID v4 |
| `repo_url` | string | 1 | Validated GitHub URL |
| `status` | string | 1 | `"queued"` \| `"running"` \| `"completed"` \| `"failed"` |
| `created_at` | string | 1 | ISO 8601 UTC |
| `error` | string or null | 2 | `"<error_code>: <message>"`, ≤200 chars, or null |
| `findings` | list[Finding] | 2 | ≤1000 entries, see Normalizer |
| `findings_truncated` | boolean | 2 | true if the pre-cap list exceeded 1000 |
| `findings_summary` | object | 2 | counts per Severity (`critical`, `high`, `medium`, `low`, `info`), always all five keys |
| `started_at` | string or null | 2 | ISO 8601 UTC, set when claimed |
| `finished_at` | string or null | 2 | ISO 8601 UTC, set on completed/failed |
| `attempts` | integer | 2 | claim count; stored but excluded from the API response |

Backwards compatibility: a Stage 1 record read by the Worker or API that lacks the Stage 2 fields is treated as `error=null`, `findings=[]`, `findings_truncated=false`, `findings_summary={all zero}`, `started_at=null`, `finished_at=null`, `attempts=0`, via Pydantic field defaults on both the worker's `JobRecord` and the API's `JobRecord` — no migration step runs against existing Redis data.

### Finding (normalized, shared shape between worker and API)

| Field | Type | Constraint |
|---|---|---|
| `tool` | string | `"semgrep"` \| `"trivy"` |
| `severity` | string | `"critical"` \| `"high"` \| `"medium"` \| `"low"` \| `"info"` |
| `file` | string | posix-relative path, no `..` segment, never absolute |
| `line` | integer or null | ≥ 1, or null |
| `rule` | string | Semgrep `check_id`, or Trivy `VulnerabilityID`/`ID`/`RuleID` |
| `message` | string | ≤500 chars, control characters stripped |

This shape is defined independently in `worker/scanner_worker/models.py` (`Finding`) and `backend/app/models.py` (`Finding`); see "Shared Job Record contract" above for why it is duplicated rather than imported, and the two hard-coded field-name tests (one per side, neither importing the other package) that pin both definitions.

### Worker-internal values (not persisted)

| Value | Type | Purpose |
|---|---|---|
| `ClassifiedError` | `(code: str, message: str)` | Return value of clone/scan failure paths, converted into the stored `error` string |
| Clone Directory | filesystem path under `/work` | Ephemeral per-job scratch directory, 0700, unpredictable name, always deleted |

---

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Normalizer JSON round-trip

*For any* list of Findings produced by `normalize()`, serializing the list to JSON and parsing it back SHALL produce an equal list.

**Validates: Requirements 7.17**

### Property 2: Normalizer ordering is idempotent

*For any* raw Semgrep and Trivy input, applying `normalize()` to its own re-serialized output (feeding the already-ordered, deduped list back through the same sort/dedupe) SHALL yield the same ordering and the same set of Findings.

**Validates: Requirements 7.18**

### Property 3: Severity mapping totality

*For all* raw Semgrep `extra.severity` values and all raw Trivy `Severity` values (including missing, empty, or unrecognized strings), the Normalizer SHALL map each to exactly one of `critical`, `high`, `medium`, `low`, `info`, never raising and never producing any other value.

**Validates: Requirements 7.3, 7.4**

### Property 4: Path safety — no traversal, no absolute leakage

*For any* raw result whose path, after stripping the Clone Directory prefix, is still absolute or contains a `..` segment, the Normalizer SHALL drop that Finding and SHALL NOT emit a `file` value containing `..` or an absolute path for any retained Finding.

**Validates: Requirements 7.5, 7.6**

### Property 5: Line number validity

*For any* raw result, the Normalizer SHALL emit `line` as either `null` or an integer greater than or equal to 1, never a value less than 1.

**Validates: Requirements 7.7**

### Property 6: Message bound and sanitization

*For any* raw result message of any length or character content, the Normalizer SHALL emit `message` with all control characters removed and a length of at most 500 characters.

**Validates: Requirements 7.9**

### Property 7: De-duplication

*For any* list of raw results containing two or more entries with identical `tool`, `file`, `line`, and `rule`, the Normalizer's output SHALL contain exactly one Finding for that key, and it SHALL be derived from the first such entry in input order.

**Validates: Requirements 7.11**

### Property 8: Deterministic ordering

*For any* fixed set of raw Semgrep and Trivy results, calling `normalize()` twice on the same input SHALL produce byte-identical output ordering.

**Validates: Requirements 7.12**

### Property 9: 1000-Finding cap with accurate truncation flag

*For any* raw input that produces more than 1000 post-dedupe Findings, the Normalizer SHALL return exactly the first 1000 in sorted order and SHALL report `truncated=True`; for any input producing 1000 or fewer, SHALL report `truncated=False` and return all of them.

**Validates: Requirements 7.13, 7.14**

### Property 10: Malformed result skipping does not abort the batch

*For any* raw result list where some entries are missing required keys or have wrong types, the Normalizer SHALL skip only those entries and SHALL still return Findings derived from all well-formed entries.

**Validates: Requirements 7.15**

### Property 11: No secret value leakage

*For any* raw Trivy `Secrets[]` entry containing a `Match` or `Code` field with a non-empty value, the resulting Finding's `message` field SHALL NOT contain that value as a substring.

**Validates: Requirements 7.16**

### Property 12: Exactly one claimant under concurrent claim

*For any* Job Record with `status=queued`, when two or more concurrent `claim_job` calls race on the same `job_id`, exactly one call SHALL return a record with `status=running` and an incremented `attempts`, and all others SHALL return `None`.

**Validates: Requirements 3.4**

### Property 13: TTL is preserved across updates and never resurrected

*For any* existing Job Record key with a positive TTL, intermediate updates via `claim_job`/`finish_job` SHALL preserve that TTL (not reset it to −1/persist, not shorten it below its remaining value at write time other than by the passage of time), and if the key has already expired or been deleted, SHALL NOT recreate it.

**Validates: Requirements 3.7, 3.8**

### Property 14: Recovery Sweep respects the attempt bound and never overwrites a finished job

*For any* Job Record with `status=running` and a `started_at` older than the Stuck Job Timeout, the Recovery Sweep SHALL re-queue it (status back to `queued`, `started_at` cleared) when `attempts < 2`, and SHALL fail it when `attempts >= 2`; for any Job Record whose status has already reached `completed` or `failed` by the time the sweep examines it, the sweep SHALL make no change to that record.

**Validates: Requirements 9.4, 9.5, 9.6**

### Property 15: Git invariants hold for every clone attempt

*For any* validated repository URL passed to `run_clone`, the constructed argv SHALL always include `--depth 1`, a literal `--` separator immediately before the URL, and the `core.hooksPath=/dev/null` config, and the URL SHALL have already passed worker-side re-validation before any `git` subprocess is started.

**Validates: Requirements 4.1, 4.4, 4.5, 4.7**

### Property 16: Cleanup always runs

*For any* Job processing outcome (success, failure, timeout, or unexpected exception), the Clone Directory created for that Job SHALL be deleted by the time `process_one_job` returns, and *for any* deletion failure the directory SHALL be marked (renamed with the `.purge` suffix) so the startup purge removes it. This is validated by the required `test_cleanup.py` (four parametrized outcome cases plus the deletion-failure case, with mocked subprocesses), not by review or the integration test alone. The outcome set is small and enumerable, so it is a parametrized example test, not a Hypothesis test. Shutdown mid-job takes the same `finally` path as a timeout.

**Validates: Requirements 8.1, 8.2, 8.3, 8.5**
---

## Error Handling

Covered in full in "Failure classification" (Components section 8) and the git stderr table (section 4). Summary of propagation path: every failure path in `clone.py` and `scanners.py` returns a `ClassifiedError(code, message)` value (never raises past the module boundary for expected failure modes); `runner.py` catches any *unexpected* exception at the top level of `process_one_job` and converts it to `internal_error`, logging the full exception with `job_id` via `logger.exception(..., extra={"job_id": job_id})` (log only, never stored in the Job Record). All stored `error` strings are capped at 200 characters and pass through the fixed-message table, so they cannot contain paths, environment values, or connection strings by construction.

---

## Testing Strategy

### Required tests (Requirement 14 plus the cleanup test, see Notes on requirements.md)

| Area | Type | Library | Notes |
|---|---|---|---|
| Normalizer | unit + property | `hypothesis` (≥100 examples/test) | Properties 1–11 above; generators produce random Semgrep/Trivy-shaped dicts including malformed/missing-key variants, random paths (with and without `..`/absolute), random severities including garbage strings, random message strings with control characters |
| Clone argv/env | unit, mocked subprocess | `unittest.mock.patch("subprocess.Popen")` | Asserts the exact argv list and the exact env dict from `clone_argv`/`CLONE_ENV` (`HOME`, `XDG_CACHE_HOME`, `XDG_CONFIG_HOME`, `TMPDIR=/work/tmp`, `PATH`, and the four `GIT_*` variables, and nothing else); asserts `start_new_session=True`; asserts timeout value passed to `communicate` |
| Scanners argv/env | unit, mocked subprocess | same | Asserts `semgrep_argv()`/`trivy_argv()` exact flags (including Semgrep `--timeout 10` and the 300 s process-group timeout passed to the runner) and the env allow-lists, each containing `TMPDIR=/work/tmp` |
| Queue + jobstore + CAS + recovery | unit/integration-in-process | `fakeredis` (sync client, **no Lua extra needed** — WATCH/MULTI only) | Covers malformed queue entries, expired/missing job skip, the atomic queued→running CAS with two concurrent claimants (spawn two threads/calls against one `fakeredis` instance), TTL preservation (`fakeredis` supports TTL simulation), no resurrection of expired keys, Recovery Sweep requeue and fail paths, and the "lost pop" requeue decision from Section 2 (a `queued` job older than 300 s is re-pushed, one younger than 300 s is not, and a duplicate pop of an already-claimed job is skipped) |
| Cleanup (REQUIRED) | unit, mocked subprocess | `pytest.mark.parametrize`, `tmp_path` | `test_cleanup.py`: four parametrized cases (success, failure, timeout, unexpected exception) each assert the Clone Directory no longer exists after `process_one_job` returns and that `finish_job` was called after the removal; a fifth test patches `shutil.rmtree` to raise `OSError` and asserts the directory is renamed with the `.purge` suffix, an error is logged with the Job ID, and the startup purge then removes it |
| Schema field names | unit | `pytest` | `worker/tests/test_schema_fields.py` and `backend/tests/test_schema_fields.py` assert hard-coded field-name lists (see "Shared Job Record contract"); neither imports the other package |
| Docker Compose worker config | unit | `pyyaml` | Parses `docker-compose.yml` from repo root by relative path (test-time only); asserts Requirement 11/12 properties: no `env_file` on worker, no socket/host volume mounts, no `ports`, `read_only: true`, `cap_drop: [ALL]`, the tmpfs string's `size`/`uid`/`gid`/`mode`, `mem_limit`/`cpus`/`pids_limit` values, redis attached only to `internal`, worker attached to both `internal` and `egress` |
| End-to-end | `integration`-marked, excluded by default | pytest + real `git`/`semgrep`/`trivy` | Runs against a tiny local fixture repo (a few files with one deliberate Semgrep hit and one deliberate Trivy-detectable issue, served from a local bare git repo over `file://` for the *test* clone target only — **not** representative of the worker's own `https`-only production clone restriction, so this test exercises the scan pipeline, not the clone URL policy) |

### Test configuration

- **Redis client: synchronous `redis` (not `redis.asyncio`).** The worker is a single-threaded blocking loop (`BLPOP` is inherently blocking) with no concurrent request-handling to justify async I/O, unlike the API; using the sync client keeps `jobstore.py`'s WATCH/MULTI retry loops straightforward (`redis.WatchError` handling has well-established sync idioms) and keeps `fakeredis`'s sync client as the direct, zero-extra-dependency test double.
- No `pytest-asyncio` / asyncio mode needed in `worker/tests`.
- Markers: register `integration` in `worker/pytest.ini` (or `pyproject.toml`), `addopts = -m "not integration"` as the default so `pytest` excludes it without extra flags; CI/manual runs opt in with `pytest -m integration`.
- Property tests: `@settings(max_examples=100)` minimum; tag format `Feature: scan-worker, Property {N}: {property_title}` as a comment directly above each test function.
- No real network access anywhere outside the `integration`-marked test.

---

## Security Review

| Steering rule | Design element satisfying it |
|---|---|
| Scanned code never executed outside a sandbox | Worker container itself is the sandbox (non-root, read-only rootfs, resource limits); clone is never built/installed/imported (Section 4); `.git` deleted; symlinks deleted before scan |
| No Docker socket anywhere | No socket mount in `docker-compose.yml` worker service; none referenced anywhere in worker code |
| CPU/memory limits | `mem_limit: 2048m`, `cpus: 1.0`, `pids_limit: 256` on the worker service |
| Redis never published to a host port | Stage 1 already has no `ports` on redis; this design additionally moves redis onto an `internal: true` network with no `egress` attachment |
| Secrets only in `.env`, never committed | Worker reads only `REDIS_URL`, sourced via Compose interpolation from `.env`; no `env_file` on the worker |
| Repo URLs strictly validated | Worker independently re-validates before any git command (Req 4.1/4.2), using the same rules as the API's validator |
| Worker is the only component touching cloned code | API never clones/scans; only the worker's `clone.py`/`scanners.py` touch the Clone Directory |
| Clones shallow, no submodules, hooks disabled, timeout, size cap, symlinks not followed | `--depth 1 --single-branch --no-tags --no-recurse-submodules`, `core.hooksPath=/dev/null`, 120s timeout, 100 MiB/10000-file cap, `followlinks=False` everywhere, symlinks deleted post-clone |
| Clone directories deleted after every job | `finally`-block cleanup in `runner.py` (Property 16, validated by `test_cleanup.py`); startup purge covers crash leftovers |

### Residual risks

- **General outbound HTTPS egress** from the worker (not restricted to `github.com`) is an accepted risk per the requirements' own Assumptions — a compromised git/Semgrep/Trivy binary (not the scanned code, which never executes) could reach arbitrary HTTPS hosts. Mitigated only by the containers' other constraints (no secrets beyond `REDIS_URL`, read-only rootfs, resource limits), not by network policy.
- **Parser bugs in git/Semgrep/Trivy** processing hostile repository content are the primary residual attack surface, since all three tools do parse untrusted bytes. Mitigated by running pinned, upstream-maintained versions, by the 100 MiB/10000-file/5 MB-per-file caps limiting worst-case input size, and by the non-root/read-only/no-socket container constraints limiting blast radius if a parser bug yields code execution.
- **tmpfs memory pressure**: `/work` counts against the 2048 MiB `mem_limit`; a maximal 100 MiB clone plus scanner scratch and output (at most 50 MiB per scanner output file) must stay under the 512 MiB tmpfs and under the memory headroom left for processes. The Trivy DB is not on tmpfs, so it does not take part in this budget.
- **Trivy DB pages count toward cgroup memory (reclaimable)**: reading the 1782 MB DB fills page cache charged to the container's memory cgroup. The kernel can reclaim those pages under pressure, so this should not cause OOM kills by itself, but the observed memory during a scan must be checked (VERIFY AT BUILD, Open Item 2).
- **Trivy DB staleness**: the DB is baked at image build time and never updated at runtime (by design, for offline operation), so vulnerability coverage degrades between image rebuilds. Refresh by rebuilding the image; the DB's `NextUpdate` and `UpdatedAt` values are in `/opt/trivy-db/db/metadata.json`. This is an operational concern, out of this spec's scope.
- **Large image**: the image is about 2.5 to 3 GB uncompressed and the build downloads about 1.8 GB, so builds and pulls are slow. Guarded by the 3500 MB image-size cap.
- **Zip-bomb-like or pathological repositories within the 100 MiB cap** (e.g. a single file that is cheap to clone but expensive to scan, deeply nested archives Trivy might inspect) are bounded by `--max-target-bytes` for Semgrep (5 MB/file) and by Trivy's own per-scanner timeout (300s) plus the overall output-file size cap (50 MiB), but a crafted file just under those limits could still consume significant CPU within its timeout window; the 1.0 CPU limit bounds the blast radius to that single worker process.
- **Regex-based Semgrep rules against adversarial input** (regex DoS) are mitigated by Semgrep's own per-rule/per-file timeout behavior (configurable via `--timeout`, applied per Semgrep's internal rule-matching loop) and the hard 300s wall-clock scan timeout that kills the whole process group regardless.

---

## Open Items (must verify at build time, not assumed correct from this design)

Verified at design time (2026-12-02): Trivy 0.77.0 is the latest stable release on the GitHub releases page and Docker Hub tag `0.77.0` exists; the trivy.dev `trivy filesystem` reference lists all Trivy flags used here, including `--skip-check-update`. Semgrep 1.187.0 supports Python 3.12. Still unverified:

1. **Semgrep flags and exit codes**: re-check `--max-target-bytes`, `--timeout`, `--no-git-ignore`, `--jobs`, and the non-`ci` exit-code behavior in `--json` mode against `semgrep scan --help` of the pinned release (build smoke check).
2. **Trivy read-only DB use (task 1.4, time-boxed to 30 minutes)**: follow the ordered "Trivy DB access strategy" in section 5. Run `trivy fs` as UID 10001 on a read-only root filesystem against a small fixture with `--cache-dir /opt/trivy-db --cache-backend memory` (P). If Trivy cannot open or use the DB read-only, try the symlink fallback F1; if that also fails, stop and ask the user, because F2 (a named volume) adds a second writable mount and needs an amendment of Req 11.4 and the compose test. Record the chosen strategy and the evidence in `worker/IMAGE_CHECKS.md`. In the same task, observe memory while scanning (`docker stats`) to confirm that the reclaimable page cache from the DB does not approach the 2048 MiB limit, and record the actual DB size (measured so far: 1782 MB, cap 2500 MB) and the actual image size (cap 3500 MB uncompressed).
3. **git protocol restriction**: the Dockerfile smoke step checks that `-c protocol.allow=never -c protocol.https.allow=always` rejects a `file://` clone with the git binary of the Debian slim image; the matching positive case (an `https` clone still works) can only be checked with network access and is covered by the integration test.
4. **Trivy misconfiguration scanning without the check bundle**: with `--skip-check-update` Trivy should use its embedded checks; confirm with the integration test that a Dockerfile or Terraform fixture produces misconfiguration results offline.
5. **Trivy and Java projects**: `--skip-java-db-update` is passed but no Java DB is baked into the image. Confirm that Trivy degrades gracefully for Java dependencies without it, or bake the Java DB in and count it in the size budget.
6. **Offline Trivy run from the read-only DB**: confirm in the integration test that a `trivy fs` run with the strategy chosen in Open Item 2 (P: `--cache-dir /opt/trivy-db --cache-backend memory`) makes no network calls and writes nothing into `/opt/trivy-db`.

## Implementation Order

This is ordering guidance only, not a task list (`tasks.md` is a separate document).

1. **Build the worker image first.** The first implementation task builds `worker/Dockerfile` with `worker/requirements.txt`, the baked Semgrep rules in `worker/semgrep-rules/`, the baked Trivy DB (read-only, used in place), the build-time `du -sm` runaway-growth guard (`TRIVY_DB_MAX_MB=2500`), and a post-build image-size check (at most 3500 MB uncompressed). The same task decides the Trivy DB access strategy (P, then F1, then stop and ask before F2) within a 30 minute time box. As part of that task, run `semgrep --version` and `trivy --version` inside the built image (for example `docker run --rm --entrypoint semgrep <image> --version`), and confirm that the build-time smoke checks pass: `semgrep --validate --config /opt/semgrep-rules`, the Trivy flag availability check (`--skip-check-update`, `--skip-java-db-update`, `--offline-scan`), and the git protocol check. This fails fast on toolchain incompatibility (Semgrep on `python:3.12-slim`, Trivy 0.77.0 flags, DB size) before any Python worker code is written.
2. Models (`models.py`) and the normalizer, with the normalizer unit and property tests and `test_schema_fields.py`.
3. Job store (`jobstore.py`: claim, finish, TTL handling) with fakeredis tests.
4. Clone module (`clone.py`) with mocked-subprocess tests.
5. Scanners module (`scanners.py`) with mocked-subprocess tests.
6. Runner, cleanup, queue loop, and recovery sweep (`runner.py`, `queue.py`, `recovery.py`, `main.py`, `__main__.py`), including `test_cleanup.py`.
7. API changes (`JobRecord`, `JobStatusResponse`, route, Stage 1 test updates, `backend/tests/test_schema_fields.py`).
8. Compose changes (`worker` service, networks) and the compose test.

## Notes on requirements.md

requirements.md was updated only for the read-only Trivy DB change (Req 6.3, former 6.11 removed, 8.4, 12.3, glossary, Assumptions). Two items need the user's attention:

- **Requirement 14 lacks the cleanup test.** It was trimmed earlier. Requirement 14 should gain a criterion requiring a test, with mocked subprocesses, that the Clone Directory is removed after success, failure, timeout, and exception, and that a deletion failure marks the directory for the startup purge. This design treats that test as required.
- **Python version wording.** The requirements' Assumptions say the worker uses the newest CPython that the pinned Semgrep supports, and the tech steering says 3.13. This design uses `python:3.12-slim` by user instruction, so both statements are deviated from. The Open Question about the Semgrep release is answered as `semgrep==1.187.0`.
---

## Assumptions carried from requirements.md

All Assumptions listed in `requirements.md`'s "Assumptions and Open Questions" section apply unchanged to this design (sandbox model, network model, one-tool-failure policy, stuck-job approach, clone caps, timeouts, resource limits, severity mapping, findings cap, private-vs-missing-repo indistinguishability, symlink/`.git` handling, secret redaction). This design adds one new explicit decision not present in requirements.md: the "lost pop" Recovery Sweep extension (Section 2, 300-second threshold), flagged above as separable and disable-able.
