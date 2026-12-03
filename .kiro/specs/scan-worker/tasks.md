# Implementation Plan: Scan Worker

## Overview

Build the Stage 2 and Stage 3 Worker: a separate hardened container that consumes Job IDs from the Redis queue, safely shallow-clones the GitHub repository, runs Semgrep and Trivy as read-only static analysis, normalizes the output into one Findings Schema, and stores findings and status on the Job Record. The Stage 1 API is extended to return the new fields. Implementation follows the design's Implementation Order: the worker image is built and smoke-checked first, then models and the normalizer, job store, clone module, scanners module, runner and main loop, backend API changes, compose changes, and the integration test.

Nothing from a scanned repository is ever executed, built, installed, or imported. No Docker socket is used anywhere. The worker's compose environment is `REDIS_URL` only. All tests are required; the integration test is written but excluded from the default run.

Python code for the worker lives in the package `worker/scanner_worker/` (the package name used by the design's Dockerfile and `python -m scanner_worker` entrypoint).

## Tasks

- [x] 1. Build and verify the worker image (before any Python worker code)
  - [x] 1.1 Create worker build inputs
    - Create `worker/requirements.txt` with pinned runtime deps only: `semgrep==1.187.0`, `redis`, `pydantic`, `pydantic-settings`
    - Create `worker/requirements-dev.txt` with `-r requirements.txt` plus `pytest`, `hypothesis`, `fakeredis`, `pyyaml` (not installed in the image)
    - Create `worker/.dockerignore` excluding `tests/`, `.hypothesis`, `__pycache__`, `*.pyc`, `.pytest_cache`, `.git`, `*.md`
    - Create `worker/pytest.ini` registering the `integration` marker with `addopts = -m "not integration"`
    - Create only an empty placeholder `worker/scanner_worker/__init__.py` so the Dockerfile `COPY` step works; no other worker Python code is written in this task
    - _Requirements: 11.1, 11.12, 14.6_

  - [x] 1.2 Create the Semgrep Ruleset in `worker/semgrep-rules/`
    - Write 8 rule files from the design: `sql_injection_python.yml`, `sql_injection_js.yml`, `hardcoded_secret_generic.yml`, `hardcoded_secret_aws_key.yml`, `dynamic_eval_python.yml`, `dynamic_eval_js.yml`, `weak_hash_python.yml`, `weak_hash_js.yml`
    - Cover exactly SQL injection, hardcoded secrets, dynamic code evaluation, and weak hashing (MD5, SHA1); include Python and JS/TS rules; each rule has a unique `id`, a `severity`, `languages`, and `message`
    - _Requirements: 6.2, 6.11, 6.12_

  - [x] 1.3 Create `worker/Dockerfile`
    - Multi-stage build per the design: stage `trivydb` from `aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36` running `trivy fs --download-db-only --cache-dir /opt/trivy-db`; stage `deps` on `python:3.12-slim`; final `python:3.12-slim` with git and ca-certificates
    - Copy the Trivy binary, `/opt/trivy-db`, and `semgrep-rules` to `/opt/semgrep-rules`
    - Add build-time checks: `semgrep --version`, `trivy --version`, `git --version`, `semgrep --validate --config /opt/semgrep-rules`, a grep on `trivy fs --help` for `--skip-check-update`, `--skip-java-db-update`, `--offline-scan`, the git protocol restriction check (`file://` clone rejected with `protocol.allow=never` and `protocol.https.allow=always`), and the `du -sm /opt/trivy-db` runaway-growth guard `TRIVY_DB_MAX_MB=2500` (fail the build when over the guard; this is a sanity cap, not a tmpfs-fit check, because the DB is used read-only from the image and never copied into `/work`)
    - Make `/opt/trivy-db` and `/opt/semgrep-rules` read-only for the Worker: `chown -R root:root` and `chmod -R a+rX,go-w`
    - Create user and group with UID and GID 10001, set `HOME`, `XDG_CACHE_HOME`, `XDG_CONFIG_HOME`, `TMPDIR` under `/work`, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1`, `USER worker`, `ENTRYPOINT ["python3", "-m", "scanner_worker"]`
    - `backend/Dockerfile` is not changed
    - Superseded in part by task 1.4 Part 0 (Dockerfile update): this task was completed with the earlier `TRIVY_DB_BUDGET_MB=362` check, which Part 0 replaces with the guard above
    - _Requirements: 6.3, 6.11, 11.1, 11.2, 11.12, 12.3_

  - [x] 1.4 Build the image and record real check results
    - Keep every individual tool call short (earlier long calls dropped with network errors); run long work in the background and poll
    - **Part 0, Dockerfile update:** if not already done, update `worker/Dockerfile` to the current design: replace the `TRIVY_DB_BUDGET_MB=362` check with the `TRIVY_DB_MAX_MB=2500` runaway-growth guard, make `/opt/trivy-db` and `/opt/semgrep-rules` root-owned and read-only for the Worker (`chown -R root:root`, `chmod -R a+rX,go-w`), and remove any startup-copy assumption (no DB copy into `/work`). Record what changed in `worker/IMAGE_CHECKS.md`
    - **Part A, build:** run `docker info`. If the Docker daemon is not running, STOP this task and report that to the user; do not skip, mock, or invent results, and do not continue to task 2. Then start the build in the BACKGROUND with output to a log, using `cmd /c "docker build --progress=plain -t scanner-worker:dev worker > worker_build.log 2>&1"` (not PowerShell `*>` redirects), and poll the log with short calls until it finishes
    - **Part B, smoke checks:** run each check as its own command and write each result to its OWN text file under `worker/image_checks/`: `01_semgrep_version.txt`, `02_trivy_version.txt`, `03_git_version.txt`, `04_semgrep_validate.txt`, `05_trivy_flags.txt` (`--skip-check-update`, `--skip-java-db-update`, `--offline-scan`, `--cache-backend`), `06_semgrep_flags.txt` (`--max-target-bytes`, `--timeout`, `--no-git-ignore`, `--jobs`, from `semgrep scan --help`), `07_git_protocol.txt`, `08_trivy_db_size.txt` (measured MB against the 2500 MB guard), `09_python_version.txt` (expect 3.12), `10_image_size.txt`. Run tools through `docker run --rm --entrypoint <tool> scanner-worker:dev ...`. Summarize pass or fail per check in `worker/IMAGE_CHECKS.md`. Files in `worker/image_checks/` are plain text only and must contain no secrets
    - **Part C, Trivy DB access strategy (time box: 30 minutes total):** run containers with `--user 10001 --read-only --tmpfs /work:size=512m,uid=10001,gid=10001,mode=0700 --network none`, with no Docker socket and no host mounts. Create a throwaway fixture directory inside `/work` (a `requirements.txt` with a known-vulnerable pin, a clearly fake secret, and a Dockerfile with a misconfiguration); never execute fixture code
      - Strategy P: run `trivy fs --cache-dir /opt/trivy-db --cache-backend memory --skip-db-update --skip-java-db-update --skip-check-update --offline-scan --scanners vuln,secret,misconfig --format json --quiet --disable-telemetry --skip-version-check --no-progress` on the fixture. Capture the exit code, the JSON output, and any network attempt or warning. Save key-shape notes the normalizer needs: the field names for vulnerabilities, secrets, and misconfigurations, and where line numbers appear
      - Also run Semgrep offline on the fixture (`--config /opt/semgrep-rules --metrics=off --disable-version-check --json`) and record the result key names and the `check_id` prefix behavior
      - While scanning, observe peak memory with `docker stats --no-stream` and record it
      - If P fails after the time box, try F1: a symlink `/work/trivy-cache/db` to `/opt/trivy-db/db` (no copy) and record the evidence. If F1 also fails, STOP and ask the user about F2 (a named volume; needs an amendment of Req 11.4 and the compose test). Do not implement F2 on your own
      - Record the winning strategy and the evidence in `worker/IMAGE_CHECKS.md`. If F1 wins, report it (the orchestrator updates the specs); do not edit the design or tasks yourself
    - **Part D, final size:** report the final image size with `docker image inspect scanner-worker:dev --format '{{.Size}}'` (convert to MB) and `docker images`, compare with the 3500 MB uncompressed cap, and record it in `worker/IMAGE_CHECKS.md`. Remove temporary containers; keep the image `scanner-worker:dev`
    - If any check fails (for example the DB is over the guard, the image is over the cap, or a flag does not exist), stop and report the failure and the design Open Item it relates to; do not edit the checks to make them pass
    - _Requirements: 6.2, 6.3, 6.11, 6.12, 11.1, 12.3_

- [x] 2. Implement worker foundations, models, and the Normalizer
  - [x] 2.1 Create worker foundation modules
    - Create `worker/scanner_worker/config.py` with `Settings` (`redis_url` only, `env_file=None`) and the constants from the design (paths, timeouts, caps, `MAX_ATTEMPTS`, `STUCK_JOB_TIMEOUT_SECONDS`, `QUEUED_LOST_THRESHOLD_SECONDS`)
    - Create `worker/scanner_worker/errors.py` with the eight Error Codes, the fixed message table, `ClassifiedError` and `ClassifiedErrorException`, a formatter producing `"<code>: <message>"` capped at 200 characters, and `sanitize()`
    - Create `worker/scanner_worker/logging_setup.py` with the JSON-lines formatter (`timestamp`, `level`, `message`, optional `job_id`, `prev_status`, `new_status`, `error_code`)
    - Create `worker/scanner_worker/models.py` with the worker's own `Finding` and `JobRecord` (field order exactly as in the design, Stage 2 defaults)
    - _Requirements: 3.1, 3.2, 5.1, 5.2, 5.9, 5.10, 11.14, 13.1, 13.2_

  - [x] 2.2 Write worker schema-field test
    - Create `worker/tests/test_schema_fields.py` asserting the literal field-name lists: `JobRecord` is `["job_id", "repo_url", "status", "created_at", "error", "findings", "findings_truncated", "findings_summary", "started_at", "finished_at", "attempts"]` and `Finding` is `["tool", "severity", "file", "line", "rule", "message"]`
    - The test must not import the backend package
    - _Requirements: 3.1, 7.1_

  - [x] 2.3 Implement `worker/scanner_worker/normalizer.py`
    - Implement the pure `normalize(semgrep_raw, trivy_raw, clone_dir_prefix) -> (findings, truncated)` with the Semgrep and Trivy mappings, path relativization and traversal drop, line handling, message sanitization and 500-character cap, de-duplication, deterministic ordering, the 1000 cap with truncation flag, per-item malformed-result skipping, and structural secret redaction (never read `Match` or `Code`)
    - Add a pure helper that computes the zero-filled five-key `findings_summary` from a full list; the runner will call it before truncation, so `normalize` returns the full pre-truncation summary as well (return a third value or expose a separate function, and document the choice in the docstring)
    - No file, network, clock, or process access
    - _Requirements: 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7, 7.8, 7.9, 7.10, 7.11, 7.12, 7.13, 7.14, 7.15, 7.16_

  - [x] 2.4 Write Normalizer unit tests
    - Create `worker/tests/test_normalizer_unit.py` with concrete examples: every severity mapping for both tools, path relativization, `..` and absolute-outside-prefix drops, null and below-1 lines, 500-character truncation and control-character stripping, Trivy vulnerability message with package, installed and fixed versions (and without a fixed version), de-duplication keeping the first entry, the ordering rule including null line last, exactly 1000 and 1001 findings with the truncation flag, summary computed from the full list, malformed-item skipping, secret redaction, and empty input
    - _Requirements: 7.1, 7.3, 7.4, 7.5, 7.6, 7.7, 7.8, 7.9, 7.10, 7.11, 7.12, 7.13, 7.14, 7.15, 7.16, 14.1_

  - [x] 2.5 Create shared Hypothesis strategies
    - Create `worker/tests/strategies.py` generating random Semgrep-shaped and Trivy-shaped raw dicts (valid, malformed, missing keys, wrong types), paths with and without `..` and absolute prefixes, garbage severity strings, messages with control characters and long text, and secret `Match` and `Code` values
    - _Requirements: 14.1_

  - [x] 2.6 Write property test for JSON round trip
    - Create `worker/tests/test_normalizer_prop_01_roundtrip.py`
    - **Property 1: Normalizer JSON round-trip**
    - Use `@settings(max_examples=100)` (at least) and tag `Feature: scan-worker, Property 1: Normalizer JSON round-trip`
    - **Validates: Requirements 7.17**

  - [x] 2.7 Write property test for ordering idempotence
    - Create `worker/tests/test_normalizer_prop_02_idempotent_order.py`
    - **Property 2: Normalizer ordering is idempotent**
    - Tag `Feature: scan-worker, Property 2: Normalizer ordering is idempotent`
    - **Validates: Requirements 7.18**

  - [x] 2.8 Write property test for severity mapping totality
    - Create `worker/tests/test_normalizer_prop_03_severity.py`
    - **Property 3: Severity mapping totality**
    - Tag `Feature: scan-worker, Property 3: Severity mapping totality`
    - **Validates: Requirements 7.3, 7.4**

  - [x] 2.9 Write property test for path safety
    - Create `worker/tests/test_normalizer_prop_04_paths.py`
    - **Property 4: Path safety, no traversal, no absolute leakage**
    - Tag `Feature: scan-worker, Property 4: Path safety`
    - **Validates: Requirements 7.5, 7.6**

  - [x] 2.10 Write property test for line number validity
    - Create `worker/tests/test_normalizer_prop_05_line.py`
    - **Property 5: Line number validity**
    - Tag `Feature: scan-worker, Property 5: Line number validity`
    - **Validates: Requirements 7.7**

  - [x] 2.11 Write property test for message bound and sanitization
    - Create `worker/tests/test_normalizer_prop_06_message.py`
    - **Property 6: Message bound and sanitization**
    - Tag `Feature: scan-worker, Property 6: Message bound and sanitization`
    - **Validates: Requirements 7.9**

  - [x] 2.12 Write property test for de-duplication
    - Create `worker/tests/test_normalizer_prop_07_dedupe.py`
    - **Property 7: De-duplication**
    - Tag `Feature: scan-worker, Property 7: De-duplication`
    - **Validates: Requirements 7.11**

  - [x] 2.13 Write property test for deterministic ordering
    - Create `worker/tests/test_normalizer_prop_08_determinism.py`
    - **Property 8: Deterministic ordering**
    - Tag `Feature: scan-worker, Property 8: Deterministic ordering`
    - **Validates: Requirements 7.12**

  - [x] 2.14 Write property test for the 1000-finding cap
    - Create `worker/tests/test_normalizer_prop_09_cap.py`
    - **Property 9: 1000-Finding cap with accurate truncation flag**
    - Tag `Feature: scan-worker, Property 9: 1000-Finding cap`
    - **Validates: Requirements 7.13, 7.14**

  - [x] 2.15 Write property test for malformed-result skipping
    - Create `worker/tests/test_normalizer_prop_10_malformed.py`
    - **Property 10: Malformed result skipping does not abort the batch**
    - Tag `Feature: scan-worker, Property 10: Malformed result skipping`
    - **Validates: Requirements 7.15**

  - [x] 2.16 Write property test for secret non-leakage
    - Create `worker/tests/test_normalizer_prop_11_secrets.py`
    - **Property 11: No secret value leakage**
    - Tag `Feature: scan-worker, Property 11: No secret value leakage`
    - **Validates: Requirements 7.16**

- [ ] 3. Implement the job store and Recovery Sweep
  - [x] 3.1 Implement `worker/scanner_worker/jobstore.py`
    - Implement `claim_job` and `finish_job` with the synchronous `redis` client and WATCH/MULTI retry loops (no Lua), `SET ... KEEPTTL` for intermediate writes, `XX` so expired keys are never recreated, and `EXPIRE 86400` only on the terminal write
    - `finish_job` only writes when `attempts`, `started_at`, and `status == "running"` still match the claim
    - Treat missing Stage 2 fields as defaults when reading a record; log status changes with `job_id`, previous status, new status, and Error Code
    - Define `JOB_KEY_FMT`, `JOBS_QUEUE_KEY`, `JOB_TTL_SECONDS`
    - _Requirements: 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 3.9, 13.2_

  - [x] 3.2 Write job store unit tests with fakeredis
    - Create `worker/tests/test_jobstore_fakeredis.py`: queued to running transition (`started_at` set, `attempts` incremented), skip for missing key, unparseable value left unmodified, skip for non-queued status, Stage 1 record read with defaults, `finish_job` completed and failed writes, TTL refreshed to 24 hours on terminal write, TTL preserved on claim, no key resurrection when the key is deleted before the write, stale `finish_job` discarded after a recovery changed `attempts` or `started_at`
    - _Requirements: 2.1, 2.2, 2.3, 3.2, 3.3, 3.5, 3.6, 3.7, 3.8, 14.3_

  - [x] 3.3 Write property test for exactly one claimant
    - Create `worker/tests/test_jobstore_prop_12_claim.py` using two or more concurrent `claim_job` calls (threads) against one fakeredis instance
    - **Property 12: Exactly one claimant under concurrent claim**
    - Tag `Feature: scan-worker, Property 12: Exactly one claimant`
    - **Validates: Requirements 3.4**

  - [x] 3.4 Write property test for TTL preservation and no resurrection
    - Create `worker/tests/test_jobstore_prop_13_ttl.py`
    - **Property 13: TTL is preserved across updates and never resurrected**
    - Tag `Feature: scan-worker, Property 13: TTL preserved, no resurrection`
    - **Validates: Requirements 3.7, 3.8**

  - [ ] 3.5 Implement `worker/scanner_worker/recovery.py`
    - Implement `recovery_sweep(r, now)` with `scan_iter(match="job:*", count=100)` and a WATCH/MULTI compare-and-set per key
    - Re-queue a stuck `running` Job with `attempts < 2` (status `queued`, `started_at` cleared, `RPUSH jobs:queue`); fail it with `"internal_error: Worker stopped while processing the job"` when `attempts >= 2`; refresh TTL on fail
    - Include the lost-pop extension: re-push a `queued` Job older than `QUEUED_LOST_THRESHOLD_SECONDS` (300) by `created_at`
    - Never change records already `completed` or `failed`
    - _Requirements: 9.1, 9.2, 9.3, 9.4, 9.5, 9.6, 9.7, 9.8_

  - [ ] 3.6 Write Recovery Sweep unit tests with fakeredis
    - Create `worker/tests/test_recovery_fakeredis.py`: re-queue path (attempts 1), fail path (attempts 2), running Job younger than the timeout untouched, completed and failed Jobs untouched, a Job finishing between observation and write is not overwritten, lost-pop re-push at 300 s and no re-push below it, duplicate pop of an already-claimed Job skipped, `SCAN`-based iteration used (no `KEYS`)
    - _Requirements: 9.3, 9.4, 9.5, 9.6, 9.7, 14.3_

  - [ ] 3.7 Write property test for Recovery Sweep bounds
    - Create `worker/tests/test_recovery_prop_14.py`
    - **Property 14: Recovery Sweep respects the attempt bound and never overwrites a finished job**
    - Tag `Feature: scan-worker, Property 14: Recovery Sweep attempt bound`
    - **Validates: Requirements 9.4, 9.5, 9.6**

- [ ] 4. Implement the clone module
  - [ ] 4.1 Implement `worker/scanner_worker/clone.py`
    - Duplicate the Stage 1 `validate_github_url` rules (not imported from the backend) as a worker-side validator
    - Implement `clone_argv`, `base_env`, `CLONE_ENV` exactly as in the design (hooks path `/dev/null`, `credential.helper=`, `protocol.allow=never`, `protocol.https.allow=always`, `core.symlinks=false`, `--depth 1 --single-branch --no-tags --no-recurse-submodules`, `--` before the URL)
    - Implement `run_clone` with `subprocess.Popen` (argument list, `shell=False`, `start_new_session=True`), a 120 s timeout with `os.killpg`, a 1 s polling loop that enforces the 100 MiB and 10000-file caps using `os.walk(followlinks=False)` and `os.lstat`, a final post-exit cap check, and polling of the shutdown flag
    - Implement `make_clone_dir` (mode `0700`, unpredictable name under `/work`), `sanitize_clone` (delete `.git`, symlinks, and non-regular files), and git stderr classification into Error Codes with fixed messages
    - Never run, build, install, or import anything from the clone
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7, 4.8, 4.9, 4.10, 4.11, 4.12, 4.13, 5.3, 5.4, 5.5, 5.11_

  - [ ] 4.2 Write mocked-subprocess tests for git arguments, environment, and timeouts
    - Create `worker/tests/test_clone_subprocess.py` patching `subprocess.Popen`: assert the exact argv list, the exact env dict (only `HOME`, `XDG_CACHE_HOME`, `XDG_CONFIG_HOME`, `TMPDIR`, `PATH`, and the four `GIT_*` variables), `shell=False`, `start_new_session=True`, URL passed after `--`, the 120 s timeout, `killpg` on timeout giving `clone_timeout`, and no git call when the URL fails re-validation (`invalid_url`)
    - Assert stderr classification: repository not found, authentication required, ambiguous failure defaulting to `repo_not_found`, other failure to `internal_error`; assert stored messages contain no paths or env values
    - _Requirements: 4.1, 4.2, 4.4, 4.5, 4.6, 4.7, 4.8, 5.3, 5.4, 5.5, 5.10, 5.11, 14.2_

  - [ ] 4.3 Write property test for git invariants
    - Create `worker/tests/test_clone_prop_15.py`
    - **Property 15: Git invariants hold for every clone attempt**
    - Generate valid URLs; assert argv always has `--depth 1`, a literal `--` immediately before the URL, and `core.hooksPath=/dev/null`
    - Tag `Feature: scan-worker, Property 15: Git invariants`
    - **Validates: Requirements 4.1, 4.4, 4.5, 4.7**

  - [ ] 4.4 Write unit tests for URL re-validation, caps, and sanitization
    - Create `worker/tests/test_clone_validation_sanitize.py` using `tmp_path`: worker URL validator accepts and rejects the same cases as the Stage 1 validator; the clone directory has mode `0700`; the file-count and size caps trigger `repo_too_large` (with mocked git process); `sanitize_clone` removes `.git`, symlinks (file and directory, including a cycle), FIFOs, and keeps regular files; the walk never follows symlinks
    - _Requirements: 4.1, 4.3, 4.9, 4.10, 4.11, 4.12, 14.2_

- [ ] 5. Implement the scanners module
  - [ ] 5.1 Implement `worker/scanner_worker/scanners.py`
    - Implement `semgrep_argv` and `trivy_argv` with the exact flags from the design, the env allow-lists (`SEMGREP_SEND_METRICS=off` for Semgrep, none of `REDIS_URL` anywhere), `shell=False`, `start_new_session=True`, a 300 s process-group timeout for each tool, stdout redirected to a file under `/work/tmp` with a 50 MiB output cap, shutdown-flag polling, and exit-code handling (`scan_error`, `scan_timeout`)
    - Run Semgrep first and Trivy second; if either fails, fail the Job and store no findings; parse JSON only with a JSON parser; treat all output as untrusted data
    - Run no scanner other than Semgrep and Trivy
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 6.7, 6.8, 6.9, 6.10, 5.6, 5.7_

  - [ ] 5.2 Write mocked-subprocess tests for scanners
    - Create `worker/tests/test_scanners_subprocess.py` patching `subprocess.Popen`: assert exact argv and env for both tools, the 300 s timeouts and process-group kill, sequential order, `scan_timeout` and `scan_error` classification naming the failed tool, unparseable JSON giving `scan_error`, output over the size cap giving `scan_error`, one tool failing with the other succeeding stores no findings, both succeeding with zero results gives an empty list, and no `REDIS_URL` in either env
    - _Requirements: 6.2, 6.3, 6.4, 6.5, 6.6, 6.8, 6.9, 14.2_

- [ ] 6. Implement the runner, queue loop, and entrypoint
  - [ ] 6.1 Implement `worker/scanner_worker/runner.py`
    - Implement `process_one_job` per the design: claim, create the clone directory, run the pipeline (re-validate URL, clone, sanitize, scan, normalize, compute `findings_summary` from the full list, set `findings_truncated`), convert `ClassifiedErrorException` and unexpected exceptions to a failed update (`internal_error: Internal error`, exception logged with `job_id` only), and call `finish_job` after the `finally` cleanup
    - Implement `remove_clone_dir`: `shutil.rmtree`, on failure log an error with the Job ID and rename the directory with a `.purge` suffix
    - Create no Clone Directory when the claim is skipped
    - _Requirements: 2.4, 3.3, 3.5, 3.6, 5.1, 5.8, 7.14, 8.1, 8.2, 8.3, 8.5_

  - [ ] 6.2 Write cleanup tests
    - Create `worker/tests/test_cleanup.py` with mocked subprocesses and `tmp_path`: parametrized cases for success, failure, timeout, and unexpected exception, each asserting the Clone Directory is gone after `process_one_job` returns and that `finish_job` ran after the removal; a test with `shutil.rmtree` patched to raise `OSError` asserting the directory is renamed with `.purge`, an error is logged with the Job ID, and the startup purge then removes it; a skipped Job creates no Clone Directory
    - **Property 16: Cleanup always runs**
    - **Validates: Requirements 8.1, 8.2, 8.3, 8.5**
    - _Requirements: 2.4, 14.4_

  - [ ] 6.3 Implement the queue loop, startup, and entrypoint
    - Create `worker/scanner_worker/queue.py` with signal handlers (SIGTERM, SIGINT set a flag), `BLPOP jobs:queue` with a 5 s timeout, UUID v4 validation of entries (discard and log a warning with the entry truncated to 64 characters), Redis reconnect backoff doubling from 1 s to 30 s, a Recovery Sweep at least every 60 s between Jobs, and exit status 0 on shutdown without popping another entry
    - Create `worker/scanner_worker/main.py` with the strict startup order: load `Settings` (exit 1 on failure), purge every clone directory and scratch file under `/work` (nothing is exempt), create the `/work` home, cache, config, and tmp directories, run the startup Recovery Sweep, then enter the loop; configure JSON logging
    - There is no Trivy DB copy; Trivy uses the read-only `/opt/trivy-db` in place. Create the `/work/trivy-cache` symlink (`db` to `/opt/trivy-db/db`, no data copied) only if task 1.4 selects strategy F1
    - Create `worker/scanner_worker/__main__.py` calling `main.main()`
    - Read no secret other than `REDIS_URL`
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 8.4, 9.1, 9.2, 11.13, 11.14, 13.1_

  - [ ] 6.4 Write queue loop and startup tests with fakeredis
    - Create `worker/tests/test_queue_fakeredis.py`: malformed entries discarded with a truncated warning, expired Job (missing key) skipped without a Clone Directory, unparseable record skipped, non-queued Job skipped, idle shutdown exits 0 within the block timeout, shutdown during a Job finishes cleanup and does not pop again, Redis connection error backoff sequence 1, 2, 4 up to 30, one Job at a time, Recovery Sweep scheduling between Jobs, startup purge removes everything under `/work` (clone directories, `.purge` directories, scratch files; nothing is exempt) before the first pop, the working directories are created after the purge, missing `REDIS_URL` exits 1
    - Create `worker/tests/test_logging.py` asserting JSON-lines output fields and the status-change log entry fields
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 2.1, 2.2, 2.3, 2.4, 8.4, 9.2, 13.1, 13.2, 14.3_

- [ ] 7. Checkpoint - Ensure all worker tests pass
  - Run the worker suite from `worker/` with `pytest` (integration tests excluded by default)
  - Ensure all tests pass, ask the user if questions arise.

- [ ] 8. Extend the backend API
  - [ ] 8.1 Update `backend/app/models.py`
    - Add `Finding` (`tool`, `severity`, `file`, `line`, `rule`, `message`)
    - Extend the stored `JobRecord` with `error`, `findings`, `findings_truncated`, `findings_summary` (all five Severity keys, default zero), `started_at`, `finished_at`, `attempts`, all with defaults so Stage 1 records still load
    - Add `JobStatusResponse` (the `JobRecord` fields without `attempts`) with `from_record`
    - _Requirements: 3.1, 3.2, 10.1, 10.2, 10.6_

  - [ ] 8.2 Update `backend/app/main.py` and `backend/app/repository.py` as needed
    - `POST /jobs` stores a record with `error` null, `findings` empty, `findings_truncated` false, `attempts` 0, `started_at` and `finished_at` null
    - `GET /jobs/{job_id}` uses `response_model=JobStatusResponse` and returns `JobStatusResponse.from_record(record)`; keep 200, 404, 422, 503 behavior; return findings exactly as stored; the API never reads, clones, or scans repository content
    - `backend/Dockerfile` is not changed
    - _Requirements: 10.1, 10.2, 10.3, 10.4, 10.5, 10.6_

  - [ ] 8.3 Update affected Stage 1 tests
    - Inspect `backend/tests/test_app_p3.py`, `test_app_p4.py`, `test_app_p5.py`, `test_app_p6.py`, `test_models_p1.py`, `test_models_p2.py`, and the other Stage 1 tests, and change only assertions on the exact `GET /jobs/{job_id}` body or the `JobRecord` field set so they match the extended model and `JobStatusResponse` (six new fields, no `attempts`)
    - Do not modify the Stage 1 spec files under `.kiro/specs/github-repo-scanner-foundation/`
    - _Requirements: 10.1, 10.2, 10.6_

  - [ ] 8.4 Write backend schema-field test
    - Create `backend/tests/test_schema_fields.py` asserting the same literal `JobRecord` and `Finding` field lists as the worker test, and that `JobStatusResponse` has the `JobRecord` list minus `attempts`
    - The test must not import the worker package
    - _Requirements: 3.1, 7.1, 10.1, 10.6_

  - [ ] 8.5 Write tests for the new API behavior
    - Create `backend/tests/test_api_stage2.py` using fakeredis and `TestClient`: `POST /jobs` stores the initial Stage 2 fields (including `attempts` 0) and the response to `GET` has no `attempts`; a Stage 1 record (four fields only) returns `error` null, empty `findings`, `findings_truncated` false, all-zero `findings_summary`, null `started_at` and `finished_at`; a completed record with findings and a failed record with `error` are returned exactly as stored; 404, 422, and 503 codes unchanged
    - _Requirements: 10.1, 10.2, 10.3, 10.4, 10.5, 10.6_

- [ ] 9. Checkpoint - Ensure the full backend suite passes
  - Run the full backend suite from the repository root (`pytest backend/tests`), including the updated Stage 1 tests and the new tests
  - Ensure all tests pass, ask the user if questions arise.

- [ ] 10. Update Docker Compose
  - [ ] 10.1 Update `docker-compose.yml`
    - Add networks `internal` (`internal: true`) and `egress`; attach `redis` to `internal` only; attach `api` to `internal` and `egress`; keep `api` ports, `env_file`, and `depends_on` as they are
    - Add the `worker` service: `build: ./worker`, `read_only: true`, `tmpfs: ["/work:size=512m,uid=10001,gid=10001,mode=0700"]`, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, `mem_limit: 2048m`, `cpus: 1.0`, `pids_limit: 256`, `environment: {REDIS_URL: ${REDIS_URL}}` only, no `env_file`, no `ports`, no volumes or host paths, networks `internal` and `egress`, `depends_on` redis with `service_healthy`, `restart: unless-stopped`, `stop_grace_period: 150s`
    - Do not mount the Docker socket anywhere and do not publish Redis
    - Validate with `docker compose config`; if the Docker daemon or Compose is unavailable, report that to the user instead of claiming validation
    - _Requirements: 11.3, 11.4, 11.5, 11.6, 11.7, 11.8, 11.9, 11.10, 11.11, 12.1, 12.2, 12.5, 12.6_

  - [ ] 10.2 Write the worker compose configuration test
    - Create `worker/tests/test_compose_worker_config.py` parsing the repository-root `docker-compose.yml` with `pyyaml` (path resolved relative to the test file) and asserting: `worker` service exists and is built from `./worker`; no `env_file`; `environment` contains only `REDIS_URL`; no `ports`; no `volumes`, no socket or host path anywhere in the file; `read_only: true`; `cap_drop` is `[ALL]`; `security_opt` has `no-new-privileges:true`; the `/work` tmpfs has `size=512m`, `uid=10001`, `gid=10001`, `mode=0700` and is the only writable mount; `mem_limit` 2048m, `cpus` 1.0, `pids_limit` 256; `depends_on` redis with `service_healthy`; `restart: unless-stopped`; networks `internal` (declared `internal: true`) and `egress` on the worker; redis attached only to `internal`; no separate scanner service
    - Confirm `backend/tests/test_compose_config.py` still passes unchanged
    - _Requirements: 11.1, 11.3, 11.4, 11.5, 11.6, 11.7, 11.8, 11.9, 11.10, 11.11, 12.1, 12.2, 12.5, 12.6, 14.5_

- [ ] 11. Write the integration test
  - [ ] 11.1 Write `worker/tests/integration/test_end_to_end.py`
    - Mark every test with `@pytest.mark.integration`; the default `pytest` run must exclude it (verify with `pytest --collect-only` showing it deselected)
    - Use a tiny local fixture repository (a few files with one deliberate Semgrep rule hit, one Trivy-detectable issue, and a Dockerfile or Terraform file for misconfiguration) cloned over `file://` for the test only, with the real `git`, `semgrep`, and `trivy`; exercise scan, normalize, and `process_one_job` against fakeredis or a local Redis
    - Cover the Open Items from the design: misconfiguration results offline without the check bundle, Trivy running offline from a copied cache with no network calls, and Java dependency behavior without the Java DB
    - Run it inside the built worker image only if the Docker daemon is running (override the entrypoint, run `pytest -m integration`); if it is not running, report that the test was written but not run, and do not claim it passed
    - _Requirements: 6.1, 6.2, 6.3, 6.9, 12.4, 14.6_

- [ ] 12. Final checkpoint - Ensure all tests pass
  - Run the worker suite (`pytest` in `worker/`) and the backend suite (`pytest backend/tests`) three consecutive times, because Hypothesis is randomized; all six runs must be green
  - Run `docker compose config` and confirm it validates; if the Docker daemon or Compose is not available, report that and do not claim validation
  - Confirm `pytest -m integration` is the only way integration tests run, and report whether they were run
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- All test tasks are required; the integration test is written but excluded from the default run by the `integration` marker
- Tasks that need the Docker daemon (1.4, 10.1, 11.1, 12) must stop and report when the daemon is not running; never fake, skip, or invent results
- Each property test task is its own file and references its design property number
- The worker and backend deliberately duplicate `Finding` and `JobRecord`; the two schema-field tests carry literal field lists and must be updated together on any schema change
- Trivy DB decision: the baked Trivy 0.77.0 DB measures 1782 MB (only `db/trivy.db` is large), which cannot fit the 512 MiB `/work` tmpfs, so there is no startup copy. Trivy uses the read-only `/opt/trivy-db` in place with `--cache-backend memory` (strategy P). Contingent fallbacks: F1 (symlink `/work/trivy-cache/db` to `/opt/trivy-db/db`, no copy) and F2 (named volume)
- Task 1.4 may stop for user approval: F2 adds a second writable mount, which needs an amendment of Req 11.4 and the compose test, so the task stops and asks instead of implementing it
- Two size caps are sanity guards, not fit checks: `TRIVY_DB_MAX_MB=2500` (Dockerfile build step) and a 3500 MB uncompressed image-size cap (checked after the build in task 1.4 Part D); real values are recorded in `worker/IMAGE_CHECKS.md`
- Python 3.12 (`python:3.12-slim`) and `semgrep==1.187.0` for the worker are a user-directed deviation from the tech steering's 3.13; `backend/Dockerfile` stays `python:3.11-slim`
- Worker unit and property tests use the synchronous `redis` client with `fakeredis` (WATCH/MULTI only, no Lua)
- Requirement 14 does not list the cleanup test explicitly in its criteria beyond 14.4; the cleanup test (6.2) is required as in the design

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1", "1.2"] },
    { "id": 1, "tasks": ["1.3"] },
    { "id": 2, "tasks": ["1.4"] },
    { "id": 3, "tasks": ["2.1"] },
    { "id": 4, "tasks": ["2.2", "2.3"] },
    { "id": 5, "tasks": ["2.4", "2.5"] },
    { "id": 6, "tasks": ["2.6", "2.7", "2.8", "2.9", "2.10", "2.11", "2.12", "2.13", "2.14", "2.15", "2.16"] },
    { "id": 7, "tasks": ["3.1"] },
    { "id": 8, "tasks": ["3.2", "3.3", "3.4", "3.5"] },
    { "id": 9, "tasks": ["3.6", "3.7"] },
    { "id": 10, "tasks": ["4.1"] },
    { "id": 11, "tasks": ["4.2", "4.3", "4.4"] },
    { "id": 12, "tasks": ["5.1"] },
    { "id": 13, "tasks": ["5.2"] },
    { "id": 14, "tasks": ["6.1"] },
    { "id": 15, "tasks": ["6.2", "6.3"] },
    { "id": 16, "tasks": ["6.4"] },
    { "id": 17, "tasks": ["7"] },
    { "id": 18, "tasks": ["8.1"] },
    { "id": 19, "tasks": ["8.2"] },
    { "id": 20, "tasks": ["8.3", "8.4", "8.5"] },
    { "id": 21, "tasks": ["9"] },
    { "id": 22, "tasks": ["10.1"] },
    { "id": 23, "tasks": ["10.2"] },
    { "id": 24, "tasks": ["11.1"] },
    { "id": 25, "tasks": ["12"] }
  ]
}
```
