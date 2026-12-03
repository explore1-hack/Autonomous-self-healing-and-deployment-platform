# Requirements Document

## Introduction

This document covers Stage 2 and Stage 3 plumbing of the scanner platform: a Worker service that consumes scan jobs from the Redis queue created in Stage 1 (`github-repo-scanner-foundation`), safely shallow-clones the requested GitHub repository, runs Semgrep and Trivy against the clone as read-only static analysis, normalizes both tools' output into one Findings Schema, and stores the findings and final status on the Job record. The Stage 1 Status Endpoint is extended to return the new fields.

Scanned repositories are untrusted. The Worker never executes, builds, installs, or imports any code from a cloned repository. The Worker container itself is the sandbox: it runs non-root, with resource limits, a read-only root filesystem, one writable temp volume, no Docker socket, and no published ports. The Worker runs in a single container with general outbound HTTPS egress; the Scan Phase relies on offline flags rather than a network-less container.

AI prioritization, fix generation, the dashboard, and static-site deploy are out of scope. Checkov, Nuclei, and live app previews are cut from the product.

## Glossary

- **API**: The Stage 1 FastAPI application that exposes the HTTP endpoints.
- **Worker**: The new long-running Python process, running in its own container, that consumes Job IDs from the Job Queue and performs clone and scan work.
- **Worker UID**: The fixed numeric user ID 10001 and group ID 10001 of the non-root user that runs the Worker.
- **Job**: A scan request record identified by a Job ID and stored in Redis at `job:{job_id}`.
- **Job ID**: A UUID v4 string identifying a Job.
- **Job Record**: The JSON document stored at `job:{job_id}`. Stage 1 fields: `job_id`, `repo_url`, `status`, `created_at`. Stage 2 adds `error`, `findings`, `findings_truncated`, `findings_summary`, `started_at`, `finished_at`, `attempts`.
- **Job Status**: One of `"queued"`, `"running"`, `"completed"`, `"failed"`.
- **Job Queue**: The Redis list at key `jobs:queue`.
- **Status Endpoint**: The API endpoint `GET /jobs/{job_id}`.
- **Repo URL**: The `repo_url` of a Job, of the form `https://github.com/{owner}/{repo}` with an optional `.git` suffix.
- **Clone Directory**: The fresh temporary directory, created per Job under the Temp Volume, into which the repository is cloned.
- **Temp Volume**: The single writable mount of the Worker container, a tmpfs at `/work`, used for Clone Directories, tool caches, home, and temp files.
- **Trivy DB Directory**: The directory `/opt/trivy-db`, baked into the Worker image, root-owned, world-readable, and not writable by the Worker UID, that holds the Trivy vulnerability database. The Worker uses it in place and never writes to it.
- **Semgrep Ruleset**: The curated local set of 8 to 10 Semgrep rules baked into the Worker image.
- **Scan Phase**: The part of Job processing in which Semgrep and Trivy read the Clone Directory.
- **Semgrep**: The static analysis tool run with the Semgrep Ruleset.
- **Trivy**: The scanner run in filesystem mode for vulnerabilities, secrets, and misconfigurations.
- **Finding**: One normalized result from Semgrep or Trivy.
- **Findings Schema**: The fixed Finding structure: `tool`, `severity`, `file`, `line`, `rule`, `message`.
- **Severity**: One of `"critical"`, `"high"`, `"medium"`, `"low"`, `"info"`.
- **Normalizer**: The pure function that converts raw Semgrep and Trivy JSON into a list of Findings.
- **Stuck Job**: A Job whose status is `running` and whose `started_at` is older than the Stuck Job Timeout.
- **Stuck Job Timeout**: The configurable duration after which a `running` Job is a Stuck Job. Default 900 seconds.
- **Recovery Sweep**: The periodic Worker routine that detects Stuck Jobs and re-queues or fails them.
- **Error Code**: A short machine-readable failure category stored with the error message.
- **Docker Compose**: The orchestration configuration in `docker-compose.yml`.

## Requirements

### Requirement 1: Queue Consumption

**User Story:** As an operator, I want the Worker to pull jobs from the Redis queue reliably and shut down cleanly, so that submitted jobs are processed and deployments do not corrupt in-flight work.

#### Acceptance Criteria

1. THE Worker SHALL consume Job IDs from the Job Queue using a blocking pop with a block timeout of 5 seconds.
2. WHEN the blocking pop times out with no entry, THE Worker SHALL check for a shutdown request and then pop again.
3. WHEN a queue entry is popped that is not a valid UUID v4 string, THE Worker SHALL discard the entry and log a warning that contains the entry truncated to 64 characters.
4. WHEN the Worker receives SIGTERM or SIGINT while idle, THE Worker SHALL exit with status code 0 within 10 seconds.
5. WHEN the Worker receives SIGTERM or SIGINT while processing a Job, THE Worker SHALL finish cleanup of the current Job, then exit with status code 0 without popping another entry.
6. IF the Worker loses its connection to Redis, THEN THE Worker SHALL log the error and retry the connection with a delay that doubles from 1 second up to a maximum of 30 seconds.
7. THE Worker SHALL process one Job at a time per Worker process.

### Requirement 2: Expired or Missing Job Skip

**User Story:** As an operator, I want the Worker to ignore queue entries whose job record has expired, so that stale entries do not cause errors or recreate deleted data.

#### Acceptance Criteria

1. WHEN the Worker pops a valid Job ID and the key `job:{job_id}` does not exist, THE Worker SHALL log an informational message with the Job ID and continue to the next queue entry.
2. WHEN the Worker pops a valid Job ID and the stored value cannot be parsed as a Job Record, THE Worker SHALL log an error with the Job ID and continue to the next queue entry without modifying the stored value.
3. WHEN the Worker pops a Job ID whose Job Record has a status other than `queued`, THE Worker SHALL skip the Job and log the observed status.
4. WHEN the Worker skips a Job under this requirement, THE Worker SHALL create no Clone Directory.

### Requirement 3: Status Transitions and Stored Result

**User Story:** As a client, I want the job record to reflect progress and results, so that I can poll for a final status, findings, and a failure reason.

#### Acceptance Criteria

1. THE Job Record SHALL contain the Stage 1 fields plus `error` (string or null), `findings` (list of Findings), `findings_truncated` (boolean), `findings_summary` (object mapping each Severity to an integer count), `started_at` (ISO 8601 UTC string or null), `finished_at` (ISO 8601 UTC string or null), and `attempts` (integer).
2. WHEN a Job Record that lacks the Stage 2 fields is read, THE Worker SHALL treat `error` and `started_at` and `finished_at` as null, `findings` as an empty list, `findings_truncated` as false, and `attempts` as 0.
3. WHEN the Worker begins processing a Job, THE Worker SHALL change the Job Status from `queued` to `running`, set `started_at` to the current UTC time, and increment `attempts` by 1.
4. THE Worker SHALL perform the `queued` to `running` transition as an atomic compare-and-set so that, when two Workers pop the same Job ID, exactly one Worker proceeds.
5. WHEN the Worker finishes the Scan Phase successfully, THE Worker SHALL store the Findings, the `findings_truncated` flag, the `findings_summary`, set `error` to null, set the Job Status to `completed`, and set `finished_at`.
6. IF Job processing fails, THEN THE Worker SHALL set the Job Status to `failed`, set `error` to the failure message from Requirement 5, set `findings` to an empty list, and set `finished_at`.
7. WHEN the Worker updates a Job Record, THE Worker SHALL preserve the remaining TTL of the key, and SHALL refresh the TTL to 24 hours when the Job reaches `completed` or `failed`.
8. IF the key `job:{job_id}` no longer exists at the time of an update, THEN THE Worker SHALL discard the update without creating the key and log an informational message.
9. THE Worker SHALL write the Job Status values only in the order `queued`, `running`, then `completed` or `failed`, with the single exception of a Stuck Job re-queue under Requirement 9.

### Requirement 4: Clone Safety

**User Story:** As a security-conscious operator, I want repository cloning to be tightly constrained, so that a hostile repository cannot execute code, exhaust resources, or reach other systems.

#### Acceptance Criteria

1. WHEN the Worker starts processing a Job, THE Worker SHALL re-validate the Repo URL against the same strict rules as the API (scheme `https`, host exactly `github.com`, path exactly `/owner/repo` with optional `.git`, length at most 200 characters, no whitespace, control, or non-ASCII characters, no userinfo, port, query, fragment, or params) before any git command is run.
2. IF the Repo URL fails re-validation, THEN THE Worker SHALL fail the Job with Error Code `invalid_url` and run no git command.
3. THE Worker SHALL create each Clone Directory as a new directory under the Temp Volume with permissions `0700` and an unpredictable name.
4. THE Worker SHALL clone with `--depth 1`, `--single-branch`, `--no-tags`, and without `--recurse-submodules`.
5. THE Worker SHALL disable git hooks for the clone by setting `core.hooksPath` to `/dev/null`.
6. THE Worker SHALL run git with `GIT_TERMINAL_PROMPT=0`, with `GIT_CONFIG_NOSYSTEM=1`, with `GIT_CONFIG_GLOBAL=/dev/null`, with no credential helper configured, and with the `file`, `ssh`, `git`, and `ext` transports disabled by allowing only the `https` protocol (`GIT_ALLOW_PROTOCOL=https`).
7. THE Worker SHALL run git as a subprocess with an argument list and no shell, passing the validated Repo URL after a `--` separator.
8. THE Worker SHALL enforce a clone timeout of 120 seconds and terminate the git process group when the timeout elapses.
9. THE Worker SHALL enforce a size cap on the clone of 100 MiB of working tree plus `.git` data and a cap of 10000 files, checked by measuring the Clone Directory while git runs and again after git exits.
10. IF the size cap or file-count cap is exceeded, THEN THE Worker SHALL terminate git, and fail the Job with Error Code `repo_too_large`.
11. THE Worker SHALL never follow symbolic links in the Clone Directory, and SHALL delete every symbolic link found in the Clone Directory before the Scan Phase begins.
12. THE Worker SHALL exclude the `.git` directory from the Scan Phase by deleting it after the clone completes.
13. THE Worker SHALL not run any file from the Clone Directory, and SHALL not run any build, install, package manager, or import step against the Clone Directory.

### Requirement 5: Failure Classification

**User Story:** As a client, I want a clear, short failure reason when a job fails, so that I can tell whether to fix the URL, retry, or give up.

#### Acceptance Criteria

1. WHEN a Job fails, THE Worker SHALL store `error` as a string in the form `"<error_code>: <message>"`.
2. THE Worker SHALL classify every failure as exactly one of: `invalid_url`, `repo_not_found`, `repo_private`, `clone_timeout`, `repo_too_large`, `scan_timeout`, `scan_error`, `internal_error`.
3. IF git reports that the repository does not exist, THEN THE Worker SHALL fail the Job with Error Code `repo_not_found` and the message "Repository not found or is private".
4. IF git reports that authentication is required, THEN THE Worker SHALL fail the Job with Error Code `repo_private` and the message "Repository is private or requires authentication".
5. IF the clone timeout elapses, THEN THE Worker SHALL fail the Job with Error Code `clone_timeout`.
6. IF a scanner exceeds its timeout, THEN THE Worker SHALL fail the Job with Error Code `scan_timeout`.
7. IF a scanner exits with an error status or produces output that cannot be parsed, THEN THE Worker SHALL apply the policy in Requirement 6 criterion 8, using Error Code `scan_error` when the Job fails.
8. IF an unexpected exception occurs, THEN THE Worker SHALL fail the Job with Error Code `internal_error` and the message "Internal error", and log the exception with the Job ID.
9. THE Worker SHALL limit the stored `error` string to 200 characters.
10. THE Worker SHALL exclude from the stored `error` string any filesystem path of the Worker container, any environment variable value, and any Redis connection string.
11. THE Worker SHALL treat `repo_not_found` and `repo_private` as indistinguishable when git output does not separate them, because GitHub returns the same response for both cases for unauthenticated clients.

### Requirement 6: Static Scanning

**User Story:** As a user, I want my repository scanned with Semgrep and Trivy, so that I receive both code-level and dependency/secret/misconfiguration findings.

#### Acceptance Criteria

1. WHEN the clone and pre-scan sanitization succeed, THE Worker SHALL run Semgrep and Trivy against the Clone Directory in sequence.
2. THE Worker SHALL run Semgrep with the Semgrep Ruleset from a local directory baked into the Worker image, with JSON output, with metrics and version checks disabled (`--metrics=off`, `--disable-version-check`), with no registry or network rule fetching, and with its working directories and caches set under the Temp Volume.
3. THE Worker SHALL run Trivy as `trivy fs` with `--scanners vuln,secret,misconfig`, with JSON output (`--format json`), with `--skip-db-update`, `--skip-java-db-update`, `--skip-check-update`, and `--offline-scan`, with `--cache-dir` set to the Trivy DB Directory and `--cache-backend memory` so that Trivy needs no writable cache file next to the database, and with `--quiet`, `--no-progress`, `--disable-telemetry`, and `--skip-version-check`. THE Worker SHALL never write to the Trivy DB Directory.
4. THE Worker SHALL run each scanner as a subprocess with an argument list and no shell, with an environment limited to the variables the scanner needs, and with telemetry disabled.
5. THE Worker SHALL enforce a timeout of 300 seconds for Semgrep and 300 seconds for Trivy, and terminate the scanner process group when its timeout elapses.
6. THE Worker SHALL read scanner results only from the scanner's JSON output on standard output or a file under the Temp Volume, and parse the output with a JSON parser.
7. THE Worker SHALL treat all scanner output text as untrusted data and never use it as a path to open, a command to run, or markup.
8. IF one scanner fails and the other succeeds, THEN THE Worker SHALL fail the Job with Error Code `scan_error` or `scan_timeout` identifying the failed tool, and store no Findings.
9. WHEN both scanners succeed with zero results, THE Worker SHALL complete the Job with an empty `findings` list.
10. THE Worker SHALL not run Checkov, Nuclei, or any scanner other than Semgrep and Trivy.
11. THE Semgrep Ruleset SHALL contain 8 to 10 rules that together cover exactly these categories: SQL injection, hardcoded secrets, dynamic code evaluation (eval and exec style calls), and weak hashing for security purposes (MD5 and SHA1).
12. THE Semgrep Ruleset SHALL include rules for Python and for JavaScript or TypeScript, and each rule SHALL have a unique `id` and a `severity`.

### Requirement 7: Findings Schema and Normalizer

**User Story:** As a downstream consumer, I want every finding in one schema regardless of source tool, so that the AI stage and dashboard handle a single format.

#### Acceptance Criteria

1. THE Normalizer SHALL emit each Finding with exactly these fields: `tool` (`"semgrep"` or `"trivy"`), `severity` (a Severity), `file` (string), `line` (integer greater than or equal to 1, or null), `rule` (string), `message` (string).
2. THE Normalizer SHALL be a pure function of its inputs: the raw Semgrep JSON, the raw Trivy JSON, and the Clone Directory path prefix to strip, with no file, network, clock, or process access.
3. THE Normalizer SHALL map Semgrep severity `ERROR` to `high`, `WARNING` to `medium`, `INFO` to `low`, and any other or missing value to `info`.
4. THE Normalizer SHALL map Trivy severity `CRITICAL` to `critical`, `HIGH` to `high`, `MEDIUM` to `medium`, `LOW` to `low`, and `UNKNOWN` or any other or missing value to `info`.
5. THE Normalizer SHALL emit `file` as a path relative to the repository root using forward slashes, with the Clone Directory prefix removed.
6. IF a raw path is absolute and outside the Clone Directory, or contains a `..` segment, THEN THE Normalizer SHALL drop that Finding.
7. WHERE a raw result has no line number or a line number less than 1, THE Normalizer SHALL emit `line` as null.
8. THE Normalizer SHALL emit `rule` as the Semgrep `check_id`, or for Trivy the vulnerability ID (`VulnerabilityID`), the misconfiguration ID (`ID`), or the secret rule ID (`RuleID`).
9. THE Normalizer SHALL emit `message` as plain text with control characters removed, truncated to 500 characters.
10. THE Normalizer SHALL produce, for Trivy vulnerabilities, a `message` that includes the package name, installed version, and fixed version when present.
11. THE Normalizer SHALL remove duplicate Findings that have identical `tool`, `file`, `line`, and `rule`, keeping the first occurrence.
12. THE Normalizer SHALL order Findings by severity (critical first, info last), then `file`, then `line` (null last), then `tool`, then `rule`, so that the same input always produces the same output.
13. THE Normalizer SHALL return at most 1000 Findings, selecting the first 1000 in the order of criterion 12, and SHALL report whether truncation occurred.
14. WHEN the Normalizer truncates, THE Worker SHALL set `findings_truncated` to true and compute `findings_summary` from the full pre-truncation list.
15. IF a single raw result is malformed (missing required keys or wrong types), THEN THE Normalizer SHALL skip that result and continue with the remaining results.
16. THE Normalizer SHALL redact the matched secret value from Trivy secret results, and SHALL NOT include the secret value in any Finding field.
17. FOR ALL lists of Findings produced by the Normalizer, serializing to JSON and parsing back SHALL produce an equal list (round-trip property).
18. FOR ALL inputs, applying the Normalizer to its own re-serialized output ordering SHALL yield the same ordering (idempotence of ordering and de-duplication).

### Requirement 8: Cleanup Guarantee

**User Story:** As an operator, I want clone data removed every time, so that untrusted code never lingers and the temp volume does not fill up.

#### Acceptance Criteria

1. THE Worker SHALL delete the Clone Directory after every Job that created one, whether the Job completed, failed, timed out, or raised an exception.
2. WHEN the Worker receives a shutdown request during a Job, THE Worker SHALL delete the Clone Directory before exit.
3. IF deletion of the Clone Directory fails, THEN THE Worker SHALL log an error with the Job ID and mark the directory for removal at the next startup purge.
4. WHEN the Worker starts, THE Worker SHALL delete all Clone Directories and scanner scratch files found under the Temp Volume, before accepting any Job. The purge does not touch the Trivy DB Directory, which is outside the Temp Volume.
5. THE Worker SHALL perform cleanup in a `finally` construct so that cleanup runs before the final status write is acknowledged as done.

### Requirement 9: Stuck Job Recovery

**User Story:** As an operator, I want jobs abandoned by a crashed worker to recover automatically, so that clients do not poll a `running` job forever.

#### Acceptance Criteria

1. WHEN the Worker starts, THE Worker SHALL run a Recovery Sweep.
2. WHILE the Worker is running, THE Worker SHALL run a Recovery Sweep at least once every 60 seconds between Jobs.
3. THE Recovery Sweep SHALL identify Stuck Jobs by scanning `job:*` keys with an incremental cursor iteration and no blocking key listing.
4. WHEN the Recovery Sweep finds a Stuck Job whose `attempts` is less than 2, THE Worker SHALL set its Job Status to `queued`, clear `started_at`, and push its Job ID onto the Job Queue.
5. WHEN the Recovery Sweep finds a Stuck Job whose `attempts` is 2 or more, THE Worker SHALL set its Job Status to `failed`, set `error` to `"internal_error: Worker stopped while processing the job"`, and set `finished_at`.
6. THE Worker SHALL apply each Recovery Sweep change as an atomic compare-and-set on the observed status and `started_at`, so that a Job that finishes during the sweep is not overwritten.
7. THE Stuck Job Timeout SHALL be greater than the sum of the clone timeout and both scanner timeouts (720 seconds).
8. WHILE the Worker is processing a Job, THE Worker SHALL not treat that Job as a Stuck Job.

### Requirement 10: API Changes

**User Story:** As a client, I want the status endpoint to return findings and errors, so that I can display scan results.

#### Acceptance Criteria

1. WHEN a client sends `GET /jobs/{job_id}` for an existing Job, THE API SHALL return `job_id`, `repo_url`, `status`, `created_at`, `error`, `findings`, `findings_truncated`, `findings_summary`, `started_at`, and `finished_at`.
2. WHEN a client requests a Job Record created by Stage 1 without the Stage 2 fields, THE API SHALL return `error` as null, `findings` as an empty list, `findings_truncated` as false, `findings_summary` with all counts 0, and `started_at` and `finished_at` as null.
3. WHEN a client sends `POST /jobs` with a valid `repo_url`, THE API SHALL store a Job Record with `error` null, `findings` empty, `findings_truncated` false, `attempts` 0, and `started_at` and `finished_at` null.
4. THE API SHALL return Findings exactly as stored and SHALL never read, clone, or scan repository content.
5. THE API SHALL keep the Stage 1 response codes for the Status Endpoint (200, 404, 422, 503).
6. THE API SHALL not include `attempts` in the Status Endpoint response.

#### Impact Note

The Stage 1 tests that assert the exact response body of `GET /jobs/{job_id}` (`backend/tests/test_app_p3.py`, `test_app_p4.py`, `test_app_p5.py`, `test_app_p6.py` as applicable) and the model tests (`test_models_p1.py`, `test_models_p2.py`) must be updated for the extended `JobRecord` so that the existing suite stays green. Doing so is not a separate Requirement 14 criterion. The Stage 1 spec files under `.kiro/specs/github-repo-scanner-foundation/` are not modified, and `backend/Dockerfile` (the API image, `python:3.11-slim`) is not changed.

### Requirement 11: Worker Container Security

**User Story:** As a security-conscious operator, I want the worker container locked down, so that a compromised scan cannot escape or reach other services.

#### Acceptance Criteria

1. THE Docker Compose configuration SHALL define a `worker` service built from a separate Worker image that contains Python, git, Semgrep, Trivy, the Semgrep Ruleset, and the Trivy vulnerability database.
2. THE Worker image SHALL run as a non-root user with the Worker UID (numeric UID 10001 and GID 10001).
3. THE `worker` service SHALL set `read_only: true`.
4. THE `worker` service SHALL mount exactly one writable volume, a `tmpfs` mount sized 512 MiB at `/work`, declared with `uid=10001`, `gid=10001`, and `mode=0700`, so that the non-root Worker can write to `/work` while the root filesystem stays read-only.
5. THE `worker` service SHALL set `cap_drop` to `ALL` and `security_opt` to `no-new-privileges:true`.
6. THE `worker` service SHALL set a memory limit of 2048 MiB, a CPU limit of 1.0, and a process limit (`pids_limit`) of 256.
7. THE `worker` service SHALL define its environment with `REDIS_URL` only, and SHALL not use `env_file`.
8. THE `worker` service SHALL not mount the Docker socket or any host path.
9. THE `worker` service SHALL not publish any port.
10. THE `worker` service SHALL declare `depends_on` the `redis` service with condition `service_healthy`.
11. THE `worker` service SHALL set `restart: unless-stopped`.
12. THE Worker image SHALL set `HOME`, `XDG_CACHE_HOME`, `XDG_CONFIG_HOME`, and `TMPDIR`, and the cache, config, and temp directories of git, Semgrep, and Trivy, to paths under `/work`, and SHALL disable Python bytecode writing (`PYTHONDONTWRITEBYTECODE=1`) or redirect it to a path under `/work`.
13. WHEN the Worker starts, THE Worker SHALL create the directories named in criterion 12 under `/work` before running any git or scanner command.
14. THE Worker SHALL read no secret other than `REDIS_URL`.

### Requirement 12: Network Isolation

**User Story:** As a security-conscious operator, I want the worker's network access limited to what it needs, so that internal services stay unreachable from the worker's scan processes.

#### Acceptance Criteria

1. THE Docker Compose configuration SHALL attach Redis only to an internal network (`internal: true`) that has no route to the internet.
2. THE `worker` service SHALL be attached to the internal network for Redis access and to an egress network that allows general outbound HTTPS, with no per-host allow-list and no egress proxy.
3. THE Worker image SHALL include the Semgrep Ruleset and the Trivy vulnerability database at build time as read-only content (root-owned, world-readable, not writable by the Worker UID), and THE Worker SHALL use the Trivy database in place from the Trivy DB Directory with no startup copy, so that no Scan Phase step downloads data.
4. THE Worker SHALL run the Scan Phase with the offline flags and local rules of Requirement 6 criteria 2 and 3, so that the Scan Phase does not depend on network access.
5. THE Worker SHALL not accept inbound connections.
6. THE Docker Compose configuration SHALL run clone and scan in the single `worker` service, with no separate scanner service.

### Requirement 13: Observability

**User Story:** As an operator, I want basic structured logs, so that I can trace job status changes.

#### Acceptance Criteria

1. THE Worker SHALL emit logs as one JSON object per line to standard output, with the fields `timestamp`, `level`, `message`, and, when a Job is being processed, `job_id`.
2. WHEN the Worker changes a Job Status, THE Worker SHALL log an entry containing the `job_id`, the previous status, the new status, and the Error Code if any.

### Requirement 14: Testing

**User Story:** As a maintainer, I want automated tests that cover the normalizer, clone safety, queue state handling, clone cleanup, and container configuration without the network, so that regressions are caught quickly and safely.

#### Acceptance Criteria

1. THE test suite SHALL include required unit tests and property-based tests (Hypothesis, at least 100 examples each) for the Normalizer covering Requirement 7, including severity mappings, path relativization, path-traversal rejection, line handling, message truncation, de-duplication, ordering, the 1000-Finding cap with truncation flag, malformed-result skipping, secret redaction, and the JSON round-trip property.
2. THE test suite SHALL include required tests with a mocked subprocess layer asserting the exact git argument list, environment, and timeouts of Requirement 4.
3. THE test suite SHALL include required tests using fakeredis covering queue consumption, malformed entries, expired Jobs, the atomic `queued` to `running` transition with two concurrent claimants, TTL preservation, no resurrection of expired keys, and the Recovery Sweep re-queue and fail paths.
4. THE test suite SHALL include a required unit test, with mocked subprocesses, asserting that the Clone Directory is removed after a Job that succeeds, a Job that fails, a Job that times out, and a Job that raises an exception, and that a failed deletion of the Clone Directory leaves the directory marked for the startup purge.
5. THE test suite SHALL include a required test that parses `docker-compose.yml` and asserts the `worker` service properties of Requirements 11 and 12, including no `env_file`, no socket mount, no `ports`, `read_only: true`, `cap_drop: [ALL]`, the `/work` tmpfs size and `uid`, `gid`, and `mode` options, the memory, CPU, and `pids_limit` values, and the Redis service attached only to the internal network.
6. THE test suite SHALL perform no real network access and run no real Semgrep, Trivy, or git clone, except tests marked with a pytest marker `integration` that are excluded from the default test run.

## Assumptions and Open Questions

### Assumptions

- **Sandbox model**: Docker socket access is forbidden, so the Worker cannot start per-scan sandbox containers. The hardened Worker container is the sandbox for git, Semgrep, and Trivy. The steering text "run them inside sandbox containers" is interpreted this way.
- **Network model**: The Worker runs in a single container with general outbound HTTPS egress and no per-host allow-list or proxy, because a Docker network cannot restrict egress to `github.com`. General egress is an accepted risk. Scanned code is never executed, so it cannot use the network itself. Redis stays on an internal-only network. The Scan Phase relies on offline flags and local rules rather than a network-less container.
- **One-tool-failure policy**: If either scanner fails, the whole Job fails and no partial findings are stored (Requirement 6 criterion 8). Reason: partial results could pass as a clean scan, which matters for the later "deploy only when clean" gate.
- **Stuck-job approach**: Time-based recovery using `started_at` and a Stuck Job Timeout of 900 seconds, with at most 2 attempts, then fail (Requirement 9).
- **Clone caps**: 100 MiB (working tree plus `.git` data) and 10000 files, checked during and after clone.
- **Timeouts**: clone 120 s, Semgrep 300 s, Trivy 300 s, block timeout 5 s. Total worst case 720 s, below the 900 s stuck timeout.
- **Resource limits**: 2048 MiB memory, 1.0 CPU, 256 pids, 512 MiB tmpfs at `/work`. The tmpfs counts against the 2 GiB memory limit, which leaves about 1.5 GiB for processes.
- **Trivy database size and placement**: A real build measured the baked database at 1782 MB (`/opt/trivy-db/db/trivy.db`; see `worker/trivy_db_sizes.txt`), which cannot fit in the 512 MiB `/work` tmpfs. The Worker therefore uses the database read-only from the image, with no startup copy. The image is large (about 2.5 to 3 GB uncompressed) and the build downloads about 1.8 GB. Docker Hub rate limits are not expected to matter. The build SHALL carry a runaway-growth guard on the database size and an image-size sanity cap (defaults in the design, recorded in `worker/IMAGE_CHECKS.md`).
- **Trivy database access strategy**: The primary strategy (P) is normative in Requirement 6 criterion 3: read-only `/opt/trivy-db` as `--cache-dir` with `--cache-backend memory`. It is verified in the image build task under a 30 minute time box. If Trivy cannot open or use the database read-only, the contingent alternatives are tried in order. (F1) A cache directory `/work/trivy-cache` whose `db` entry is a symlink, created by the Worker at startup with no data copied, to the read-only `/opt/trivy-db/db`, with the writable parts on `/work`. (F2) A named Docker volume mounted at `/opt/trivy-db`, initialised from the image content on first use and writable by UID 10001. F2 adds a second writable mount, so it would require amending Requirement 11.4 ("exactly one writable volume") and the compose test, which needs the user's approval; if F2 is reached the task stops and asks. The chosen strategy and the evidence are recorded in `worker/IMAGE_CHECKS.md`.
- **Trivy database staleness**: The database is baked at build time and refreshed only by rebuilding the image. Its `NextUpdate` and `UpdatedAt` values are in `metadata.json`.
- **Memory**: The database is read from the image layer, not from tmpfs. Its pages count toward the container memory limit as page cache, which is reclaimable. The 2048 MiB limit and 512 MiB tmpfs are unchanged.
- **Semgrep Ruleset**: A curated local set of 8 to 10 rules covering SQL injection, hardcoded secrets, dynamic code evaluation, and weak hashing, written for Python and JavaScript or TypeScript at minimum, each with an `id` and a `severity`. The Ruleset is intentionally small and is not a general-purpose security audit.
- **Python version**: The tech steering says Python 3.13. By user direction, the Worker image uses `python:3.12-slim` with `semgrep==1.187.0` pinned, which deviates from the steering value 3.13 on purpose. The API image stays `python:3.11-slim` and `backend/Dockerfile` is not changed.
- **Severity mapping**: Semgrep ERROR to high, WARNING to medium, INFO to low. No Semgrep result maps to critical. Trivy UNKNOWN maps to info.
- **Findings cap**: 1000 findings, message cap 500 characters, error cap 200 characters.
- **Findings summary**: `findings_summary` is included as an extra count per Severity for the dashboard.
- **Private versus missing repository**: GitHub returns the same unauthenticated response for both, so they may share one message.
- **Symlinks**: deleted before the scan instead of only skipped, which keeps both tools from following them.
- **`.git` removal**: deleting `.git` after clone prevents scanning history and git config contents. Secrets in history are out of scope.
- **Secret findings**: Trivy secret findings are stored with the value redacted (Requirement 7 criterion 16); file and line identify the location.

### Open Questions

No open questions.
