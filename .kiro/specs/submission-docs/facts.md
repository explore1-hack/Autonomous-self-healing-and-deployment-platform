# Verified facts (task 1.1)

Each fact has a source. "user-stated" means given by the user in this session and not re-verified from files (`.env` was not read).

## Test counts (run 2026-12 in this session, `venv\Scripts\python.exe -m pytest -q`)
- worker/ : 351 passed, 6 skipped, 3 deselected in 72.26s (cmd: pytest -q in worker/)
- ai/ : 105 passed in 12.86s (cmd: pytest -q in ai/)
- backend: 158 passed, 1 warning in 20.78s (cmd: pytest backend/tests -q from root)
- Total: 614 passed, 6 skipped, 3 deselected

## Specs (.kiro/specs/, 4 feature specs + this one)
Counts are `[x]` lines vs open lines (`[ ]`, `[~]`, `[-]`) in each tasks.md, parent tasks included.
- github-repo-scanner-foundation: 32 done, 0 open. Revision: URL validation moved from a loose regex to parse-based checks (git bcb5c1c "validating urls"; KIRO_USAGE.md line 4).
- scan-worker: 57 done, 0 open. Revisions (requirements.md Assumptions, design.md Notes):
  - Worker image uses python:3.12-slim with semgrep==1.187.0 pinned, by user direction, deviating from the 3.13 steering.
  - Trivy DB (1782 MB) is baked read-only into the image at /opt/trivy-db (strategy P) because it cannot fit the 512 MiB /work tmpfs.
  - One scanner failing fails the whole job (no partial findings), so a partial result cannot pass as clean.
  - Hardened worker container is the sandbox because the Docker socket is forbidden (requirements.md Assumptions "Sandbox model").
- ai-triage: 25 done, 4 open lines: 6 (parent), 6.3 (cache/store/recovery/service tests), 6.9 (integration smoke test), 7 (final checkpoint). Source: ai-triage/tasks.md. Revisions (requirements.md "Resolved decisions"):
  - Plain httpx instead of the openai package (fewer dependencies).
  - Missing LLM key marks ai_status `failed` with `ai_unavailable`, not `skipped`.
  - Zero-finding scans are `skipped`, no AI call; AI cache keyed on content, 7-day TTL.
  - Snippets stored in Redis (`job:{id}:snippets`), never returned by the API; diffs are advisory only.
- dashboard: 8 done, 0 open (dashboard/tasks.md).
- submission-docs: this spec, in progress.

## Steering files (.kiro/steering/, 3 files)
- tech.md: Python 3.13, FastAPI, Redis, Docker Compose, AWS, one-page frontend; Redis queue over Celery; Semgrep/Trivy run in sandbox containers; every feature starts from a spec; normalizer tests; OpenAI-compatible LLM via env vars, one call per scan with caching, output untrusted.
- security.md: secrets only in .env; no user cloud credentials; no Docker socket; Redis not published; strict github.com URL validation; scanned repos never executed; only the worker touches cloned code (non-root, limits, read-only root fs, shallow clone, cleanup); static deploy stretch rules.
- product.md: Kiroween 2026 Frankenstein category; core stages 1-4 plus dashboard plus EC2/DuckDNS/Caddy; stretch static deploy; cut list; deadline Dec 4, 2026 2:00 PM PT.

## Hooks and settings
- .kiro/hooks/: none (path does not exist; checked with ls).
- .kiro/settings/: none (path does not exist). No MCP config in the workspace.

## worker/IMAGE_CHECKS.md (image scanner-worker:dev, Docker 29.5.2, dated 2026-12-03)
- Overall: task 1.4 PASS; Trivy DB strategy P (`--cache-dir /opt/trivy-db --cache-backend memory`).
- Versions: Semgrep 1.187.0, Trivy 0.77.0, git 2.47.3, Python 3.12.16, runs as uid 10001.
- Trivy DB: 1782 MB (`trivy.db` 1,867,984,896 bytes); metadata UpdatedAt 2026-12-02T01:05:16Z.
- Image size: 3.06 GB uncompressed (cap 3500 MB, headroom ~440 MB); compressed content 382 MB.
- Offline run (`--network none`, read-only root, 2 GiB, 1 CPU, pids 256, cap-drop ALL): Trivy exit 0 with 49 vulns, 3 misconfigs, 1 secret; Semgrep exit 0 with 7 findings from 8 local rules.
- Memory: Trivy container sampled at 76 MiB (first sample; Semgrep not sampled).
- `git clone file://` rejected: "transport 'file' not allowed" (exit 128).
- Check 04 (`semgrep --validate`) passed at build time with network; fails offline (evidence kept).

## Bugs found and fixed (verified)
- Windows drive path in the normalizer: worker/scanner_worker/normalizer.py:71 rejects Windows drive paths; test strategy in worker/tests/test_normalizer_prop_04_paths.py (`_DRIVE` regex) and `"C:\\x.py"` cases in test_normalizer_prop_10_malformed.py. Task 2 verified: test_normalizer_prop_04_paths.py has `test_windows_drive_never_emitted` (Property 4, drive letters C/d/Z, `/` and `\` forms) and `_relativize` returns None for `X:` paths; stated in docs as found by the Property 4 path-safety test.
- Git "not found" classifier too broad: worker/scanner_worker/clone.py:208 now matches only `repository ... not found`; tests in worker/tests/test_clone_subprocess.py:168-186 map `git: command not found` to INTERNAL_ERROR and `Repository not found` to REPO_NOT_FOUND.
- api `env_file` leaking `LLM_API_KEY`: the foundation spec (tasks.md:158) defined api with `env_file: [.env]`; docker-compose.yml now gives api only `environment: REDIS_URL`, and `LLM_API_KEY` appears only in the ai service (docker-compose.yml:68). Compose changed in commits 3cf9928 and 167e24d.
- Redis BLPOP read-timeout: ai/ai_triage/service.py:195 sets socket_timeout = BLPOP_TIMEOUT_SECONDS + 10 and :272 treats redis.TimeoutError as an idle poll; tests ai/tests/test_redis_and_recovery.py:11 and worker/tests/test_redis_idle_and_stderr.py:27,36 ("blpop timeout is idle poll without backoff"); worker/scanner_worker/queue.py:56 has the same socket_timeout. Cause (user-stated, found in live stack): `blpop(key, timeout=5)` raised `redis.exceptions.TimeoutError: Timeout reading from redis:6379` on an empty queue with redis-py 8.2.0 (pinned in ai and worker requirements.txt); the loop treated it as a lost connection with backoff up to 30 s.
- Flaky Stage 1 property test (verified in task 2): backend/tests/test_app_p6.py:59-62 filters "." and ".." with a comment explaining the client normalizes dot-segments before routing (405, handler never reached).
- Git "not found" classifier: marked as found in test review (user-stated).
- README `/docs`: backend/app/main.py has no docs_url/openapi_url override (grep), so /docs is served. "Public repos only" kept: no credentials used; private repos fail as repo_private/repo_not_found.
- Settings rejecting extra .env keys: backend/app/config.py:5 has `SettingsConfigDict(env_file=".env", extra="ignore")`; the foundation spec design.md:51 had only `env_file=".env"`. ai and worker settings use `env_file=None`.

## LLM (Groq), user-stated, config names only
- LLM_PROVIDER / LLM_MODEL / LLM_BASE_URL are env-driven (ai/ai_triage/config.py:35-37, docker-compose.yml:69-71, .env.example:5-7). Model in use: `openai/gpt-oss-120b`, base URL `https://api.groq.com/openai/v1` (user-stated; not read from .env). Key not recorded.
- Real scans (user-stated): OWASP/NodeGoat 8 critical / 52 high / 20 medium / 10 low; explore1-hack/Ramaflow- 1/6/6/2 with AI done.

## Git and repo
- Remote: origin https://github.com/explore1-hack/Autonomous-self-healing-and-deployment-platform.git (git remote -v)
- LICENSE: file exists but is EMPTY (0 bytes, no license type). Needs a license chosen by the user before submission.
- Working tree: only `.kiro/specs/submission-docs/` untracked at check time.
- git log --oneline (15):
  - ad9455c testing of workable web has done and the user can download the html or json as user wants now working for deployment stages
  - 167e24d adding ai evaluator and log analyser with dashboard in progress
  - dfde3f2 stage 3 completed and 4 is on the way where w eare strenghtning the codebase checks
  - 39209f9 stage 2 completed and 3 is running where we hav e implemented the code syntax test and and small erorrs using trivy and semgrep
  - ee829be stage 2 requirement
  - b69bebb steering file updated
  - 3cf9928 stage 1 of building conpleted heading to stage 2
  - bcb5c1c validating urls and making the whole process more secure and robust
  - 2045778 Stage 1 spec: requirements, design, tasks.
  - 45046bd stage 1 - requiremnts and design
  - 0e1fec6 Merge branch 'main' of https://github.com/explore1-hack/Autonomous-self-healing-and-deployment-platform
  - 0e6cece maded folders and added important file for start writing codes
  - 91bbb5e Delete .continue/agents directory
  - 0a65b3c the first coomit is done
  - 0bbc75e Initial commit from IDE

## Images and services
- Python per image (Dockerfile FROM lines): backend python:3.13-slim; ai python:3.13-slim; worker python:3.12-slim (multi-stage; Trivy DB from aquasec/trivy:0.77.0 pinned by digest). Note: scan-worker requirements.md says the API stays 3.11-slim, but backend/Dockerfile actually uses 3.13-slim.
- docker-compose.yml services: api, redis, worker, ai. Networks: internal (and egress, referenced by api and ai). Volume: redis_data. api publishes `${API_PORT:-8000}:8000`; redis has no host port (foundation tasks.md:159).
