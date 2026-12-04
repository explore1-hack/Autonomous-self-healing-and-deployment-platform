# Implementation Plan: AI Triage

## Overview

Build Stage 4: a new `ai` service (own container, only holder of `LLM_API_KEY`) that consumes `ai:queue`, builds one Prompt per Job, calls an OpenAI-compatible endpoint through plain `httpx`, validates the output strictly, and stores `ai_status`, `ai_error`, and `ai` on the Job Record. The Worker gains `snippets.py` and an atomic hand-off in `finish_job`. The API exposes the three new fields read-only. The `ai` image uses `python:3.13-slim`, per the tech rules.

For speed, the order is: all code first (modules in parallel where independent), then tests grouped by file, then ONE final checkpoint that runs every suite. Each sub-task below runs only its own test file(s), never the full suite. Nothing from a scanned repository is executed, no Docker socket is used, and no test calls a real LLM.

## Tasks

- [x] 1. Create the `ai/` skeleton and build the image
  - [x] 1.1 Create build inputs
    - Create `ai/requirements.txt` with pinned `redis`, `pydantic`, `pydantic-settings`, `httpx`
    - Create `ai/requirements-dev.txt` (`-r requirements.txt`, `pytest`, `hypothesis`, `fakeredis`, `pyyaml`)
    - Create `ai/pytest.ini` (`pythonpath = .`, `integration` marker, `addopts = -m "not integration"`)
    - Create `ai/.dockerignore` excluding `tests/`, `.hypothesis`, `__pycache__`, `*.pyc`, `.pytest_cache`, `.git`, `*.md`
    - Create an empty `ai/ai_triage/__init__.py`
    - Create `ai/Dockerfile` (small Python base, non-root user, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1`, `ENTRYPOINT ["python", "-m", "ai_triage"]`, no secrets baked in)
    - Run no tests in this sub-task
    - _Requirements: 10.1, 10.2_

  - [x] 1.2 Build the image and check the import
    - Run `docker info`. If the Docker daemon is not running, STOP and report that; never fake or invent results
    - Build in the background with output to a log (`cmd /c "docker build --progress=plain -t ai-triage:dev ai > ai_build.log 2>&1"`) and poll with short calls
    - Run `docker run --rm --entrypoint python ai-triage:dev -c "import ai_triage"` and record pass or fail
    - _Requirements: 10.1_

- [x] 2. Implement the AI service modules
  - [x] 2.1 Implement `config.py`, `models.py`, `errors.py`, `logging_setup.py` in `ai/ai_triage/`
    - `config.py`: `Settings` (`redis_url` required, `llm_*` optional, `env_file=None`), constants and optional env settings with the defaults from Requirement 9.5, `AI_QUEUE_KEY`, `PROMPT_VERSION = "v1"`; missing `REDIS_URL` exits 1, missing `LLM_*` does not
    - `models.py`: `TriageItem` (`finding_index`, `rank`, `explanation`, `diff`), `TriageResult` (`model`, `cached`, `prompt_version`, `items`, `generated_at`), `Snippet`, `Finding`
    - `errors.py`: `ClassifiedAiError` with the six codes and `sanitize()` (strip paths, URLs, `redis://`, cap 200 chars)
    - `logging_setup.py`: JSON-lines formatter (`timestamp`, `level`, `message`, optional `job_id`); never log prompts, snippets, output, or the key
    - Run no tests in this sub-task
    - _Requirements: 7.2, 7.4, 9.3, 9.5, 11.1, 11.4_

  - [x] 2.2 Implement `validator.py`
    - `validate(raw_text, triage_set)` and `_parse_unified_diff` exactly as in the design: 64 KiB cap, single JSON object, item drops, duplicate handling, control-character stripping, 600-character explanation cap, diff checks (size, one file equal to the Finding's `file`, no absolute path, no `..`, hunk line range inside the snippet range), no diff without a snippet or for secret Findings, sort by `rank` then `finding_index`, `invalid_output: no usable items` on zero items
    - Never apply a diff, execute text, or fetch URLs
    - Run no tests in this sub-task
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 6.7, 6.8, 6.9, 6.10_

  - [x] 2.3 Implement `prompt.py`
    - `select_triage_set`, `build_prompt`, `canonical_json` (sorted keys, compact separators), fixed system message, `<<<DATA>>>` / `<<<END_DATA>>>` delimiters, schema instruction with 600-character and 4096-byte limits, `LLM_MAX_INPUT_CHARS` truncation from the end with the dropped count, secret Findings reduced to `file`, `line`, `rule`, `severity`
    - Run no tests in this sub-task
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7_

  - [x] 2.4 Implement `cache.py`
    - `cache_key` (SHA-256 of model, prompt version, data section), `get_cached` (parse or validation failure is a miss, never raises), `store_cached` (`SET ... EX AI_CACHE_TTL_SECONDS`, only for validated results)
    - Run no tests in this sub-task
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6_

  - [x] 2.5 Implement `llm_client.py`
    - `call_llm(prompt, settings, client=None)` over injectable `httpx.Client`: `https` required except `localhost` and `127.0.0.1`, JSON mode on the first attempt, one fallback without `response_format` on a 400 that mentions it, one retry after 2 seconds (or `Retry-After` up to 30 seconds) on timeout, connection error, 429, or 5xx, `LLM_TIMEOUT_SECONDS`, 256 KiB body cap, classified errors with status code only
    - Never log or store the key, base URL, prompt, or body
    - Run no tests in this sub-task
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7, 7.4, 9.3, 9.4_

  - [x] 2.6 Implement `store.py` and `recovery.py`
    - `claim_ai_job` (WATCH/MULTI, `pending` to `running`, `ai_started_at`, `KEEPTTL`, `XX`, bounded retries) and `finish_ai_job` (only from `running`, merges only `ai_status`, `ai_error`, `ai`, discards when the key is gone)
    - `recovery_sweep` with `scan_iter(match="job:*")`: `running` with `ai_started_at` older than 300 seconds goes back to `pending` and is pushed to `ai:queue`
    - Run no tests in this sub-task
    - _Requirements: 1.6, 1.8, 7.1, 7.6, 7.7_

  - [x] 2.7 Implement `service.py` and `__main__.py`
    - `process_one_job` per the design (UUID v4 check, record checks, claim, missing-config path, snippets load, triage set, prompt, cache lookup, injectable `llm_call`, validate, store cache, `finish_ai_job`), failure classification and `internal_error` fallback, status-change and finish logging (cache hit, latency, token counts)
    - `main`: connect with backoff, startup `recovery_sweep`, SIGTERM and SIGINT set a flag only, `BLPOP ai:queue` with a 5 second timeout, exit 0 after the current Job without another pop; accept no inbound connections
    - `__main__.py` calls `main`
    - Run no tests in this sub-task
    - _Requirements: 1.4, 1.5, 1.6, 1.7, 3.1, 4.7, 7.1, 7.3, 7.5, 7.6, 10.7, 11.1, 11.2, 11.3_

- [x] 3. Implement the Worker changes
  - [x] 3.1 Implement `worker/scanner_worker/snippets.py`
    - `capture_snippets(clone_dir, findings)` per the design: first `TRIAGE_MAX_FINDINGS` Findings, no Trivy secret Findings, `line` not null, `lstat` regular non-symlink UTF-8 text file up to 1 MiB, window of `SNIPPET_CONTEXT_LINES`, control-character stripping, `SNIPPET_MAX_BYTES` truncation, redaction of credential patterns and high-entropy tokens, records `file`, `start_line`, `end_line`, never raises, files read as data only
    - Run no tests in this sub-task
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8_

  - [x] 3.2 Update `models.py`, `jobstore.py`, `runner.py` in `worker/scanner_worker/`
    - Worker `JobRecord` gains `ai_status`, `ai_error`, `ai`
    - `Completed` gains `snippets`; `runner.py` calls `capture_snippets` after normalize and before clone cleanup
    - `finish_job` (Completed branch): `ai_status` `pending` with findings, `skipped` without; in the same MULTI, store `job:{id}:snippets` with the Job TTL and `RPUSH ai:queue` only when there are findings; Failed branch leaves `ai_status` null
    - Worker environment stays `REDIS_URL` only
    - Run no tests in this sub-task
    - _Requirements: 1.1, 1.2, 1.3, 2.1, 2.8, 2.9_

- [x] 4. Implement the backend API changes
  - [x] 4.1 Update `backend/app/models.py` (and `main.py` or `repository.py` only if needed)
    - Add `ai_status`, `ai_error`, `ai` (all default `None`) to `JobRecord` and `JobStatusResponse`, returned as stored
    - The API never reads the Snippet Key, calls the LLM, or reads repository content; status codes unchanged
    - Run no tests in this sub-task
    - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5_

- [x] 5. Update configuration and Compose
  - [x] 5.1 Update `docker-compose.yml` and `.env.example`
    - Add the `ai` service: `build: ./ai`, non-root, `read_only: true`, one `tmpfs` of at most 64 MiB, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, `mem_limit: 256m`, `cpus: 0.5`, `pids_limit: 100`, no ports, no volumes or host paths, no socket, no `env_file`, `environment` with only `REDIS_URL` and the `LLM_*` and optional settings via `${...}`, networks `internal` and `egress`, `depends_on` redis `service_healthy`, `restart: unless-stopped`
    - `LLM_API_KEY` appears in no other service
    - `.env.example`: add `LLM_API_KEY=`, `LLM_BASE_URL=`, `LLM_MODEL=`, `LLM_PROVIDER=` with empty or neutral placeholders only; do not edit `.env`
    - Run no tests in this sub-task
    - _Requirements: 9.1, 9.2, 10.1, 10.2, 10.3, 10.4, 10.5, 10.6_

- [ ] 6. Write the tests
  - [x] 6.1 Validator tests
    - Create `ai/tests/test_validator_examples.py`: schema, bad index, bad rank, empty explanation, duplicates, oversize, control characters, 600-character cap, diff cases (wrong file, absolute path, `..`, out-of-range lines, malformed hunk, no snippet, over 4096 bytes), ordering, zero usable items
    - Create `ai/tests/test_props_validator.py` (Hypothesis, at least 100 examples each): **Property 1: Validator totality** and **Property 2: Diff safety**, tagged `# Feature: ai-triage, Property N: ...`, plus the round-trip property for Requirement 6.11
    - Run only these two files, not the full suite
    - **Validates: Requirements 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 6.7, 6.8, 6.9, 6.11, 6.12, 12.1**
    - _Requirements: 6.1, 6.5, 6.11, 6.12, 12.1_

  - [x] 6.2 Prompt and LLM client tests
    - Create `ai/tests/test_prompt.py`: delimiters and untrusted-data statement, truncation with dropped count, secret Finding detail excluded, output limits in the instruction
    - Create `ai/tests/test_llm_client.py` using `httpx.MockTransport`: success, 400 `response_format` fallback, 429 with `Retry-After`, timeout retry then `llm_timeout`, 5xx, oversize body, scheme enforcement (`https`, localhost allowed), key never in errors
    - Create `ai/tests/test_props_prompt.py` (Hypothesis, at least 100 examples each): byte-identical prompts for equal inputs (**Property 4**, determinism half) and **Property 3: No secret leakage** for the prompt side, tagged
    - Run only these three files, not the full suite
    - **Validates: Requirements 3.1, 3.4, 3.6, 3.7, 4.1, 4.3, 4.5, 4.6**
    - _Requirements: 3.2, 3.4, 3.6, 3.7, 4.3, 4.5, 4.6, 12.2_

  - [ ] 6.3 Cache, store, recovery, and service tests
    - Create `ai/tests/test_cache_fakeredis.py`, `ai/tests/test_store_fakeredis.py`, `ai/tests/test_recovery.py`, `ai/tests/test_service_fakeredis.py` using fakeredis and a fake `llm_call`: cache hit makes no call, key changes with model, template version, or inputs, failed results never cached, corrupt cache value ignored, success, timeout, 429, 400 fallback, malformed output, missing configuration, `pending` to `running` claim, TTL preserved, no key resurrection, startup recovery of stale `running`, invalid or missing entries discarded, every popped Job ends `done` or `failed`, `ai_error` sanitized and at most 200 characters, no key or prompt in logs
    - Create `ai/tests/test_props_cache_cas.py` (Hypothesis, at least 100 examples each): **Property 4** (cache key changes), **Property 5: One LLM call per scan**, **Property 6: CAS safety**, tagged
    - Run only these five files, not the full suite
    - **Validates: Requirements 1.6, 1.8, 4.2, 4.7, 5.1, 5.6, 7.6**
    - _Requirements: 1.5, 1.6, 1.8, 4.7, 5.1, 5.2, 5.4, 5.5, 5.6, 7.1, 7.3, 7.4, 7.5, 7.6, 7.7, 11.4, 12.3, 12.4_

  - [x] 6.4 Worker snippet tests
    - Create `worker/tests/test_snippets.py` with `tmp_path`: window bounds and clamping, top-K selection, no secret Finding snippets, redaction of credential patterns and high-entropy tokens, skipping of symbolic-link, binary, non-regular, and oversize files, control-character stripping, byte cap, failure for one Finding omits only that snippet, includes Hypothesis properties (at least 100 examples) for **Property 7: Snippet bounds** and **Property 3: No secret leakage** (capture side), tagged
    - Run only this file, not the full suite
    - **Validates: Requirements 2.1, 2.2, 2.3, 2.5, 2.6**
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.8, 12.5_

  - [x] 6.5 Update worker tests for the hand-off
    - Update `worker/tests/test_jobstore_fakeredis.py` and `worker/tests/test_jobstore_prop_13_ttl.py` for `Completed(snippets=...)`; assert `ai_status` `pending` with findings, `skipped` without, `ai:queue` push and snippets key (with Job TTL) happen atomically only with findings, Failed leaves `ai_status` null
    - Update any runner or cleanup test that builds `Completed` or compares the full record
    - Run only the changed test files, not the full suite
    - _Requirements: 1.1, 1.2, 1.3, 2.1, 12.5_

  - [x] 6.6 Backend API tests
    - Update `backend/tests/test_api_stage2.py` (`PUBLIC_KEYS` and exact-body assertions) and any other Stage 1 test that asserts the exact status body
    - Create `backend/tests/test_api_ai_fields.py`: new fields returned as stored, `null` for records without them, no snippet data or Snippet Key content, status codes 200, 404, 422, 503 unchanged
    - Run only these files, not the full suite
    - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5, 12.6_

  - [x] 6.7 Update the three schema-field tests together
    - `worker/tests/test_schema_fields.py`: `JobRecord` is `["job_id", "repo_url", "status", "created_at", "error", "findings", "findings_truncated", "findings_summary", "started_at", "finished_at", "attempts", "ai_status", "ai_error", "ai"]`
    - `backend/tests/test_schema_fields.py`: same list for `JobRecord`, and `JobStatusResponse` is that list without `attempts`
    - Create `ai/tests/test_models_schema.py`: `TriageItem` is `["finding_index", "rank", "explanation", "diff"]`, `TriageResult` is `["model", "cached", "prompt_version", "items", "generated_at"]`
    - No test imports another package
    - Run only these three files, not the full suite
    - _Requirements: 6.2, 8.1_

  - [x] 6.8 Compose configuration tests
    - Update `worker/tests/test_compose_worker_config.py` (allow the `ai` service in the exact-services check; worker environment still `REDIS_URL` only)
    - Update `backend/tests/test_compose_config.py` to parse `docker-compose.yml` and assert every `ai` property of Requirement 10, no `LLM_API_KEY` in any other service, and Redis unpublished
    - Run only these two files, not the full suite
    - _Requirements: 9.2, 10.1, 10.2, 10.3, 10.4, 10.5, 10.6, 12.7_

  - [ ] 6.9 AI integration smoke test (no real LLM)
    - Create `ai/tests/integration/test_fake_provider.py` marked `integration`: start a local `http.server` on `127.0.0.1` as a fake OpenAI-compatible endpoint, run `process_one_job` against fakeredis, assert `done` and one request received
    - Perform no access to any real provider
    - Run only this file with `pytest -m integration ai/tests/integration`, not the full suite
    - _Requirements: 4.1, 12.8_

- [ ] 7. Final checkpoint - Run everything once
  - Run the worker, backend, and ai suites from their directories, each twice in a row (Hypothesis is randomized); all six runs must be green
  - Run `docker compose config --quiet`; if Docker or Compose is unavailable, report that and do not claim validation
  - Rebuild the worker and ai images (`docker compose build worker ai`) and report the result; if the daemon is not running, report that
  - Run `pytest -m integration` for `ai/tests/integration` only if the file exists; it must use the fake local server and no real LLM
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- All tests are required; the integration test is excluded from default runs by its marker
- Sub-tasks run only their own test files. The full suites run once, in task 7
- Property tests are grouped into three `ai` files (validator; prompt; cache and CAS) plus the worker snippets file, which holds Properties 3 and 7 for the capture side because the worker and `ai` packages must not import each other
- The three schema-field tests carry literal lists and must change together
- `LLM_API_KEY` exists only in `.env` and the `ai` service; the worker environment stays `REDIS_URL` only
- Tasks that need the Docker daemon (1.2, 7) stop and report when it is not running; never fake results
- The scan-worker spec is not modified by this plan; its test updates are in sub-tasks 6.5, 6.7, and 6.8

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1", "3.1", "4.1", "5.1"] },
    { "id": 1, "tasks": ["1.2", "2.1", "3.2", "6.4", "6.6", "6.8"] },
    { "id": 2, "tasks": ["2.2", "2.3", "2.4", "2.5", "2.6", "6.7"] },
    { "id": 3, "tasks": ["2.7", "6.1", "6.2", "6.5"] },
    { "id": 4, "tasks": ["6.3", "6.9"] },
    { "id": 5, "tasks": ["7"] }
  ]
}
```
