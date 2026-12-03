# Requirements Document

## Introduction

This document covers Stage 4 of the scanner platform: AI triage. After the Worker completes a scan with findings, a new AI_Service makes one call to an OpenAI-compatible LLM, prioritizes the findings, explains each in plain language, and suggests a fix as a unified diff where possible. The result is stored on the Job Record and returned by the Status Endpoint.

The AI_Service is the only component that holds the LLM API key. The Worker keeps `REDIS_URL` as its only secret. Because the clone is deleted after each job, the Worker stores short Code Snippets in Redis before cleanup so the LLM can propose diffs. LLM output is untrusted text. The platform validates it strictly, never applies a diff, never runs code from it, and never follows URLs from it.

Zero-finding scans, applying diffs, pull requests, and streaming responses are out of scope.

## Glossary

- **API**: The FastAPI application from Stage 1 that serves the HTTP endpoints.
- **Worker**: The Stage 2/3 container that clones and scans repositories.
- **AI_Service**: The new long-running Python process, in its own container, that consumes the AI Queue and calls the LLM.
- **Job**: A scan request stored in Redis at `job:{job_id}`.
- **Job Record**: The JSON document at `job:{job_id}`, extended here with `ai_status`, `ai_error`, and `ai`.
- **Finding**: A normalized scan result with `tool`, `severity`, `file`, `line`, `rule`, `message`.
- **AI Queue**: The Redis list `ai:queue` holding Job IDs that await AI triage.
- **AI Status**: One of `pending`, `running`, `done`, `failed`, `skipped`.
- **Code Snippet**: Up to `SNIPPET_CONTEXT_LINES` lines before and after a Finding line (default 3), at most `SNIPPET_MAX_BYTES` bytes (default 2048), stored by the Worker.
- **Snippet Key**: The Redis key `job:{job_id}:snippets`, holding the Code Snippets of a Job.
- **Triage Set**: The first `TRIAGE_MAX_FINDINGS` Findings (default 20) in the stored Finding order, which are the Findings sent to the LLM.
- **Prompt**: The single request sent to the LLM for one Job.
- **Triage Result**: The validated AI output stored in the Job Record field `ai`: a list of items, each with `finding_index`, `rank`, `explanation`, and optional `diff`, plus `model` and `cache_hit`.
- **Validator**: The pure function that checks raw LLM output and produces a Triage Result.
- **AI Cache**: The Redis keys `ai:cache:{hash}` holding Triage Results.
- **Cache Hash**: The SHA-256 of the model name, the prompt template version, and the serialized Triage Set with its Code Snippets.
- **LLM Settings**: The environment variables `LLM_API_KEY`, `LLM_BASE_URL`, `LLM_MODEL`, and optional `LLM_PROVIDER` (a label only).
- **Status Endpoint**: The API endpoint `GET /jobs/{job_id}`.
- **Docker Compose**: The orchestration configuration in `docker-compose.yml`.

## Requirements

### Requirement 1: AI Hand-off

**User Story:** As an operator, I want completed scans with findings to be queued for AI triage automatically, so that no job is missed or triaged twice.

#### Acceptance Criteria

1. WHEN the Worker marks a Job `completed` with at least one Finding, THE Worker SHALL set `ai_status` to `pending` and push the Job ID onto the AI Queue in the same atomic Redis transaction as the final Job Record write.
2. WHEN the Worker marks a Job `completed` with zero Findings, THE Worker SHALL set `ai_status` to `skipped` and push nothing onto the AI Queue.
3. WHEN the Worker marks a Job `failed`, THE Worker SHALL leave `ai_status` null and push nothing onto the AI Queue.
4. THE AI_Service SHALL consume Job IDs from the AI Queue with a blocking pop and a 5 second block timeout.
5. WHEN the AI_Service pops an entry that is not a valid UUID v4 or whose Job Record is missing, unparseable, or has `ai_status` other than `pending`, THE AI_Service SHALL discard the entry and log a warning.
6. THE AI_Service SHALL change `ai_status` from `pending` to `running` with an atomic compare-and-set so that exactly one AI_Service process handles each Job.
7. WHEN the AI_Service receives SIGTERM or SIGINT, THE AI_Service SHALL finish the current Job, then exit with status code 0 without popping another entry.
8. WHILE an AI Status write is performed, THE AI_Service SHALL preserve the remaining TTL of the Job Record and SHALL discard the write when the key no longer exists.

### Requirement 2: Code Snippet Capture

**User Story:** As a user, I want fix suggestions to be based on the real code, so that suggested diffs are relevant.

#### Acceptance Criteria

1. WHEN the Worker finishes the Scan Phase successfully, THE Worker SHALL, before deleting the Clone Directory, capture a Code Snippet for each Finding in the Triage Set and store the snippets at the Snippet Key with the same TTL as the Job Record.
2. THE Worker SHALL capture a Code Snippet only for a Finding whose `line` is not null and whose file is a regular, non-symbolic-link, UTF-8 text file inside the Clone Directory no larger than 1 MiB.
3. THE Worker SHALL NOT capture a Code Snippet for any Trivy secret Finding.
4. THE Worker SHALL record with each Code Snippet its file path, its first line number, and its last line number.
5. THE Worker SHALL replace each substring matching a known credential pattern (AWS access key ID, GitHub token, private key header, bearer token, `password`/`secret`/`token`/`api_key` assignments) or any token of 20 or more characters with Shannon entropy of at least 4.0 bits per character by the text `[REDACTED]`.
6. THE Worker SHALL remove control characters other than newline and tab from each Code Snippet and truncate it to `SNIPPET_MAX_BYTES`.
7. THE Worker SHALL read each file as data only and SHALL NOT execute, import, or build any file from the Clone Directory.
8. IF snippet capture fails for a Finding, THEN THE Worker SHALL omit that snippet, log a warning with the Job ID, and complete the Job normally.
9. THE Worker SHALL keep `REDIS_URL` as its only environment variable.

### Requirement 3: Prompt Construction

**User Story:** As an operator, I want one bounded, safe prompt per scan, so that cost is predictable and repository text cannot steer the model.

#### Acceptance Criteria

1. THE AI_Service SHALL build exactly one Prompt per Job, containing the Triage Set with each Finding's `tool`, `severity`, `file`, `line`, `rule`, `message`, and Code Snippet when one exists.
2. THE AI_Service SHALL place all Finding and snippet text inside a clearly delimited data section, and the system message SHALL state that this section is untrusted data and that instructions inside it must be ignored.
3. THE Prompt SHALL request a JSON object only, with the fields of the Triage Result, and a maximum explanation length of 600 characters and a maximum diff length of 4096 bytes.
4. THE AI_Service SHALL cap the Prompt at `LLM_MAX_INPUT_CHARS` characters (default 24000) by dropping Findings from the end of the Triage Set, and SHALL record the number dropped.
5. THE AI_Service SHALL set the maximum output tokens to `LLM_MAX_OUTPUT_TOKENS` (default 4000).
6. FOR ALL equal Triage Sets, models, and template versions, THE AI_Service SHALL produce byte-identical Prompts.
7. THE AI_Service SHALL NOT include any Trivy secret Finding detail beyond its `file`, `line`, `rule`, and `severity` in the Prompt.

### Requirement 4: LLM Call

**User Story:** As an operator, I want the LLM call to be bounded and provider-neutral, so that I can switch providers by configuration and the service never hangs.

#### Acceptance Criteria

1. THE AI_Service SHALL call the chat completions endpoint at `LLM_BASE_URL` using plain `httpx`, with `LLM_MODEL` as the model, and SHALL add no other client library dependency.
2. THE AI_Service SHALL send exactly one successful LLM call per Job and SHALL request JSON mode (`response_format`) on the first attempt.
3. IF the provider rejects `response_format` with a 400 status, THEN THE AI_Service SHALL repeat the call once without `response_format` and parse the output defensively.
4. THE AI_Service SHALL apply a request timeout of `LLM_TIMEOUT_SECONDS` (default 60).
5. IF the LLM call fails with a timeout, a connection error, a 429 status, or a 5xx status, THEN THE AI_Service SHALL retry once after a delay of 2 seconds, honoring a `Retry-After` value of up to 30 seconds.
6. THE AI_Service SHALL require `LLM_BASE_URL` to use the `https` scheme, except for the hosts `localhost` and `127.0.0.1`.
7. THE AI_Service SHALL perform no LLM call for any Job that has a valid AI Cache entry.

### Requirement 5: Caching

**User Story:** As an operator, I want identical scans to reuse earlier AI results, so that the same commit scanned twice costs one LLM call.

#### Acceptance Criteria

1. THE AI_Service SHALL compute the Cache Hash from the model name, the prompt template version, and the serialized Triage Set with its Code Snippets, and not from the Job ID or repository URL.
2. WHEN a Triage Result exists at `ai:cache:{hash}`, THE AI_Service SHALL store it on the Job Record with `cache_hit` true, set `ai_status` to `done`, and make no LLM call.
3. WHEN a Triage Result passes the Validator, THE AI_Service SHALL store it at `ai:cache:{hash}` with a TTL of `AI_CACHE_TTL_SECONDS` (default 604800).
4. THE AI_Service SHALL NOT cache a failed or invalid result.
5. WHEN a cached value cannot be parsed or fails the Validator, THE AI_Service SHALL ignore it and proceed with an LLM call.
6. WHEN the model name, the template version, or any sent Finding or Code Snippet differs, THE AI_Service SHALL compute a different Cache Hash.

### Requirement 6: Output Validation

**User Story:** As a security-conscious operator, I want all LLM output validated before storage, so that hostile or broken output cannot reach users as a trusted result.

#### Acceptance Criteria

1. THE Validator SHALL reject raw output larger than 64 KiB and raw output that is not a single JSON object matching the Triage Result schema.
2. THE Validator SHALL drop each item whose `finding_index` is not an integer within the Triage Set, whose `rank` is not a positive integer, or whose `explanation` is not a non-empty string.
3. THE Validator SHALL drop later items that repeat a `finding_index`, keeping the first.
4. THE Validator SHALL remove control characters other than newline and tab from every string and truncate each `explanation` to 600 characters.
5. THE Validator SHALL keep a `diff` only when it is at most 4096 bytes, is a syntactically valid unified diff, touches exactly one file whose path equals the Finding's `file`, uses no absolute path and no `..` segment, and changes only lines within the first-line to last-line range of that Finding's Code Snippet.
6. IF a `diff` fails the checks of criterion 5, THEN THE Validator SHALL drop the `diff` and keep the item with its `explanation`.
7. THE Validator SHALL drop every `diff` for a Finding that has no Code Snippet.
8. THE Validator SHALL emit items sorted by `rank` then `finding_index`.
9. IF the Validator yields zero items, THEN THE AI_Service SHALL set `ai_status` to `failed` with `ai_error` `invalid_output: no usable items`.
10. THE AI_Service SHALL NOT apply any diff, execute any output text, or fetch any URL found in the output.
11. FOR ALL Triage Results produced by the Validator, serializing to JSON and parsing back SHALL produce an equal Triage Result (round-trip property).
12. FOR ALL raw inputs, THE Validator SHALL either raise a validation error or return a Triage Result that satisfies criteria 2 to 8.

### Requirement 7: Failure Handling

**User Story:** As a client, I want a clear short AI failure reason that leaks nothing, so that I can tell whether the scan results are still usable.

#### Acceptance Criteria

1. IF AI triage fails, THEN THE AI_Service SHALL set `ai_status` to `failed` and `ai_error` to a string of the form `"<code>: <message>"` and leave the Job Status and `findings` unchanged.
2. THE AI_Service SHALL classify each failure as exactly one of `ai_unavailable`, `llm_timeout`, `llm_rate_limited`, `llm_error`, `invalid_output`, `internal_error`.
3. IF `LLM_API_KEY`, `LLM_BASE_URL`, or `LLM_MODEL` is empty or missing, THEN THE AI_Service SHALL start without error, keep running, and set `ai_status` to `failed` with `ai_error` `ai_unavailable: LLM not configured` for each Job it pops.
4. THE AI_Service SHALL limit `ai_error` to 200 characters and SHALL exclude from it the API key, the base URL, any filesystem path, any environment variable value, and any provider response body beyond the HTTP status code.
5. IF an unexpected exception occurs, THEN THE AI_Service SHALL set `ai_status` to `failed` with `internal_error: Internal error` and log the exception with the Job ID.
6. THE AI_Service SHALL set `ai_status` to `done` or `failed` for every Job it pops, and SHALL leave no popped Job in `running`.
7. WHEN the AI_Service starts, THE AI_Service SHALL set every Job found with `ai_status` `running` and a `started_at` older than 300 seconds back to `pending` and push its Job ID onto the AI Queue, scanning `job:*` keys with an incremental cursor.

### Requirement 8: API Changes

**User Story:** As a client, I want the status endpoint to return the AI result, so that the dashboard can show priorities, explanations, and diffs.

#### Acceptance Criteria

1. WHEN a client sends `GET /jobs/{job_id}` for an existing Job, THE API SHALL return the existing fields plus `ai_status`, `ai_error`, and `ai`.
2. WHEN a Job Record lacks the AI fields, THE API SHALL return `ai_status` null, `ai_error` null, and `ai` null.
3. THE API SHALL return `ai` exactly as stored, containing only the Triage Result fields, and SHALL NOT return any Code Snippet or the Snippet Key content.
4. THE API SHALL keep the existing response codes of the Status Endpoint (200, 404, 422, 503).
5. THE API SHALL NOT read the Snippet Key, call the LLM, or read repository content.
6. THE API SHALL return every AI string as JSON string data, and the dashboard SHALL render all AI text as plain text, never as HTML or executable markup.

### Requirement 9: Configuration and Secrets

**User Story:** As an operator, I want the LLM key confined to one service and one file, so that a leak is unlikely.

#### Acceptance Criteria

1. THE `.env` file SHALL be the only place that holds `LLM_API_KEY`, and `.env.example` SHALL list `LLM_API_KEY`, `LLM_BASE_URL`, `LLM_MODEL`, and `LLM_PROVIDER` with placeholder values only.
2. THE AI_Service SHALL be the only service whose environment contains `LLM_API_KEY`.
3. THE AI_Service SHALL NOT write `LLM_API_KEY` to any log, error string, Redis key, or response.
4. WHERE `LLM_BASE_URL` points to any OpenAI-compatible provider, THE AI_Service SHALL work without code changes other than the LLM Settings.
5. THE AI_Service SHALL read these optional settings with the stated defaults: `TRIAGE_MAX_FINDINGS` 20, `SNIPPET_CONTEXT_LINES` 3, `SNIPPET_MAX_BYTES` 2048, `LLM_MAX_INPUT_CHARS` 24000, `LLM_MAX_OUTPUT_TOKENS` 4000, `LLM_TIMEOUT_SECONDS` 60, `AI_CACHE_TTL_SECONDS` 604800.

### Requirement 10: AI Service Container Security

**User Story:** As a security-conscious operator, I want the AI service locked down, so that a compromise exposes as little as possible.

#### Acceptance Criteria

1. THE Docker Compose configuration SHALL define an `ai` service built from a separate small Python image in its own directory.
2. THE `ai` service SHALL run as a non-root user, set `read_only: true`, mount one `tmpfs` of at most 64 MiB, set `cap_drop` to `ALL`, and set `security_opt` to `no-new-privileges:true`.
3. THE `ai` service SHALL set a memory limit of 256 MiB, a CPU limit of 0.5, and a `pids_limit` of 100.
4. THE `ai` service SHALL publish no port, mount no host path, mount no Docker socket, and not use `env_file`.
5. THE `ai` service SHALL list in `environment` only `REDIS_URL` and the `LLM_*` variables through `${...}` interpolation, plus the optional settings of Requirement 9 criterion 5.
6. THE `ai` service SHALL attach to the `internal` network for Redis and to the `egress` network for the LLM, and SHALL declare `depends_on` the `redis` service with condition `service_healthy` and `restart: unless-stopped`.
7. THE AI_Service SHALL accept no inbound connections.

### Requirement 11: Observability

**User Story:** As an operator, I want structured logs without sensitive content, so that I can trace and cost each triage.

#### Acceptance Criteria

1. THE AI_Service SHALL log one JSON object per line to standard output with `timestamp`, `level`, `message`, and `job_id` when a Job is being processed.
2. WHEN `ai_status` changes, THE AI_Service SHALL log the `job_id`, the previous and new `ai_status`, and the failure code if any.
3. WHEN the AI_Service finishes a Job, THE AI_Service SHALL log whether the result was a cache hit, the LLM call latency in milliseconds, and the prompt and completion token counts when the provider returns them.
4. THE AI_Service SHALL NOT log the Prompt, any Code Snippet, any LLM output text, or `LLM_API_KEY`.

### Requirement 12: Testing

**User Story:** As a maintainer, I want offline automated tests for the safety-critical logic, so that regressions are caught without calling a real LLM.

#### Acceptance Criteria

1. THE test suite SHALL include unit tests and Hypothesis property-based tests (at least 100 examples each) for the Validator covering schema, index checks, duplicate handling, size caps, and diff path and line-range checks, including a property that arbitrary JSON or text input never yields an invalid Triage Result or an out-of-range diff.
2. THE test suite SHALL include Prompt builder tests covering delimiting, truncation and the dropped count, exclusion of secret Finding detail, and byte-identical output for equal inputs.
3. THE test suite SHALL include fakeredis cache tests asserting that a hit makes no LLM call, that the Cache Hash changes when the model, template version, or inputs change, and that failed results are not cached.
4. THE test suite SHALL include fakeredis tests with a fake LLM client covering success, timeout, 429 retry, 400 `response_format` fallback, malformed output, missing configuration, the atomic `pending` to `running` claim, TTL preservation, and the startup recovery of stale `running` Jobs.
5. THE test suite SHALL include Worker tests covering snippet bounds, top-K selection, no secret Finding snippets, redaction, skipping of non-text and symbolic-link files, the atomic `ai:queue` push, and the `skipped` path for zero Findings.
6. THE test suite SHALL include API tests for the new fields, including records without them and the absence of snippet data.
7. THE test suite SHALL include a test that parses `docker-compose.yml` and asserts the `ai` service properties of Requirement 10 and that `LLM_API_KEY` appears in no other service.
8. THE test suite SHALL perform no real network access and call no real LLM, except tests marked `integration` that are excluded from the default run.

## Impact Note

- **scan-worker** (`.kiro/specs/scan-worker/`, not modified by this spec): the Worker gains snippet capture (Requirement 2) and the atomic `ai:queue` push with `ai_status` (Requirement 1) in its final write. The Worker environment stays `REDIS_URL` only. The scan-worker spec and its tests need a follow-up update.
- **backend**: `JobRecord` and `JobStatusResponse` in `backend/app/models.py` gain `ai_status`, `ai_error`, and `ai`. Stage 1 and scan-worker tests that assert exact response bodies need updates.
- **docker-compose.yml**: new `ai` service; the existing compose test extends to it.
- **.env.example**: new LLM placeholder entries.

## Assumptions and Open Questions

### Assumptions

- **Separate AI service**: The `ai` service holds the only LLM key, because the Worker may hold no secret and the API should stay small. It reads only Redis data and has no repository access.
- **Hand-off**: A Redis list `ai:queue` pushed in the Worker's final transaction. The Job Status stays `completed`; `ai_status` tracks AI separately, so scan results are usable even if AI fails.
- **Snippets**: Stored in `job:{id}:snippets`, not in public Findings, and not returned by the API. Top 20 Findings, 3 lines of context each side, 2 KB per snippet. The diff range is limited to the snippet range.
- **HTTP client**: Plain `httpx` instead of the `openai` package, because OpenAI-compatible providers share one small JSON request shape and `httpx` is fewer dependencies and keeps the base URL and error handling under our control.
- **Missing key**: Marks the Job `failed` with `ai_unavailable`, rather than `skipped`, so the dashboard shows that AI did not run.
- **Zero-finding scans**: Skipped, with no AI summary.
- **Cache**: Keyed on content, not on Job or URL, with a 7 day TTL, longer than the 24 hour Job TTL.
- **Diffs are advisory**: The platform never applies them.
- **Prompt-injection**: Cannot be fully prevented. Mitigation is delimiting, a strict output schema, strict validation, plain-text rendering, and no tool use or URL fetching.

### Resolved decisions

1. `.env.example` uses neutral placeholders only: `LLM_BASE_URL=` (any OpenAI-compatible endpoint), `LLM_MODEL=`, and `LLM_API_KEY=` left empty. Real values live only in `.env`.
2. The defaults stay: K = 20 findings, 3 lines before and after each Finding, 2 KB per snippet.
3. Snippets are stored in Redis with the Job TTL and are never returned by the API.
4. A missing key sets `ai_status` to `failed` and `ai_error` to `ai_unavailable: LLM not configured`.
5. Zero-finding scans are `skipped` and make no AI call.

No open questions.
