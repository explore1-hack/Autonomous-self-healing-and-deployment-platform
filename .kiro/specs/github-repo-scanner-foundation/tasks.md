# Implementation Plan: GitHub Repository Scanner Foundation

## Overview

Build the FastAPI backend service with Redis persistence for Stage 1 of the GitHub Repository Scanner. The service exposes three endpoints (health check, job submission, job status retrieval), stores job records in Redis, and runs alongside Redis in Docker Compose. No scanning logic is included.

## Tasks

- [ ] 1. Set up project structure and dependencies
  - Create `backend/app/__init__.py` (empty)
  - Create `backend/requirements.txt` with pinned dependencies: `fastapi`, `uvicorn[standard]`, `redis[asyncio]`, `pydantic-settings`, `hypothesis`, `fakeredis[aioredis]`, `pytest`, `pytest-asyncio`, `httpx`
  - Create `backend/.dockerignore` excluding `__pycache__`, `*.pyc`, `*.pyo`, `.pytest_cache`, `.hypothesis`, `.env`, `*.md`, `.git`
  - Create `.env.example` at workspace root with `REDIS_URL=redis://redis:6379` and `API_PORT=8000`
  - _Requirements: 6.1, 6.3, 7.1_

- [ ] 2. Implement configuration module
  - [ ] 2.1 Create `backend/app/config.py`
    - Define `Settings(BaseSettings)` using pydantic-settings v2 with `model_config = SettingsConfigDict(env_file=".env")`
    - Declare `redis_url: str` with no default so a missing value raises `ValidationError`
    - _Requirements: 6.1, 6.2_

- [ ] 3. Implement data models
  - [ ] 3.1 Create `backend/app/models.py` with all Pydantic models
    - Implement `JobSubmitRequest` with `validate_github_url` field validator applying checks in this order: (0) reject non-ASCII or whitespace/control chars (ord < 32); (1) length > 200; (2) `urlparse`; (3) scheme != `"https"`; (4) netloc != `"github.com"`; (5) reject `parsed.query`, `parsed.fragment`, `parsed.params`; (6) strip optional `.git`; (7) `path.split("/")` without filtering empties must equal `["", owner, repo]`; (8) each segment matches `^[A-Za-z0-9_.\-]+$`; (9) each segment not `"."` or `".."`
    - Implement `JobRecord` with fields: `job_id: str`, `repo_url: str`, `status: str`, `created_at: str`
    - Implement `JobSubmitResponse` with `job_id: str`
    - Implement `ErrorResponse` with `error: str`
    - Implement `HealthResponse` with `status: str` and `redis: str`
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9, 2.10, 2.11, 2.12, 3.1, 3.2, 1.2, 1.3, 1.4_

  - [ ]* 3.2 Write property test for valid URL acceptance (Property 1)
    - **Property 1: Valid GitHub URLs are accepted**
    - Generate random `owner`/`repo` segments from `[A-Za-z0-9_.\-]+` (excluding `"."` and `".."`), test both with and without `.git` suffix; assert validator returns the input unchanged
    - Use `@settings(max_examples=100)` and tag `Feature: github-repo-scanner-foundation, Property 1: Valid GitHub URLs are accepted`
    - **Validates: Requirements 2.1, 3.3, 3.4**

  - [ ]* 3.3 Write property test for invalid URL rejection (Property 2)
    - **Property 2: Invalid GitHub URLs are rejected**
    - Generate strings with wrong scheme, non-github host, credentials, port, query string, fragment, semicolon params, extra/missing path segments, `"."` or `".."` segments, length > 200, trailing newline, trailing slash, doubled slashes, non-ASCII, embedded whitespace; assert validator raises `ValueError`
    - Use `@settings(max_examples=100)` and tag `Feature: github-repo-scanner-foundation, Property 2: Invalid GitHub URLs are rejected`
    - **Validates: Requirements 2.2, 2.3, 2.4**

- [ ] 4. Implement Redis repository
  - [ ] 4.1 Create `backend/app/repository.py`
    - Implement `RedisJobRepository.__init__` using `aioredis.from_url` with `decode_responses=True`, `socket_connect_timeout=2`, `socket_timeout=2`
    - Implement `save_and_enqueue`: use `pipeline(transaction=True)` to atomically `SET job:{job_id} EX 86400` and `RPUSH jobs:queue {job_id}`
    - Implement `get(job_id)`: fetch `job:{job_id}` and deserialize with `JobRecord.model_validate_json`; return `None` if missing
    - Implement `ping` and `close` methods
    - Define `JOB_TTL_SECONDS = 86400` and `JOBS_QUEUE_KEY = "jobs:queue"` as module constants
    - _Requirements: 3.2, 3.3, 3.4, 3.5, 4.1, 4.2, 5.2_

  - [ ]* 4.2 Write property test for 24-hour TTL (Property 7)
    - **Property 7: 24-hour TTL is set on job records**
    - Use `fakeredis.aioredis` and `TestClient`; submit a valid URL, then inspect the TTL of `job:{job_id}`; assert TTL is between 86340 and 86400 seconds
    - Use `@settings(max_examples=100)` and tag `Feature: github-repo-scanner-foundation, Property 7: 24-hour TTL`
    - **Validates: Requirements 3.3**

  - [ ]* 4.3 Write property test for job ID in jobs:queue exactly once (Property 8)
    - **Property 8: Job ID appears in jobs:queue exactly once**
    - Use `fakeredis.aioredis`; submit a valid URL, then inspect `jobs:queue` list; assert `job_id` appears exactly once
    - Use `@settings(max_examples=100)` and tag `Feature: github-repo-scanner-foundation, Property 8: Job ID in jobs:queue exactly once`
    - **Validates: Requirements 3.4**

- [ ] 5. Implement FastAPI application
  - [ ] 5.1 Create `backend/app/main.py` with `create_app()` factory
    - Load `Settings()` at the top of `create_app`; on `Exception`, log the error and call `sys.exit(1)`
    - Instantiate `RedisJobRepository` with `settings.redis_url`
    - Implement `lifespan` context manager: on startup, `await repo.ping()` — log and continue (do NOT exit) on `redis.exceptions.RedisError`; on shutdown, `await repo.close()`
    - Register `RequestValidationError` exception handler that flattens `{"detail": [...]}` into `{"error": "<first message>"}`
    - _Requirements: 5.1, 6.2_

  - [ ] 5.2 Implement `GET /health` endpoint
    - `await repo.ping()`; set `redis="ok"` on success or `redis="unavailable"` on `redis.exceptions.RedisError`
    - Always return HTTP 200 with `HealthResponse(status="ok", redis=redis_status)`
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5_

  - [ ] 5.3 Implement `POST /jobs` endpoint
    - Accept `JobSubmitRequest`; generate `job_id = str(uuid.uuid4())`; set `created_at` to current UTC in `"%Y-%m-%dT%H:%M:%SZ"` format
    - Build `JobRecord(job_id=..., repo_url=..., status="queued", created_at=...)` and call `repo.save_and_enqueue`
    - On `redis.exceptions.RedisError`, log and return `JSONResponse(503, {"error": "Service temporarily unavailable"})`
    - On success, return HTTP 202 with `JobSubmitResponse(job_id=job_id)`
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7_

  - [ ] 5.4 Implement `GET /jobs/{job_id}` endpoint
    - Validate `job_id` using `uuid.UUID(job_id, version=4)` and `str(val) != job_id`; return `JSONResponse(422, {"error": "..."})` on failure
    - Call `repo.get(job_id)`; on `redis.exceptions.RedisError` return 503; if `None` return 404 with `{"error": "Job '{job_id}' not found"}`; otherwise return the `JobRecord`
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 5.2, 5.3_

  - [ ]* 5.5 Write property test for job round-trip data integrity (Property 3)
    - **Property 3: Submitted job is retrievable with correct fields**
    - Use `fakeredis.aioredis` and `TestClient`; for random valid URLs, `POST /jobs` then `GET /jobs/{job_id}`; assert `job_id` matches, `repo_url` matches, `status == "queued"`, `created_at` is a valid ISO 8601 UTC timestamp
    - Use `@settings(max_examples=100)` and tag `Feature: github-repo-scanner-foundation, Property 3: Submitted job is retrievable with correct fields`
    - **Validates: Requirements 3.1, 3.2, 4.1, 4.2**

  - [ ]* 5.6 Write property test for job_id UUID v4 format (Property 4)
    - **Property 4: Submitted job IDs are valid UUID v4**
    - Use `fakeredis.aioredis`; submit random valid URLs; assert the returned `job_id` parses as UUID v4 and `str(uuid.UUID(job_id, version=4)) == job_id`
    - Use `@settings(max_examples=100)` and tag `Feature: github-repo-scanner-foundation, Property 4: Submitted job IDs are valid UUID v4`
    - **Validates: Requirements 3.1**

  - [ ]* 5.7 Write property test for non-existent job → 404 (Property 5)
    - **Property 5: Non-existent job IDs return 404 with error field**
    - Use `fakeredis.aioredis`; generate random UUID v4 strings not submitted to the service; assert `GET /jobs/{id}` returns 404 with an `error` field
    - Use `@settings(max_examples=100)` and tag `Feature: github-repo-scanner-foundation, Property 5: Non-existent job IDs return 404 with error field`
    - **Validates: Requirements 4.3, 4.4**

  - [ ]* 5.8 Write property test for malformed job_id → 422 (Property 6)
    - **Property 6: Malformed job IDs return 422**
    - Generate non-UUID strings (too short, wrong chars, non-v4 version bits); assert `GET /jobs/{id}` returns 422
    - Use `@settings(max_examples=100)` and tag `Feature: github-repo-scanner-foundation, Property 6: Malformed job IDs return 422`
    - **Validates: Requirements 4.5**

- [ ] 6. Checkpoint — Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [ ] 7. Write required unit tests
  - [ ] 7.1 Write unit tests for `GET /health`
    - Test: returns 200 `{"status":"ok","redis":"ok"}` when Redis is reachable
    - Test: returns 200 `{"status":"ok","redis":"unavailable"}` when Redis ping raises `RedisError`
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5_

  - [ ] 7.2 Write unit tests for `POST /jobs` validation failures
    - Test each invalid URL case returning 422 with `{"error":"..."}` (not `{"detail":...}`): trailing newline, trailing slash, doubled slash in path, query string, fragment, semicolon params component, non-ASCII character, embedded whitespace, wrong scheme (`http`, `git`), non-github host, length > 200, `"."` and `".."` as owner or repo
    - Test: missing `repo_url` field → 422 `{"error":"..."}`
    - _Requirements: 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9, 2.10, 2.11, 2.12_

  - [ ] 7.3 Write unit tests for `POST /jobs` Redis failure
    - Mock `repo.save_and_enqueue` to raise `redis.exceptions.RedisError`; assert response is 503 with an `error` field
    - _Requirements: 3.5, 5.2, 5.3_

  - [ ] 7.4 Write unit tests for `GET /jobs/{job_id}` Redis failure
    - Mock `repo.get` to raise `redis.exceptions.RedisError`; assert response is 503 with an `error` field
    - _Requirements: 5.2, 5.3_

  - [ ] 7.5 Write unit test for startup without `REDIS_URL`
    - Unset `REDIS_URL` from the environment; call `create_app()` (or invoke the entrypoint as a subprocess); assert a non-zero exit code and that an error is logged
    - _Requirements: 6.2_

  - [ ] 7.6 Write unit tests for Docker Compose file assertions
    - Parse `docker-compose.yml`; assert both `api` and `redis` services exist
    - Assert no service mounts the Docker socket
    - Assert the `api` service has `env_file` referencing `.env`
    - Assert the `api` service `depends_on` redis with `condition: service_healthy`
    - Assert the `redis` service healthcheck is configured (`redis-cli ping`, interval 5s, timeout 3s, retries 5)
    - Assert the `redis` service has no `ports` published to the host
    - _Requirements: 7.1, 7.2, 7.3, 7.4, 7.5, 7.7, 7.8_

- [ ] 8. Create Dockerfile and Docker Compose configuration
  - [ ] 8.1 Create `backend/Dockerfile`
    - `FROM python:3.11-slim`, set `WORKDIR /app`
    - `COPY requirements.txt .` then `RUN pip install --no-cache-dir -r requirements.txt`
    - `COPY . .`
    - `RUN useradd --no-create-home --shell /bin/false appuser` then `USER appuser`
    - `CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]`
    - _Requirements: 6.3, 7.1_

  - [ ] 8.2 Create or update `docker-compose.yml` at workspace root
    - Define `api` service: `build: ./backend`, `ports: ["${API_PORT:-8000}:8000"]`, `env_file: [.env]`, `depends_on: {redis: {condition: service_healthy}}`
    - Define `redis` service: `image: redis:7-alpine`, `command: redis-server --appendonly yes`, `expose: ["6379"]` (no host port), `volumes: [redis_data:/data]`, healthcheck with `redis-cli ping` (interval 5s, timeout 3s, retries 5)
    - Declare top-level `volumes: {redis_data:}`
    - _Requirements: 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7, 7.8_

- [ ] 9. Final checkpoint — Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for faster MVP
- Each task references specific requirements for traceability
- Property tests use `hypothesis` with `fakeredis.aioredis` for unit isolation (no live Redis required)
- Unit tests use `httpx` and FastAPI's `TestClient` (or `AsyncClient`)
- Checkpoints validate incremental progress before moving to the next phase
- The `validate_github_url` validator applies checks in a strict order; test cases must exercise each step independently

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1"] },
    { "id": 1, "tasks": ["2.1"] },
    { "id": 2, "tasks": ["3.1"] },
    { "id": 3, "tasks": ["3.2", "3.3", "4.1"] },
    { "id": 4, "tasks": ["4.2", "4.3", "5.1"] },
    { "id": 5, "tasks": ["5.2", "5.3", "5.4"] },
    { "id": 6, "tasks": ["5.5", "5.6", "5.7", "5.8"] },
    { "id": 7, "tasks": ["6"] },
    { "id": 8, "tasks": ["7.1", "7.2", "7.3", "7.4", "7.5", "7.6", "8.1", "8.2"] },
    { "id": 9, "tasks": ["9"] }
  ]
}
```
