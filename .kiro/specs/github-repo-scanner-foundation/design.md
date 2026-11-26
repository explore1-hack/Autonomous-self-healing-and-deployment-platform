# Design Document

## Overview

The GitHub Repository Scanner Foundation is a FastAPI backend service providing three HTTP endpoints — health check, job submission, and job status retrieval — backed by Redis for job persistence. The service runs alongside Redis in Docker Compose. No scanning logic is included in this stage; the service only accepts, stores, and reports on scan jobs.

The implementation uses Python 3.11 with FastAPI for the HTTP layer, `redis-py` for Redis access, `pydantic` for request/response validation, and standard library `uuid` for Job ID generation.

---

## Architecture

```
Client
  │
  ▼
FastAPI Application (uvicorn)
  ├── GET  /health           → HealthHandler
  ├── POST /jobs             → JobSubmitHandler
  │     └── URL validator (parse-based)
  │     └── UUID v4 generator
  │     └── RedisJobRepository (write)
  └── GET  /jobs/{job_id}   → JobStatusHandler
        └── UUID v4 validator
        └── RedisJobRepository (read)

RedisJobRepository
  └── redis.Redis (async via redis-py[asyncio])
        └── Redis service (Docker Compose)

Configuration
  └── pydantic-settings → reads REDIS_URL from environment
```

The application is structured as a single FastAPI app with three route handlers. All Redis access goes through a repository class (`RedisJobRepository`) that isolates the data layer from the HTTP layer. Configuration is loaded at startup via `pydantic-settings`; a missing `REDIS_URL` causes a startup failure before the server begins accepting requests.

---

## Components and Interfaces

### 1. `app/config.py` — Configuration

Loads environment variables using `pydantic-settings`. Reads `REDIS_URL` and raises a `ValidationError` (causing a logged error and non-zero exit) if it is absent.

```python
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    redis_url: str  # Required; no default

    model_config = SettingsConfigDict(env_file=".env")
```

A module-level `settings = Settings()` call is imported by the application entrypoint. If `REDIS_URL` is not set, `pydantic` raises `ValidationError` before the server starts; the entrypoint catches this, logs the error, and calls `sys.exit(1)`. This uses the pydantic-settings v2 API (`SettingsConfigDict`) rather than the legacy inner `class Config`.

### 2. `app/models.py` — Data Models

Pydantic models for request validation and response serialization.

```python
import re
from urllib.parse import urlparse
from pydantic import BaseModel, field_validator

_SEGMENT_RE = re.compile(r'^[A-Za-z0-9_.\-]+$')

class JobSubmitRequest(BaseModel):
    repo_url: str

    @field_validator("repo_url")
    @classmethod
    def validate_github_url(cls, v: str) -> str:
        # 0. Reject any whitespace, control characters, or non-ASCII characters
        if not v.isascii() or any(c.isspace() or ord(c) < 32 for c in v):
            raise ValueError("repo_url must not contain whitespace, control characters, or non-ASCII characters")
        # 1. Length check
        if len(v) > 200:
            raise ValueError("repo_url must not exceed 200 characters")
        # 2. Parse the URL
        parsed = urlparse(v)
        # 3. Scheme must be exactly "https"
        if parsed.scheme != "https":
            raise ValueError("repo_url must use the https scheme")
        # 4. Host must be exactly "github.com" — no port, no userinfo
        if parsed.netloc != "github.com":
            raise ValueError("repo_url host must be exactly github.com (no port, no credentials)")
        # 5. Reject any query string, fragment, or params
        if parsed.query:
            raise ValueError("repo_url must not contain a query string")
        if parsed.fragment:
            raise ValueError("repo_url must not contain a fragment")
        if parsed.params:
            raise ValueError("repo_url must not contain path parameters (semicolon)")
        # 6. Parse the URL path
        # 7. Strip optional trailing .git
        path = parsed.path
        if path.endswith(".git"):
            path = path[:-4]
        # 8. Require the path to be exactly '/owner/repo' — no trailing slash, no doubled slashes
        parts = path.split("/")
        # A valid path splits as ["", "owner", "repo"] — exactly 3 parts, first is empty (leading slash)
        if len(parts) != 3 or parts[0] != "":
            raise ValueError("repo_url path must be exactly /owner/repo with no trailing slash or doubled slashes")
        owner, repo = parts[1], parts[2]
        if not owner or not repo:
            raise ValueError("repo_url owner and repo must be non-empty")
        # 9 & 10. Validate each segment's characters and disallow "." and ".."
        for name, seg in (("owner", owner), ("repo", repo)):
            if not _SEGMENT_RE.match(seg):
                raise ValueError(
                    f"{name} segment must contain only alphanumeric characters, "
                    "hyphens, underscores, or dots"
                )
            if seg in (".", ".."):
                raise ValueError(f"{name} segment may not be '.' or '..'")
        return v

class JobRecord(BaseModel):
    job_id: str
    repo_url: str
    status: str  # "queued" | "running" | "completed" | "failed"
    created_at: str  # ISO 8601 UTC timestamp, e.g. "2024-01-15T12:00:00Z"

class JobSubmitResponse(BaseModel):
    job_id: str

class ErrorResponse(BaseModel):
    error: str

class HealthResponse(BaseModel):
    status: str
    redis: str  # "ok" or "unavailable"
```

The validator applies checks in this order: (0) a pre-parse guard that rejects any string containing whitespace, control characters (ASCII < 32), or non-ASCII characters — this runs before `urlparse` to avoid ambiguous parsing of such inputs; (1) a 200-character length cap; (2–4) scheme, host, and netloc validation via `urlparse`; (5) explicit rejection of any query string, fragment, or semicolon params component that `urlparse` may have parsed out; (7–8) stripping the optional `.git` suffix and then splitting the path without discarding empty segments — a valid path produces exactly `["", "owner", "repo"]`, which correctly rejects trailing slashes (4 parts), doubled slashes (empty middle segment), and paths with extra depth; (9–10) per-segment character set and `.`/`..` checks.

FastAPI's default 422 response body (`{"detail": [...]}`) is overridden by a custom `RequestValidationError` exception handler (see `app/main.py`) so that **all** 422 responses — including those for missing or malformed fields — return `{"error": "<message>"}` consistently. The `error` field in `ErrorResponse` is populated by exception handlers.

### 3. `app/repository.py` — Redis Job Repository

Encapsulates all Redis access. Uses `redis.asyncio` for non-blocking I/O.

```python
import redis.asyncio as aioredis
from app.models import JobRecord

JOB_TTL_SECONDS = 86400  # 24 hours
JOBS_QUEUE_KEY = "jobs:queue"

class RedisJobRepository:
    def __init__(self, redis_url: str):
        self._client = aioredis.from_url(
            redis_url,
            decode_responses=True,
            socket_connect_timeout=2,  # seconds; prevents indefinite hang on connect
            socket_timeout=2,          # seconds; prevents indefinite hang on read/write
        )

    async def save_and_enqueue(self, record: JobRecord) -> None:
        """Store the job record and enqueue its ID atomically via a pipeline."""
        async with self._client.pipeline(transaction=True) as pipe:
            pipe.set(
                f"job:{record.job_id}",
                record.model_dump_json(),
                ex=JOB_TTL_SECONDS,
            )
            pipe.rpush(JOBS_QUEUE_KEY, record.job_id)
            await pipe.execute()

    async def get(self, job_id: str) -> JobRecord | None:
        raw = await self._client.get(f"job:{job_id}")
        if raw is None:
            return None
        return JobRecord.model_validate_json(raw)

    async def ping(self) -> None:
        await self._client.ping()

    async def close(self) -> None:
        await self._client.aclose()
```

`save_and_enqueue` uses a Redis pipeline in atomic mode (`transaction=True`) so the `SET` (with 24-hour TTL) and `RPUSH` are executed as a single atomic unit — either both succeed or neither does. The `socket_connect_timeout` and `socket_timeout` arguments (both 2 seconds) prevent the client from hanging indefinitely when Redis is slow or unreachable, ensuring timely 503 responses. If the pipeline raises `redis.RedisError`, it propagates to the route handler, which catches it and returns HTTP 503.

### 4. `app/main.py` — FastAPI Application

```python
import logging
import sys
import uuid
from contextlib import asynccontextmanager

import redis.exceptions
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.config import Settings
from app.models import (
    ErrorResponse, HealthResponse,
    JobRecord, JobSubmitRequest, JobSubmitResponse,
)
from app.repository import RedisJobRepository

logger = logging.getLogger(__name__)

def create_app() -> FastAPI:
    try:
        settings = Settings()
    except Exception as exc:
        logging.basicConfig(level=logging.ERROR)
        logger.error("Configuration error: %s", exc)
        sys.exit(1)

    repo = RedisJobRepository(settings.redis_url)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # Startup
        try:
            await repo.ping()
        except redis.exceptions.RedisError as exc:
            logger.error("Redis connection failed on startup: %s", exc)
            # Allow startup to continue; requests will return 503 on failure
        yield
        # Shutdown
        await repo.close()

    app = FastAPI(lifespan=lifespan)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Flatten FastAPI's default {"detail": [...]} into {"error": "..."}
        errors = exc.errors()
        message = errors[0]["msg"] if errors else "Validation error"
        return JSONResponse(status_code=422, content={"error": message})

    @app.get("/health", response_model=HealthResponse)
    async def health():
        try:
            await repo.ping()
            redis_status = "ok"
        except redis.exceptions.RedisError:
            redis_status = "unavailable"
        return HealthResponse(status="ok", redis=redis_status)

    @app.post("/jobs", response_model=JobSubmitResponse, status_code=202)
    async def submit_job(request: JobSubmitRequest):
        from datetime import datetime, timezone
        job_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        record = JobRecord(
            job_id=job_id,
            repo_url=request.repo_url,
            status="queued",
            created_at=created_at,
        )
        try:
            await repo.save_and_enqueue(record)
        except redis.exceptions.RedisError as exc:
            logger.error("Redis error on job submit: %s", exc)
            return JSONResponse(
                status_code=503,
                content={"error": "Service temporarily unavailable"},
            )
        return JobSubmitResponse(job_id=job_id)

    @app.get(
        "/jobs/{job_id}",
        response_model=JobRecord,
        responses={
            404: {"model": ErrorResponse},
            422: {"model": ErrorResponse},
            503: {"model": ErrorResponse},
        },
    )
    async def get_job_status(job_id: str):
        # Validate UUID v4 format
        try:
            val = uuid.UUID(job_id, version=4)
            if str(val) != job_id:
                raise ValueError
        except ValueError:
            return JSONResponse(
                status_code=422,
                content={"error": f"job_id '{job_id}' is not a valid UUID v4"},
            )
        try:
            record = await repo.get(job_id)
        except redis.exceptions.RedisError as exc:
            logger.error("Redis error on job status lookup: %s", exc)
            return JSONResponse(
                status_code=503,
                content={"error": "Service temporarily unavailable"},
            )
        if record is None:
            return JSONResponse(
                status_code=404,
                content={"error": f"Job '{job_id}' not found"},
            )
        return record

    return app

app = create_app()
```

### 5. `Dockerfile` — API Container

```dockerfile
FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN useradd --no-create-home --shell /bin/false appuser
USER appuser

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
```

The image does not expose the Docker socket and contains no credentials. The `useradd` step creates a non-root user (`appuser`) after dependencies are installed; `USER appuser` ensures the process runs without root privileges.

### 7. `backend/.dockerignore` — Build Context Exclusions

```
__pycache__
*.pyc
*.pyo
.pytest_cache
.hypothesis
.env
*.md
.git
```

Excluding these keeps the build context small and avoids leaking sensitive or unnecessary files into the image:
- `__pycache__`, `*.pyc`, `*.pyo` — Python bytecode artifacts; regenerated inside the container at runtime.
- `.pytest_cache`, `.hypothesis` — test runner caches that have no place in a production image.
- `.env` — contains secrets (e.g. `REDIS_URL`); must never be copied into the image.
- `*.md` — documentation files add size with no runtime value.
- `.git` — version control metadata; large and irrelevant inside the container.

---

### 8. `docker-compose.yml` — Orchestration

```yaml
services:
  api:
    build: ./backend
    ports:
      - "${API_PORT:-8000}:8000"
    env_file:
      - .env
    depends_on:
      redis:
        condition: service_healthy

  redis:
    image: redis:7-alpine
    command: redis-server --appendonly yes
    expose:
      - "6379"
    volumes:
      - redis_data:/data
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 5s
      timeout: 3s
      retries: 5

volumes:
  redis_data:
```

No Docker socket mount. `REDIS_URL` is supplied from `.env` to the API container. `API_PORT` defaults to `8000` when not set. An `.env.example` file is provided alongside the compose file as a template, containing `REDIS_URL=redis://redis:6379` and `API_PORT=8000`; developers should copy it to `.env` before running `docker compose up`. The API service waits for Redis to pass its healthcheck (`redis-cli ping`) before starting, preventing connection errors during startup. The `command: redis-server --appendonly yes` enables AOF persistence directly. The `redis_data` named volume mounts to `/data` (Redis's default data directory) so job records survive container restarts.

---

## Data Models

### Job Record (stored in Redis)

Each job is serialized as a JSON string and stored at the Redis key `job:{job_id}` with a 24-hour TTL (`SET … EX 86400`). After the record is stored, the job ID is appended to the `jobs:queue` Redis list via `RPUSH jobs:queue {job_id}`.

| Field        | Type   | Description                                                    |
|--------------|--------|----------------------------------------------------------------|
| `job_id`     | string | UUID v4; generated at submission time                          |
| `repo_url`   | string | Validated GitHub URL from the request                          |
| `status`     | string | One of `"queued"`, `"running"`, `"completed"`, or `"failed"`  |
| `created_at` | string | ISO 8601 UTC timestamp (e.g. `"2024-01-15T12:00:00Z"`)        |

### Health Response

| Field    | Type   | Description                                      |
|----------|--------|--------------------------------------------------|
| `status` | string | Always `"ok"`                                    |
| `redis`  | string | `"ok"` if Redis is reachable, `"unavailable"` otherwise |

---

## Interfaces

### `GET /health`

**Response (200)**
```json
{ "status": "ok", "redis": "ok" }
```

```json
{ "status": "ok", "redis": "unavailable" }
```

### `POST /jobs`

**Request body**
```json
{ "repo_url": "https://github.com/owner/repo" }
```

**Response (202)**
```json
{ "job_id": "550e8400-e29b-41d4-a716-446655440000" }
```

**Response (422)**
```json
{ "error": "repo_url must match https://github.com/{owner}/{repo}[.git] ..." }
```

### `GET /jobs/{job_id}`

**Response (200)**
```json
{
  "job_id": "550e8400-e29b-41d4-a716-446655440000",
  "repo_url": "https://github.com/owner/repo",
  "status": "queued",
  "created_at": "2024-01-15T12:00:00Z"
}
```

**Response (404)**
```json
{ "error": "Job '550e8400-...' not found" }
```

**Response (422)**
```json
{ "error": "job_id 'not-a-uuid' is not a valid UUID v4" }
```

**Response (503)**
```json
{ "error": "Service temporarily unavailable" }
```

---

## Error Handling

| Scenario                                   | HTTP Status | Response body field |
|--------------------------------------------|-------------|---------------------|
| Invalid `repo_url` format                  | 422         | `error`             |
| Missing `repo_url` field                   | 422         | `error`             |
| Invalid `job_id` format (not UUID v4)      | 422         | `error`             |
| Job not found in Redis                     | 404         | `error`             |
| Redis operation fails                      | 503         | `error`             |
| `REDIS_URL` env var missing at startup     | exit(1)     | logged              |
| Redis unreachable at startup               | logged      | —                   |

A custom `RequestValidationError` exception handler is registered on the app. It converts FastAPI's default `{"detail": [...]}` structure into `{"error": "<message>"}`. This means **all** 422 responses — including those for missing fields, wrong types, and body parse failures — return a consistent `{"error": "..."}` body. Manually returned 422 `JSONResponse` instances (e.g., malformed job ID) already use the `{"error": "..."}` shape directly.

---

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Valid GitHub URLs are accepted

*For any* string of the form `https://github.com/{owner}/{repo}` where `{owner}` and `{repo}` are non-empty strings composed only of alphanumeric characters, hyphens, underscores, or dots (and are not `"."` or `".."`), submitting a `POST /jobs` request with that URL — both with and without the optional `.git` suffix — SHALL return HTTP 202 and a `job_id` field in the response body.

**Validates: Requirements 2.1, 3.3, 3.4**

### Property 2: Invalid GitHub URLs are rejected

*For any* string that does not match the pattern `https://github.com/{owner}/{repo}` with the required character set (wrong scheme, missing segments, disallowed characters, or empty segments), submitting a `POST /jobs` request with that string as `repo_url` SHALL return HTTP 422 and a response body containing an `error` field.

**Validates: Requirements 2.2, 2.3, 2.4**

### Property 3: Submitted job is retrievable with correct fields

*For any* valid GitHub URL, after a successful `POST /jobs` submission, a subsequent `GET /jobs/{job_id}` request using the returned `job_id` SHALL return HTTP 200 with a JSON body where `job_id` matches the submitted value, `repo_url` matches the submitted URL, `status` equals `"queued"`, and `created_at` is present and is a valid ISO 8601 UTC timestamp.

**Validates: Requirements 3.1, 3.2, 4.1, 4.2**

### Property 4: Submitted job IDs are valid UUID v4

*For any* valid GitHub URL submitted via `POST /jobs`, the `job_id` returned in the response SHALL be a string that is a valid UUID v4 (matches the standard UUID v4 format and version bits).

**Validates: Requirements 3.1**

### Property 5: Non-existent job IDs return 404 with error field

*For any* UUID v4 string that was not previously returned by a `POST /jobs` submission, a `GET /jobs/{job_id}` request using that UUID SHALL return HTTP 404 and a response body containing an `error` field.

**Validates: Requirements 4.3, 4.4**

### Property 6: Malformed job IDs return 422

*For any* string that is not a valid UUID v4 format (e.g., non-hex characters, wrong length, wrong version), a `GET /jobs/{job_id}` request using that string SHALL return HTTP 422.

**Validates: Requirements 4.5**

### Property 7: 24-hour TTL is set on job records

*For any* valid GitHub URL, after a successful `POST /jobs` submission, the Redis key `job:{job_id}` SHALL have a TTL between 86340 and 86400 seconds (allowing for sub-second execution time).

**Validates: Requirements 3.3**

### Property 8: Job ID appears in jobs:queue exactly once

*For any* valid GitHub URL, after a successful `POST /jobs` submission, the Redis list at `jobs:queue` SHALL contain the returned `job_id` exactly once. Because `save_and_enqueue` uses a pipeline in atomic mode (`transaction=True`), the `SET` and `RPUSH` are executed as a single atomic unit — no partial state can exist where the record is stored but the queue entry is absent (or vice versa).

**Validates: Requirements 3.4**


---

## Testing Strategy

### Dual Testing Approach

Both example-based unit tests and property-based tests are used. Unit tests cover fixed scenarios (startup behavior, specific error conditions, Docker Compose configuration). Property-based tests cover the universal properties above across a wide range of generated inputs.

### Property-Based Tests

Use `hypothesis` as the PBT library. Each property maps to one test with at least 100 iterations.

| Property | Library | Generators |
|---|---|---|
| P1 — Valid URLs accepted | hypothesis | Random owner/repo strings from `[A-Za-z0-9_.\-]+` (excluding `'.'` and `'..'`), tested both with and without `.git` suffix |
| P2 — Invalid URLs rejected | hypothesis | Strings with wrong scheme (e.g. `http`, `git`), non-github host, credentials in URL (`user:pass@github.com`), port in URL (`github.com:443`), query string (`?foo=bar`, e.g. `https://github.com/owner/repo?foo=bar`), fragment (`#section`, e.g. `https://github.com/owner/repo#section`), semicolon params component (`https://github.com/owner/repo;param`), extra path segments, too few segments, `.` or `..` as owner or repo, length > 200, trailing newline (`"https://github.com/owner/repo\n"`), trailing slash (`"https://github.com/owner/repo/"`), doubled slashes (`"https://github.com//owner/repo"`, `"https://github.com/owner//repo"`), non-ASCII characters embedded in the string, whitespace or control characters embedded in the string |
| P3 — Job round-trip data integrity | hypothesis | Random valid URLs; submit then retrieve; assert all fields including `created_at` |
| P4 — job_id is UUID v4 | hypothesis | Random valid URLs; check returned id |
| P5 — Non-existent job → 404 | hypothesis | Random UUID v4 strings not in Redis |
| P6 — Malformed job_id → 422 | hypothesis | Non-UUID strings (too short, wrong chars, non-v4 version) |
| P7 — 24-hour TTL | hypothesis | Random valid URLs; submit then check Redis TTL via `fakeredis` |
| P8 — Job ID in jobs:queue exactly once | hypothesis | Random valid URLs; submit then inspect `jobs:queue` list via `fakeredis` |

Property tests run against the FastAPI `TestClient` with `fakeredis.aioredis` for unit isolation.

### Unit / Integration Tests

- `GET /health` returns 200 `{"status": "ok", "redis": "ok"}` when Redis is reachable (smoke).
- `GET /health` returns 200 `{"status": "ok", "redis": "unavailable"}` when Redis is not reachable.
- `POST /jobs` with missing `repo_url` returns 422 with `{"error": "..."}` (not `{"detail": ...}`).
- `POST /jobs` with valid URL when Redis is mocked to fail returns 503 with `error` field.
- `GET /jobs/{job_id}` when Redis is mocked to fail returns 503 with `error` field.
- Startup without `REDIS_URL` logs error and exits with non-zero status code.
- Docker Compose file has both `api` and `redis` services, no socket mount, `env_file` wired to `.env`, port default of `8000`, Redis healthcheck configured, API `depends_on` with `condition: service_healthy`.
- `POST /jobs` with `repo_url` containing a trailing newline returns 422 with `{"error": "..."}`.
- `POST /jobs` with `repo_url` containing a trailing slash (e.g. `https://github.com/owner/repo/`) returns 422 with `{"error": "..."}`.
- `POST /jobs` with `repo_url` containing doubled slashes in the path returns 422 with `{"error": "..."}`.
- `POST /jobs` with `repo_url` containing a query string returns 422 with `{"error": "..."}`.
- `POST /jobs` with `repo_url` containing a fragment returns 422 with `{"error": "..."}`.
- `POST /jobs` with `repo_url` containing a semicolon params component returns 422 with `{"error": "..."}`.
- `POST /jobs` with `repo_url` containing a non-ASCII character returns 422 with `{"error": "..."}`.
- `POST /jobs` with `repo_url` containing embedded whitespace returns 422 with `{"error": "..."}`.

### Test Configuration

- Property tests: minimum 100 iterations (`@settings(max_examples=100)`).
- Tag format: `Feature: github-repo-scanner-foundation, Property {N}: {property_title}`.
- Use `fakeredis.aioredis` for unit-level property tests to avoid external dependency.
- Run integration tests against the real Docker Compose stack for end-to-end verification.
