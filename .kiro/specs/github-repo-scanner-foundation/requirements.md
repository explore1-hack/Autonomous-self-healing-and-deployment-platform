# Requirements Document

## Introduction

This document covers Stage 1 of the GitHub Repository Scanner foundation: a FastAPI backend service that accepts GitHub repository URLs for scanning jobs, persists job records in Redis, and exposes endpoints to submit jobs and query their status. No scanning logic is included in this stage. The service runs alongside Redis via Docker Compose.

## Glossary

- **API**: The FastAPI application that exposes HTTP endpoints to clients.
- **Job**: A record representing a submitted scan request, identified by a UUID v4 job ID and stored in Redis.
- **Job ID**: A UUID v4 string uniquely identifying a Job.
- **Job Status**: One of four values — `"queued"`, `"running"`, `"completed"`, or `"failed"` — indicating the current processing state of a Job.
- **GitHub URL**: A string matching the format `https://github.com/{owner}/{repo}` (with an optional `.git` suffix), where `{owner}` and `{repo}` are non-empty path segments containing only alphanumeric characters, hyphens, underscores, or dots.
- **Redis**: The in-memory data store used for Job persistence and the job queue in this stage.
- **Job Queue**: The Redis list stored at key `jobs:queue` from which workers consume Job IDs.
- **Health Endpoint**: The `GET /health` endpoint that reports API liveness and Redis connectivity.
- **Submit Endpoint**: The `POST /jobs` endpoint that validates a GitHub URL, creates a Job, and enqueues it.
- **Status Endpoint**: The `GET /jobs/{job_id}` endpoint that retrieves a Job record by Job ID.
- **Docker Compose**: The container orchestration configuration that runs the API and Redis together.
- **.env**: The environment variable file that holds secrets and runtime configuration values.

## Requirements

### Requirement 1: Health Endpoint

**User Story:** As an operator, I want a health endpoint, so that I can verify the API is running and inspect dependency status before routing traffic to it.

#### Acceptance Criteria

1. WHEN a client sends `GET /health`, THE API SHALL respond with HTTP 200.
2. WHEN a client sends `GET /health`, THE API SHALL return a JSON body containing a `status` field with the value `"ok"`.
3. WHEN a client sends `GET /health` and Redis is reachable, THE API SHALL include a `redis` field with the value `"ok"` in the JSON response body.
4. WHEN a client sends `GET /health` and Redis is not reachable, THE API SHALL include a `redis` field with the value `"unavailable"` in the JSON response body.
5. WHEN a client sends `GET /health`, THE API SHALL respond with HTTP 200 regardless of Redis connectivity status.

---

### Requirement 2: Job Submission — URL Validation

**User Story:** As a client, I want the API to reject malformed GitHub URLs at submission time, so that only structurally valid repository URLs enter the system.

#### Acceptance Criteria

1. WHEN a client sends `POST /jobs` with a `repo_url` that fully matches `https://github.com/{owner}/{repo}` (with an optional `.git` suffix), where `{owner}` and `{repo}` each consist only of alphanumeric characters, hyphens, underscores, or dots, THE API SHALL accept the request and proceed to job creation.
2. WHEN a client sends `POST /jobs` with a `repo_url` whose total length exceeds 200 characters, THE API SHALL respond with HTTP 422.
3. WHEN a client sends `POST /jobs` with a `repo_url` that uses any scheme other than `https` (e.g., `http`, `git`), THE API SHALL respond with HTTP 422.
4. WHEN a client sends `POST /jobs` with a `repo_url` whose host is not exactly `github.com`, THE API SHALL respond with HTTP 422.
5. WHEN a client sends `POST /jobs` with a `repo_url` that contains userinfo (credentials) in the URL, THE API SHALL respond with HTTP 422.
6. WHEN a client sends `POST /jobs` with a `repo_url` that contains a port number, THE API SHALL respond with HTTP 422.
7. WHEN a client sends `POST /jobs` with a `repo_url` that contains a query string, THE API SHALL respond with HTTP 422.
8. WHEN a client sends `POST /jobs` with a `repo_url` that contains a fragment, THE API SHALL respond with HTTP 422.
9. WHEN a client sends `POST /jobs` with a `repo_url` whose path contains more or fewer than exactly two segments (after stripping an optional `.git` suffix), THE API SHALL respond with HTTP 422.
10. WHEN a client sends `POST /jobs` with a `repo_url` where the `{owner}` or `{repo}` segment is `"."` or `".."`, THE API SHALL respond with HTTP 422.
11. WHEN a client sends `POST /jobs` with a `repo_url` that does not satisfy any of the above acceptance criteria, THE API SHALL return a JSON body containing an `error` field describing the validation failure.
12. WHEN a client sends `POST /jobs` with a missing or empty `repo_url` field, THE API SHALL respond with HTTP 422.

---

### Requirement 3: Job Submission — Job Creation

**User Story:** As a client, I want a unique job ID returned on submission, so that I can track the job status later.

#### Acceptance Criteria

1. WHEN a client sends `POST /jobs` with a valid `repo_url`, THE API SHALL generate a Job ID as a UUID v4 string.
2. WHEN a client sends `POST /jobs` with a valid `repo_url`, THE API SHALL store a Job record in Redis containing the Job ID, the submitted `repo_url`, a `status` field set to `"queued"`, and a `created_at` field set to the current UTC timestamp in ISO 8601 format.
3. WHEN a client sends `POST /jobs` with a valid `repo_url`, THE API SHALL set the Job record in Redis to expire automatically after 24 hours.
4. WHEN a client sends `POST /jobs` with a valid `repo_url`, THE API SHALL push the Job ID onto the Redis list at key `jobs:queue` after storing the Job record.
5. IF the push to `jobs:queue` fails due to a Redis error, THEN THE API SHALL respond with HTTP 503.
6. WHEN a client sends `POST /jobs` with a valid `repo_url`, THE API SHALL respond with HTTP 202.
7. WHEN a client sends `POST /jobs` with a valid `repo_url`, THE API SHALL return a JSON body containing the `job_id` field.

---

### Requirement 4: Job Status Retrieval

**User Story:** As a client, I want to retrieve the current status of a submitted job by its ID, so that I can poll for updates.

#### Acceptance Criteria

1. WHEN a client sends `GET /jobs/{job_id}` and a Job record with that Job ID exists in Redis, THE API SHALL respond with HTTP 200.
2. WHEN a client sends `GET /jobs/{job_id}` and a Job record with that Job ID exists in Redis, THE API SHALL return a JSON body containing the `job_id`, `repo_url`, `status`, and `created_at` fields from the stored record.
3. WHEN a client sends `GET /jobs/{job_id}` and no Job record with that Job ID exists in Redis, THE API SHALL respond with HTTP 404.
4. WHEN a client sends `GET /jobs/{job_id}` and no Job record with that Job ID exists in Redis, THE API SHALL return a JSON body containing an `error` field indicating the job was not found.
5. WHEN a client sends `GET /jobs/{job_id}` with a `job_id` path parameter that is not a valid UUID v4 format, THE API SHALL respond with HTTP 422.

---

### Requirement 5: Redis Connectivity

**User Story:** As an operator, I want the API to surface Redis connection failures clearly, so that infrastructure problems are diagnosed quickly.

#### Acceptance Criteria

1. IF the API cannot establish a connection to Redis on startup, THEN THE API SHALL log an error message identifying the connection failure and SHALL continue starting up and accepting requests.
2. IF a Redis operation fails during a request, THEN THE API SHALL respond with HTTP 503.
3. IF a Redis operation fails during a request, THEN THE API SHALL return a JSON body containing an `error` field describing a service unavailability condition.

---

### Requirement 6: Configuration and Secrets

**User Story:** As an operator, I want all secrets and runtime configuration supplied via environment variables, so that credentials are never embedded in source code or images.

#### Acceptance Criteria

1. THE API SHALL read the Redis connection URL exclusively from an environment variable named `REDIS_URL`.
2. IF the `REDIS_URL` environment variable is not set at startup, THEN THE API SHALL log an error and exit with a non-zero status code.
3. THE API SHALL not contain any hard-coded credentials, connection strings, or secrets in source files or Docker images.

---

### Requirement 7: Docker Compose Orchestration

**User Story:** As a developer, I want a single Docker Compose command to start the full stack, so that local setup requires no manual service configuration.

#### Acceptance Criteria

1. THE Docker Compose configuration SHALL define a service for the API and a service for Redis.
2. WHEN `docker compose up` is executed, THE Docker Compose configuration SHALL start the API service and the Redis service together.
3. THE Docker Compose configuration SHALL not mount the Docker socket into any container.
4. THE API service in Docker Compose SHALL receive `REDIS_URL` via an environment variable sourced from the `.env` file.
5. THE Docker Compose configuration SHALL expose the API on a host port configurable via an environment variable, with a default of `8000`.
6. THE Redis service in Docker Compose SHALL be configured with append-only persistence (`appendonly yes`).
7. THE Redis service in Docker Compose SHALL use a named Docker volume to persist data across container restarts.
8. THE Redis service in Docker Compose SHALL NOT publish any ports to the host, and SHALL be accessible only within the Docker Compose network.
