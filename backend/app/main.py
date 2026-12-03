import logging
import sys
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

import redis.exceptions
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.config import Settings
from app.models import (
    ErrorResponse,
    HealthResponse,
    JobRecord,
    JobStatusResponse,
    JobSubmitRequest,
    JobSubmitResponse,
)
from app.repository import RedisJobRepository

logger = logging.getLogger(__name__)


def create_app() -> FastAPI:
    # 1. Load settings — exit on missing REDIS_URL
    try:
        settings = Settings()
    except Exception as exc:
        logging.basicConfig(level=logging.ERROR)
        logger.error("Configuration error: %s", exc)
        sys.exit(1)

    # 2. Build repository
    repo = RedisJobRepository(settings.redis_url)

    # 3. Lifespan context manager
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # Startup: attempt ping, log on failure, do NOT exit
        try:
            await repo.ping()
        except redis.exceptions.RedisError as exc:
            logger.error("Redis connection failed on startup: %s", exc)
        yield
        # Shutdown: close the connection pool
        await repo.close()

    # 4. Build app
    app = FastAPI(lifespan=lifespan)

    # 5. Custom 422 handler — flatten {"detail":[...]} into {"error":"..."}
    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        errors = exc.errors()
        message = errors[0]["msg"] if errors else "Validation error"
        return JSONResponse(status_code=422, content={"error": message})

    # 6. GET /health
    @app.get("/health", response_model=HealthResponse)
    async def health():
        try:
            await repo.ping()
            redis_status = "ok"
        except redis.exceptions.RedisError:
            redis_status = "unavailable"
        return HealthResponse(status="ok", redis=redis_status)

    # 7. POST /jobs
    @app.post("/jobs", response_model=JobSubmitResponse, status_code=202)
    async def submit_job(request: JobSubmitRequest):
        job_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        record = JobRecord(
            job_id=job_id,
            repo_url=request.repo_url,
            status="queued",
            created_at=created_at,
            error=None,
            findings=[],
            findings_truncated=False,
            findings_summary={"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            started_at=None,
            finished_at=None,
            attempts=0,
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

    # 8. GET /jobs/{job_id}
    @app.get(
        "/jobs/{job_id}",
        response_model=JobStatusResponse,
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
        return JobStatusResponse.from_record(record)

    # Expose repo on app.state for testability
    app.state.repo = repo

    return app


app = create_app()
