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
