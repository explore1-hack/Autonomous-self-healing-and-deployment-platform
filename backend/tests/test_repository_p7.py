"""
Property-based tests for RedisJobRepository TTL behavior.

Feature: github-repo-scanner-foundation
Property 7: 24-hour TTL is set on job records

Validates: Requirement 3.3
"""
import asyncio
import uuid

import fakeredis.aioredis
from hypothesis import given, settings
from hypothesis import strategies as st

from app.models import JobRecord
from app.repository import RedisJobRepository

# Generator for valid owner/repo segments:
# characters from [A-Za-z0-9_.\-], non-empty, not "." or ".."
valid_segment = st.from_regex(r"[A-Za-z0-9_.\-]+", fullmatch=True).filter(
    lambda s: s not in (".", "..")
)


@settings(max_examples=100)
@given(owner=valid_segment, repo=valid_segment)
def test_job_record_ttl_is_24_hours(owner: str, repo: str) -> None:
    """
    **Property 7: 24-hour TTL is set on job records**

    After calling save_and_enqueue on a RedisJobRepository, the Redis key
    job:{job_id} SHALL have a TTL between 86340 and 86400 seconds.

    Validates: Requirement 3.3
    """
    async def run() -> None:
        fake_server = fakeredis.aioredis.FakeRedis(decode_responses=True)

        repo = RedisJobRepository.__new__(RedisJobRepository)
        repo._client = fake_server

        record = JobRecord(
            job_id=str(uuid.uuid4()),
            repo_url=f"https://github.com/{owner}/{repo}",
            status="queued",
            created_at="2024-01-15T12:00:00Z",
        )

        await repo.save_and_enqueue(record)

        ttl = await repo._client.ttl(f"job:{record.job_id}")

        assert 86340 <= ttl <= 86400, (
            f"Expected TTL between 86340 and 86400, got {ttl} "
            f"for job:{record.job_id}"
        )

        await fake_server.aclose()

    asyncio.run(run())
