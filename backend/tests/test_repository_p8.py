"""
Property-based tests for RedisJobRepository queue behavior.

Feature: github-repo-scanner-foundation
Property 8: Job ID in jobs:queue exactly once

Validates: Requirement 3.4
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
def test_job_id_in_queue_exactly_once(owner: str, repo: str) -> None:
    """
    **Property 8: Job ID in jobs:queue exactly once**

    After calling save_and_enqueue on a RedisJobRepository, the Redis list at
    key jobs:queue SHALL contain the submitted job_id exactly once.
    The atomic pipeline ensures no partial state.

    Validates: Requirement 3.4
    """
    async def run() -> None:
        # Fresh FakeRedis instance per example to avoid queue accumulation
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

        queue_contents = await repo._client.lrange("jobs:queue", 0, -1)

        assert queue_contents.count(record.job_id) == 1, (
            f"Expected job_id {record.job_id!r} to appear exactly once in "
            f"jobs:queue, but found {queue_contents.count(record.job_id)} "
            f"occurrences. Queue contents: {queue_contents}"
        )

        await fake_server.aclose()

    asyncio.run(run())
