import re
from urllib.parse import urlparse

from pydantic import BaseModel, field_validator

_SEGMENT_RE = re.compile(r'^[A-Za-z0-9_.\-]+$')


class JobSubmitRequest(BaseModel):
    repo_url: str

    @field_validator("repo_url")
    @classmethod
    def validate_github_url(cls, v: str) -> str:
        # Step 0 — pre-parse guard: reject non-ASCII, whitespace, or control characters
        if not v.isascii() or any(c.isspace() or ord(c) < 32 for c in v):
            raise ValueError(
                "repo_url must not contain whitespace, control characters, or non-ASCII characters"
            )

        # Step 1 — length check
        if len(v) > 200:
            raise ValueError("repo_url must not exceed 200 characters")

        # Step 2 — parse
        parsed = urlparse(v)

        # Step 3 — scheme must be exactly "https"
        if parsed.scheme != "https":
            raise ValueError("repo_url must use the https scheme")

        # Step 4 — host must be exactly "github.com" (no port, no credentials)
        if parsed.netloc != "github.com":
            raise ValueError(
                "repo_url host must be exactly github.com (no port, no credentials)"
            )

        # Step 5 — no query string, fragment, or params
        if parsed.query:
            raise ValueError("repo_url must not contain a query string")
        if parsed.fragment:
            raise ValueError("repo_url must not contain a fragment")
        if parsed.params:
            raise ValueError("repo_url must not contain path parameters (semicolon)")

        # Step 6 — strip optional trailing .git
        path = parsed.path
        if path.endswith(".git"):
            path = path[:-4]

        # Step 7 — exact path structure: split without filtering empties
        # A valid path produces ["", "owner", "repo"] — exactly 3 parts, first is empty
        parts = path.split("/")
        if len(parts) != 3 or parts[0] != "":
            raise ValueError(
                "repo_url path must be exactly /owner/repo with no trailing slash or doubled slashes"
            )
        owner, repo = parts[1], parts[2]
        if not owner or not repo:
            raise ValueError("repo_url owner and repo must be non-empty")

        # Step 8 — character set validation for each segment
        for name, seg in (("owner", owner), ("repo", repo)):
            if not _SEGMENT_RE.fullmatch(seg):
                raise ValueError(
                    f"{name} segment must contain only alphanumeric characters, "
                    "hyphens, underscores, or dots"
                )

        # Step 9 — dot segments: reject "." and ".."
        for name, seg in (("owner", owner), ("repo", repo)):
            if seg in (".", ".."):
                raise ValueError(f"{name} segment may not be '.' or '..'")

        return v


class JobRecord(BaseModel):
    job_id: str
    repo_url: str
    status: str    # "queued" | "running" | "completed" | "failed"
    created_at: str  # ISO 8601 UTC, e.g. "2024-01-15T12:00:00Z"


class JobSubmitResponse(BaseModel):
    job_id: str


class ErrorResponse(BaseModel):
    error: str


class HealthResponse(BaseModel):
    status: str
    redis: str  # "ok" or "unavailable"
