import re
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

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


SEVERITIES = ("critical", "high", "medium", "low", "info")


def _zero_summary() -> dict[str, int]:
    return {s: 0 for s in SEVERITIES}


def _fill_summary(v):
    """Fill missing severity keys with 0 (stored summaries may be partial)."""
    if isinstance(v, dict):
        filled = _zero_summary()
        filled.update(v)
        return filled
    return v


class Finding(BaseModel):
    tool: str
    severity: str
    file: str
    line: int | None = None
    rule: str
    message: str


AiStatus = Literal["pending", "running", "done", "failed", "skipped"]


class TriageItem(BaseModel):
    finding_index: int
    rank: int
    explanation: str
    diff: str | None = None


class TriageResult(BaseModel):
    model_config = ConfigDict(protected_namespaces=())

    model: str
    cached: bool
    prompt_version: str
    items: list[TriageItem]
    generated_at: str


class JobRecord(BaseModel):
    job_id: str
    repo_url: str
    status: str    # "queued" | "running" | "completed" | "failed"
    created_at: str  # ISO 8601 UTC, e.g. "2024-01-15T12:00:00Z"
    error: str | None = None
    findings: list[Finding] = Field(default_factory=list)
    findings_truncated: bool = False
    findings_summary: dict[str, int] = Field(default_factory=_zero_summary)
    started_at: str | None = None
    finished_at: str | None = None
    attempts: int = 0
    ai_status: AiStatus | None = None
    ai_error: str | None = None
    ai: TriageResult | None = None

    @field_validator("findings_summary", mode="before")
    @classmethod
    def _fill_missing_severities(cls, v):
        return _fill_summary(v)


class JobStatusResponse(BaseModel):
    job_id: str
    repo_url: str
    status: str
    created_at: str
    error: str | None = None
    findings: list[Finding] = Field(default_factory=list)
    findings_truncated: bool = False
    findings_summary: dict[str, int] = Field(default_factory=_zero_summary)
    started_at: str | None = None
    finished_at: str | None = None
    ai_status: AiStatus | None = None
    ai_error: str | None = None
    ai: TriageResult | None = None

    @field_validator("findings_summary", mode="before")
    @classmethod
    def _fill_missing_severities(cls, v):
        return _fill_summary(v)

    @classmethod
    def from_record(cls, record: JobRecord) -> "JobStatusResponse":
        return cls(**record.model_dump(exclude={"attempts"}))


class JobSubmitResponse(BaseModel):
    job_id: str


class ErrorResponse(BaseModel):
    error: str


class HealthResponse(BaseModel):
    status: str
    redis: str  # "ok" or "unavailable"
