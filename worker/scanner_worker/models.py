from pydantic import BaseModel, Field


def _zero_summary() -> dict[str, int]:
    return {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}


class Finding(BaseModel):
    tool: str
    severity: str
    file: str
    line: int | None
    rule: str
    message: str


class JobRecord(BaseModel):
    job_id: str
    repo_url: str
    status: str  # "queued" | "running" | "completed" | "failed"
    created_at: str  # ISO 8601 UTC
    error: str | None = None
    findings: list[Finding] = Field(default_factory=list)
    findings_truncated: bool = False
    findings_summary: dict[str, int] = Field(default_factory=_zero_summary)
    started_at: str | None = None
    finished_at: str | None = None
    attempts: int = 0
    ai_status: str | None = None
    ai_error: str | None = None
    ai: dict | None = None
