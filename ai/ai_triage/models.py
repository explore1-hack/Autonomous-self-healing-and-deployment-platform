from pydantic import BaseModel


class Finding(BaseModel):
    tool: str
    severity: str
    file: str
    line: int | None
    rule: str
    message: str


class Snippet(BaseModel):
    finding_index: int
    file: str
    start_line: int
    end_line: int
    text: str


class TriageItem(BaseModel):
    finding_index: int
    rank: int
    explanation: str
    diff: str | None = None


class TriageResult(BaseModel):
    model: str
    cached: bool
    prompt_version: str
    items: list[TriageItem]
    generated_at: str
