from pydantic_settings import BaseSettings, SettingsConfigDict

AI_QUEUE_KEY = "ai:queue"
JOB_KEY_FMT = "job:{job_id}"
SNIPPETS_KEY_FMT = "job:{job_id}:snippets"
AI_ATTEMPTS_KEY_FMT = "ai:attempts:{job_id}"
AI_CACHE_KEY_PREFIX = "ai:cache:"
PROMPT_VERSION = "v1"

# Defaults for the optional settings (Requirement 9.5).
TRIAGE_MAX_FINDINGS = 20
SNIPPET_CONTEXT_LINES = 3
SNIPPET_MAX_BYTES = 2048
LLM_MAX_INPUT_CHARS = 24000
LLM_MAX_OUTPUT_TOKENS = 4000
LLM_TIMEOUT_SECONDS = 60
AI_CACHE_TTL_SECONDS = 604800  # 7 days

# Fixed constants.
AI_STUCK_RUNNING_SECONDS = 300
BLPOP_TIMEOUT_SECONDS = 5
MAX_ERROR_CHARS = 200
MAX_EXPLANATION_CHARS = 600
MAX_DIFF_BYTES = 4096
MAX_RAW_OUTPUT_BYTES = 64 * 1024
MAX_RESPONSE_BODY_BYTES = 256 * 1024
RETRY_DELAY_SECONDS = 2
RETRY_AFTER_MAX_SECONDS = 10  # design: min(retry_after, 10)


class Settings(BaseSettings):
    redis_url: str  # required; the entrypoint exits 1 when missing
    # LLM_* may be empty or missing: the service keeps running and fails each job.
    llm_api_key: str = ""
    llm_base_url: str = ""
    llm_model: str = ""
    llm_provider: str = ""  # label only
    triage_max_findings: int = TRIAGE_MAX_FINDINGS
    snippet_context_lines: int = SNIPPET_CONTEXT_LINES
    snippet_max_bytes: int = SNIPPET_MAX_BYTES
    llm_max_input_chars: int = LLM_MAX_INPUT_CHARS
    llm_max_output_tokens: int = LLM_MAX_OUTPUT_TOKENS
    llm_timeout_seconds: int = LLM_TIMEOUT_SECONDS
    ai_cache_ttl_seconds: int = AI_CACHE_TTL_SECONDS
    # The service never reads .env; values come from the environment only.
    model_config = SettingsConfigDict(env_file=None, extra="ignore")
