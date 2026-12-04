from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    redis_url: str
    # The worker never reads .env; REDIS_URL comes from the environment only.
    model_config = SettingsConfigDict(env_file=None, extra="ignore")


WORK_DIR = "/work"
HOME_DIR = "/work/home"
TMP_DIR = "/work/tmp"
XDG_CACHE_DIR = "/work/cache"
XDG_CONFIG_DIR = "/work/config"
TRIVY_DB_DIR = "/opt/trivy-db"  # read-only, baked at build time
SEMGREP_RULES_PATH = "/opt/semgrep-rules"  # read-only, baked at build time

JOBS_QUEUE_KEY = "jobs:queue"
JOB_KEY_FMT = "job:{job_id}"
JOB_TTL_SECONDS = 86400
AI_QUEUE_KEY = "ai:queue"
SNIPPETS_KEY_FMT = "job:{job_id}:snippets"

STUCK_JOB_TIMEOUT_SECONDS = 900
QUEUED_LOST_THRESHOLD_SECONDS = 300
SEMGREP_PER_FILE_TIMEOUT_SECONDS = 10
MAX_ATTEMPTS = 2
RECOVERY_SWEEP_INTERVAL_SECONDS = 60
CLONE_TIMEOUT_SECONDS = 120
SCAN_TIMEOUT_SECONDS = 300
BLPOP_TIMEOUT_SECONDS = 5

CLONE_SIZE_CAP_BYTES = 100 * 1024 * 1024
CLONE_FILE_CAP = 10_000
MAX_FINDINGS = 1000
MAX_MESSAGE_CHARS = 500
MAX_ERROR_CHARS = 200

TRIAGE_MAX_FINDINGS = 20
SNIPPET_CONTEXT_LINES = 3
SNIPPET_MAX_BYTES = 2048
