import json
import logging
import sys
import time

# Only these LogRecord extras are ever emitted. Prompts, snippets, LLM output
# and the API key are never logged by design: they have no field here.
_EXTRA_FIELDS = (
    "job_id",
    "prev_ai_status",
    "new_ai_status",
    "error_code",
    "cache_hit",
    "latency_ms",
    "prompt_tokens",
    "completion_tokens",
    "dropped_findings",
)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)),
            "level": record.levelname,
            "message": record.getMessage(),
        }
        for name in _EXTRA_FIELDS:
            if hasattr(record, name):
                payload[name] = getattr(record, name)
        return json.dumps(payload)


def setup_logging(level: int = logging.INFO) -> logging.Logger:
    """Configure the root logger to emit JSON lines to stdout."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    return logging.getLogger("ai_triage")
