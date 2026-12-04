"""Schema field-name tests for the worker's own models.

The worker models in ``scanner_worker/models.py`` deliberately duplicate the
backend models in ``backend/app/models.py`` so the worker never imports the
backend package. This test and ``backend/tests/test_schema_fields.py`` must be
updated together with ``ai/tests/test_models_schema.py`` whenever the schema changes.

Validates: Requirements 3.1, 7.1
"""

import inspect
import re

from scanner_worker import models
from scanner_worker.models import Finding, JobRecord


def test_job_record_fields():
    assert list(JobRecord.model_fields) == [
        "job_id",
        "repo_url",
        "status",
        "created_at",
        "error",
        "findings",
        "findings_truncated",
        "findings_summary",
        "started_at",
        "finished_at",
        "attempts",
        "ai_status",
        "ai_error",
        "ai",
    ]


def test_finding_fields():
    assert list(Finding.model_fields) == [
        "tool",
        "severity",
        "file",
        "line",
        "rule",
        "message",
    ]


def test_models_do_not_import_backend_app():
    source = inspect.getsource(models)
    assert not re.search(r"^\s*(import app\b|from app\b)", source, re.M)
