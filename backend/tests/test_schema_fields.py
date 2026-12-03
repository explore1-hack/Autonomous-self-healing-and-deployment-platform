"""Schema field-name tests for the backend models.

The backend models in ``app/models.py`` are deliberately duplicated in
``worker/scanner_worker/models.py`` so neither package imports the other.
This test and ``worker/tests/test_schema_fields.py`` must change together
whenever the schema changes.

Validates: Requirements 3.1, 7.1, 10.1, 10.6
"""

import inspect
import re

from app import models
from app.models import Finding, JobRecord, JobStatusResponse

JOB_RECORD_FIELDS = [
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
]


def test_job_record_fields():
    assert list(JobRecord.model_fields) == JOB_RECORD_FIELDS


def test_finding_fields():
    assert list(Finding.model_fields) == [
        "tool",
        "severity",
        "file",
        "line",
        "rule",
        "message",
    ]


def test_job_status_response_fields_are_record_minus_attempts():
    expected = [f for f in JOB_RECORD_FIELDS if f != "attempts"]
    assert list(JobStatusResponse.model_fields) == expected


def test_models_do_not_import_worker_package():
    source = inspect.getsource(models)
    assert not re.search(r"^\s*(import scanner_worker\b|from scanner_worker\b)", source, re.M)
