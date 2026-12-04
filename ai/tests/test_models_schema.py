"""Schema field-name tests for the ai service models.

The models in ``ai_triage/models.py`` duplicate the triage models in
``backend/app/models.py``. This test, ``backend/tests/test_schema_fields.py``
and ``worker/tests/test_schema_fields.py`` must all change together whenever
the schema changes. No test imports another package.
"""

from ai_triage.models import TriageItem, TriageResult


def test_triage_item_fields():
    assert list(TriageItem.model_fields) == ["finding_index", "rank", "explanation", "diff"]


def test_triage_result_fields():
    assert list(TriageResult.model_fields) == [
        "model",
        "cached",
        "prompt_version",
        "items",
        "generated_at",
    ]
