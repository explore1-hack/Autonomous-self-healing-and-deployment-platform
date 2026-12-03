"""Feature: scan-worker, Property 2: Normalizer ordering is idempotent

**Validates: Requirements 7.18**
"""

import json

from hypothesis import given, settings
from hypothesis import strategies as st

from scanner_worker.models import Finding
from scanner_worker.normalizer import _dedupe, _sort_key, normalize_full
from tests import strategies as S


def _reorder(findings):
    return sorted(_dedupe(findings), key=_sort_key)


@settings(max_examples=100, deadline=None)
@given(S.raw_inputs(), st.data())
def test_normalizer_ordering_is_idempotent(inp, data):
    semgrep, trivy, prefix = inp
    original = normalize_full(semgrep, trivy, prefix)

    # Re-serialize, then feed back through the same dedupe/sort step.
    reparsed = [
        Finding.model_validate(json.loads(json.dumps(f.model_dump(mode="json"))))
        for f in original
    ]
    assert _reorder(reparsed) == original

    # Any permutation of the output re-orders to the original list.
    shuffled = data.draw(st.permutations(original))
    assert _reorder(list(shuffled)) == original
