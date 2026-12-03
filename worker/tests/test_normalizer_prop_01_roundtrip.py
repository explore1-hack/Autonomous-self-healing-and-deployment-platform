"""Feature: scan-worker, Property 1: Normalizer JSON round-trip

**Validates: Requirements 7.17**
"""

import json

from hypothesis import given, settings

from scanner_worker.models import Finding
from scanner_worker.normalizer import normalize
from tests import strategies as S


@settings(max_examples=100, deadline=None)
@given(S.raw_inputs())
def test_normalizer_json_round_trip(inp):
    semgrep, trivy, prefix = inp
    findings, _truncated = normalize(semgrep, trivy, prefix)

    # Plain json.dumps of the dicts.
    dicts = [f.model_dump(mode="json") for f in findings]
    assert json.loads(json.dumps(dicts)) == dicts

    # Finding model JSON dump.
    dumped = [f.model_dump_json() for f in findings]
    reparsed = [Finding.model_validate_json(s) for s in dumped]
    assert reparsed == findings
    assert [json.loads(s) for s in dumped] == dicts
    assert json.loads(json.dumps([json.loads(s) for s in dumped])) == dicts
