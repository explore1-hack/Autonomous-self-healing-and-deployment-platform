"""Feature: scan-worker, Property 3: Severity mapping totality

**Validates: Requirements 7.3, 7.4**
"""

from hypothesis import given, settings
from hypothesis import strategies as st

from scanner_worker.normalizer import (
    _map_semgrep_severity,
    _map_trivy_severity,
    normalize_full,
)
from tests import strategies as S

ALLOWED = {"critical", "high", "medium", "low", "info"}

SEMGREP_KNOWN = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
TRIVY_KNOWN = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "UNKNOWN": "info",
}

any_value = st.one_of(
    st.none(),
    st.text(),
    st.integers(),
    st.floats(allow_nan=True),
    st.booleans(),
    st.binary(),
    st.lists(st.text(), max_size=3),
    st.dictionaries(st.text(), st.text(), max_size=3),
    st.sampled_from(list(SEMGREP_KNOWN) + list(TRIVY_KNOWN)),
    st.sampled_from(["error", "Critical", "high ", " LOW", "", "ünknown\u0000"]),
)


@settings(max_examples=100, deadline=None)
@given(any_value)
def test_mapping_is_total(value):
    s = _map_semgrep_severity(value)
    t = _map_trivy_severity(value)
    assert s in ALLOWED and t in ALLOWED
    assert s != "critical"
    if not (isinstance(value, str) and value in SEMGREP_KNOWN):
        assert s == "info"
    if not (isinstance(value, str) and value in TRIVY_KNOWN):
        assert t == "info"


@settings(max_examples=100, deadline=None)
@given(st.sampled_from(sorted(SEMGREP_KNOWN)))
def test_semgrep_known_values(value):
    assert _map_semgrep_severity(value) == SEMGREP_KNOWN[value]


@settings(max_examples=100, deadline=None)
@given(st.sampled_from(sorted(TRIVY_KNOWN)))
def test_trivy_known_values(value):
    assert _map_trivy_severity(value) == TRIVY_KNOWN[value]


@settings(max_examples=100, deadline=None)
@given(S.raw_inputs())
def test_all_emitted_findings_have_valid_severity(inp):
    semgrep, trivy, prefix = inp
    for f in normalize_full(semgrep, trivy, prefix):
        assert f.severity in ALLOWED
        if f.tool == "semgrep":
            assert f.severity != "critical"
