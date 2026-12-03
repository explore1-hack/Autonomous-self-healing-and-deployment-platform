"""Feature: scan-worker, Property 9: 1000-Finding cap

**Validates: Requirements 7.13, 7.14**
"""

from hypothesis import given, settings

from scanner_worker.normalizer import (
    normalize,
    normalize_full,
    normalize_with_summary,
)
from tests.strategies import large_batch, raw_inputs

SEVERITIES = {"critical", "high", "medium", "low", "info"}


def _check(inp):
    semgrep, trivy, prefix = inp
    full = normalize_full(semgrep, trivy, prefix)
    capped, truncated = normalize(semgrep, trivy, prefix)
    capped2, truncated2, summary = normalize_with_summary(semgrep, trivy, prefix)

    assert len(capped) <= 1000
    assert truncated is (len(full) > 1000)
    assert capped == full[:1000]
    assert (capped2, truncated2) == (capped, truncated)

    assert set(summary) == SEVERITIES
    assert all(type(v) is int and v >= 0 for v in summary.values())
    assert summary == {s: sum(1 for f in full if f.severity == s) for s in SEVERITIES}
    assert sum(summary.values()) == len(full)


@settings(max_examples=100, deadline=None)
@given(raw_inputs())
def test_cap_property_raw_inputs(inp):
    _check(inp)


@settings(max_examples=100, deadline=None)
@given(large_batch())
def test_cap_property_large_batch(inp):
    _, truncated = normalize(*inp)
    assert truncated is True
    _check(inp)


@settings(max_examples=1, deadline=None)
@given(large_batch(min_count=1000, max_count=1000))
def test_boundary_exactly_1000(inp):
    findings, truncated = normalize(*inp)
    assert len(normalize_full(*inp)) == 1000
    assert len(findings) == 1000 and truncated is False


@settings(max_examples=1, deadline=None)
@given(large_batch(min_count=1001, max_count=1001))
def test_boundary_exactly_1001(inp):
    findings, truncated, summary = normalize_with_summary(*inp)
    assert len(findings) == 1000 and truncated is True
    assert sum(summary.values()) == 1001
