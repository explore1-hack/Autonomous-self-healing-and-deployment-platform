"""Smoke test: shared strategies generate data the normalizer accepts."""

from hypothesis import HealthCheck, given, settings

from scanner_worker.normalizer import normalize_with_summary
from tests import strategies as S


@settings(max_examples=20)
@given(S.raw_inputs())
def test_composite_normalizes(inp):
    s, t, prefix = inp
    findings, truncated, summary = normalize_with_summary(s, t, prefix)
    assert truncated is False or len(findings) == 1000
    assert sum(summary.values()) >= len(findings)


@settings(max_examples=20, suppress_health_check=[HealthCheck.too_slow], deadline=None)
@given(S.semgrep_raw(), S.trivy_raw(), S.valid_semgrep_raw(), S.duplicate_semgrep_raw())
def test_individual_strategies(s, t, v, d):
    for raw in (s, v, d):
        normalize_with_summary(raw, t, S.CLONE_PREFIX)


@settings(max_examples=20)
@given(S.semgrep_raw_odd, S.trivy_raw_odd)
def test_odd_top_level_shapes(s, t):
    normalize_with_summary(s, t, S.CLONE_PREFIX)


@settings(max_examples=5, deadline=None)
@given(S.large_batch())
def test_large_batch_exceeds_cap(inp):
    findings, truncated, _ = normalize_with_summary(*inp)
    assert truncated is True
    assert len(findings) == 1000
