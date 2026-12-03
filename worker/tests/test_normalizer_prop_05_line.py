"""Feature: scan-worker, Property 5: Line number validity

**Validates: Requirements 7.7**
"""

from hypothesis import given, settings
from hypothesis import strategies as st

from scanner_worker.normalizer import normalize_full
from tests import strategies as S

PREFIX = S.CLONE_PREFIX
MISSING = object()

raw_line = st.one_of(
    st.just(MISSING),
    st.none(),
    st.booleans(),
    st.integers(),
    st.integers(min_value=-5, max_value=5),
    st.integers(min_value=2**31, max_value=2**80),
    st.floats(),
    st.text(max_size=6),
    st.lists(st.integers(), max_size=2),
    st.dictionaries(st.text(max_size=3), st.integers(), max_size=2),
)


def _expected(v):
    if isinstance(v, int) and not isinstance(v, bool) and v >= 1:
        return v
    return None


def _put(d: dict, key: str, v):
    if v is not MISSING:
        d[key] = v
    return d


def _semgrep(v):
    return {
        "results": [
            {
                "check_id": "opt.semgrep-rules.r1",
                "path": f"{PREFIX}/a.py",
                "start": _put({"col": 1}, "line", v),
                "extra": {"severity": "ERROR", "message": "m"},
            }
        ]
    }


def _secret(v):
    sec = _put({"RuleID": "aws-key", "Severity": "HIGH", "Title": "t"}, "StartLine", v)
    return {"Results": [{"Target": "a.txt", "Secrets": [sec]}]}


def _misconf(v):
    cause = _put({}, "StartLine", v)
    mis = {"ID": "DS001", "Severity": "LOW", "Message": "m", "Status": "FAIL", "CauseMetadata": cause}
    return {"Results": [{"Target": "Dockerfile", "Misconfigurations": [mis]}]}


def _check_line(f):
    assert f.line is None or (type(f.line) is int and f.line >= 1)


@settings(max_examples=100, deadline=None)
@given(S.raw_inputs())
def test_emitted_lines_are_none_or_positive_int(inputs):
    # Feature: scan-worker, Property 5: Line number validity
    semgrep, trivy, prefix = inputs
    for f in normalize_full(semgrep, trivy, prefix):
        _check_line(f)


@settings(max_examples=100, deadline=None)
@given(raw_line)
def test_semgrep_line(v):
    # Feature: scan-worker, Property 5: Line number validity
    out = normalize_full(_semgrep(v), {}, PREFIX)
    assert len(out) == 1
    _check_line(out[0])
    assert out[0].line == _expected(v)


@settings(max_examples=100, deadline=None)
@given(raw_line)
def test_trivy_secret_line(v):
    # Feature: scan-worker, Property 5: Line number validity
    out = normalize_full({}, _secret(v), PREFIX)
    assert len(out) == 1
    _check_line(out[0])
    assert out[0].line == _expected(v)


@settings(max_examples=100, deadline=None)
@given(raw_line)
def test_trivy_misconfig_line(v):
    # Feature: scan-worker, Property 5: Line number validity
    out = normalize_full({}, _misconf(v), PREFIX)
    assert len(out) == 1
    _check_line(out[0])
    assert out[0].line == _expected(v)


@settings(max_examples=100, deadline=None)
@given(raw_line)
def test_trivy_vulnerability_line_always_none(v):
    # Feature: scan-worker, Property 5: Line number validity
    vuln = _put(
        {"VulnerabilityID": "CVE-1", "PkgName": "p", "Severity": "HIGH"}, "StartLine", v
    )
    raw = {"Results": [{"Target": "package.json", "Vulnerabilities": [vuln]}]}
    out = normalize_full({}, raw, PREFIX)
    assert len(out) == 1
    assert out[0].line is None
