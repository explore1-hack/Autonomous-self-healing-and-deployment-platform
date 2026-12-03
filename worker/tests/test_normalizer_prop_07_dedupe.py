"""Feature: scan-worker, Property 7: De-duplication

**Validates: Requirements 7.11**

"First occurrence" is defined over the order the normalizer reads its input:
all Semgrep results (list order), then Trivy ``Results`` in list order, and
within each Trivy result: Vulnerabilities, then Secrets, then Misconfigurations
(the order stated by the design's _from_trivy and implemented in the code).

The expected values are computed here from the raw input by running each raw
item through ``normalize_full`` ALONE (so no de-duplication is involved) and
then taking the first finding seen per key.
"""

from hypothesis import given, settings
from hypothesis import strategies as st

from scanner_worker.normalizer import normalize_full, normalize
from tests import strategies as S

PREFIX = S.CLONE_PREFIX
_TRIVY_LISTS = ("Vulnerabilities", "Secrets", "Misconfigurations")


def _key(f):
    return (f.tool, f.file, f.line, f.rule)


def _single_items(semgrep_raw, trivy_raw):
    """Yield single-item (semgrep, trivy) inputs in the normalizer's read order."""
    results = semgrep_raw.get("results") if isinstance(semgrep_raw, dict) else None
    if isinstance(results, list):
        for item in results:
            yield {"results": [item]}, None
    tresults = trivy_raw.get("Results") if isinstance(trivy_raw, dict) else None
    if isinstance(tresults, list):
        for res in tresults:
            if not isinstance(res, dict):
                continue
            for name in _TRIVY_LISTS:
                entries = res.get(name)
                if not isinstance(entries, list):
                    continue
                for entry in entries:
                    single = {k: v for k, v in res.items() if k not in _TRIVY_LISTS}
                    single[name] = [entry]
                    yield None, {"Results": [single]}


def _expected_first(semgrep_raw, trivy_raw):
    """dict key -> first Finding in read order, computed without dedupe."""
    first = {}
    for s, t in _single_items(semgrep_raw, trivy_raw):
        out = normalize_full(s, t, PREFIX)
        assert len(out) <= 1
        for f in out:
            first.setdefault(_key(f), f)
    return first


def _check(semgrep_raw, trivy_raw):
    out = normalize_full(semgrep_raw, trivy_raw, PREFIX)
    keys = [_key(f) for f in out]
    assert len(keys) == len(set(keys))  # no duplicate keys
    expected = _expected_first(semgrep_raw, trivy_raw)
    assert set(keys) == set(expected)  # no valid key lost
    for f in out:
        e = expected[_key(f)]
        assert (f.message, f.severity) == (e.message, e.severity)


@st.composite
def _inputs_with_dups(draw):
    s, t, _ = draw(S.raw_inputs())
    dup = draw(S.duplicate_semgrep_raw())
    if isinstance(s, dict) and isinstance(s.get("results"), list):
        pos = draw(st.integers(0, len(s["results"])))
        results = list(s["results"])
        results[pos:pos] = dup["results"]
        s = {**s, "results": results}
    else:
        s = dup
    return s, t


@settings(max_examples=150, deadline=None)
@given(_inputs_with_dups())
def test_dedupe_keeps_first_and_loses_no_key(inputs):
    _check(*inputs)


@settings(max_examples=100, deadline=None)
@given(S.raw_inputs())
def test_dedupe_on_plain_raw_inputs(inputs):
    s, t, _ = inputs
    _check(s, t)


@settings(max_examples=100, deadline=None)
@given(S.duplicate_semgrep_raw())
def test_duplicate_batch_keeps_first_entry(dup):
    out = normalize_full(dup, None, PREFIX)
    assert len(out) == 1
    first = dup["results"][0]["extra"]
    assert out[0].message == first["message"] == "dup-0"


def test_same_key_across_tools_not_merged():
    semgrep = {
        "results": [
            {
                "check_id": "opt.semgrep-rules.shared-rule",
                "path": f"{PREFIX}/a.py",
                "start": {"line": 3},
                "extra": {"severity": "ERROR", "message": "semgrep one"},
            }
        ]
    }
    trivy = {
        "Results": [
            {
                "Target": "a.py",
                "Secrets": [
                    {"RuleID": "shared-rule", "Severity": "HIGH", "StartLine": 3, "Title": "trivy one"},
                    {"RuleID": "shared-rule", "Severity": "LOW", "StartLine": 3, "Title": "trivy two"},
                ],
            }
        ]
    }
    out = normalize_full(semgrep, trivy, PREFIX)
    assert sorted((f.tool, f.message) for f in out) == [
        ("semgrep", "semgrep one"),
        ("trivy", "trivy one"),
    ]


def test_trivy_read_order_vulns_then_secrets_then_misconfigs():
    # Same key (trivy, f, None, X) reachable from all three lists; Vulnerabilities win.
    res = {
        "Target": "f",
        "Misconfigurations": [{"ID": "X", "Severity": "LOW", "Message": "misconf"}],
        "Secrets": [{"RuleID": "X", "Severity": "MEDIUM", "Title": "secret"}],
        "Vulnerabilities": [
            {"VulnerabilityID": "X", "PkgName": "p", "Severity": "HIGH"}
        ],
    }
    out = normalize_full(None, {"Results": [res]}, PREFIX)
    assert len(out) == 1 and out[0].message == "p" and out[0].severity == "high"


def test_dedupe_happens_before_1000_cap():
    results = [
        {
            "check_id": f"opt.semgrep-rules.rule-{i % 400}",
            "path": f"{PREFIX}/src/f.py",
            "start": {"line": i % 400 + 1},
            "extra": {"severity": "ERROR", "message": f"m{i}"},
        }
        for i in range(1200)
    ]
    # rule and line both depend on i % 400 -> exactly 400 unique keys
    findings, truncated = normalize({"results": results}, None, PREFIX)
    assert len(findings) == 400
    assert truncated is False
