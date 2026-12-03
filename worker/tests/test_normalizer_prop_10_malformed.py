"""Feature: scan-worker, Property 10: Malformed result skipping

Malformed entries mixed into a valid batch must never raise and must not
change the output derived from the well-formed entries.

**Validates: Requirements 7.15**
"""

import copy

from hypothesis import given, settings
from hypothesis import strategies as st

from scanner_worker.normalizer import (
    normalize,
    normalize_full,
    normalize_with_summary,
)
from tests.strategies import (
    CLONE_PREFIX,
    safe_path,
    semgrep_raw_odd,
    trivy_misconf,
    trivy_raw_odd,
    trivy_secret,
    trivy_vuln,
    valid_semgrep_raw,
)

_EMPTY_SEMGREP = {"results": []}
_EMPTY_TRIVY = {"Results": []}

_odd_text = st.text(
    alphabet=st.characters(codec="utf-8") | st.sampled_from(["\u202e", "\ud7ff", "\U0001f480", "\x00"]),
    max_size=10,
)
_bad_value = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(),
    st.integers(min_value=10**30, max_value=10**60),
    st.floats(allow_nan=True, allow_infinity=True),
    st.lists(st.integers(), max_size=3),
    st.dictionaries(st.text(max_size=3), st.integers(), max_size=2),
    st.lists(st.lists(st.none(), max_size=2), max_size=2),
)
_non_dict = st.one_of(
    st.none(), st.booleans(), st.integers(), st.integers(min_value=10**30, max_value=10**60),
    _odd_text, st.lists(st.integers(), max_size=3),
)
_nonstr = _bad_value  # never a str


# ---- malformed item generators --------------------------------------------
@st.composite
def bad_semgrep_item(draw):
    kind = draw(st.sampled_from(
        ["nondict", "empty", "no_check_id", "bad_check_id", "no_path", "bad_path",
         "no_extra", "bad_extra", "no_message", "bad_message", "unsafe_path"]
    ))
    good = {"check_id": "r.rule", "path": "a/b.py", "start": {"line": 3},
            "extra": {"severity": "ERROR", "message": "m"}}
    if kind == "nondict":
        return draw(_non_dict)
    if kind == "empty":
        return {}
    if kind == "no_check_id":
        del good["check_id"]
    elif kind == "bad_check_id":
        good["check_id"] = draw(st.one_of(_nonstr, st.just("")))
    elif kind == "no_path":
        del good["path"]
    elif kind == "bad_path":
        good["path"] = draw(st.one_of(_nonstr, st.just("")))
    elif kind == "unsafe_path":
        good["path"] = draw(st.sampled_from(["../x.py", "/etc/passwd", f"{CLONE_PREFIX}/../x", "C:\\x.py"]))
    elif kind == "no_extra":
        del good["extra"]
    elif kind == "bad_extra":
        good["extra"] = draw(_nonstr)
    elif kind == "no_message":
        del good["extra"]["message"]
    elif kind == "bad_message":
        good["extra"]["message"] = draw(_nonstr)
    return good


@st.composite
def bad_vuln(draw):
    kind = draw(st.sampled_from(["nondict", "no_id", "bad_id", "no_pkg", "bad_pkg"]))
    v = {"VulnerabilityID": "CVE-1", "PkgName": "pkg", "Severity": "HIGH"}
    if kind == "nondict":
        return draw(_non_dict)
    if kind == "no_id":
        del v["VulnerabilityID"]
    elif kind == "bad_id":
        v["VulnerabilityID"] = draw(st.one_of(_nonstr, st.just("")))
    elif kind == "no_pkg":
        del v["PkgName"]
    else:
        v["PkgName"] = draw(st.one_of(_nonstr, st.just("")))
    return v


@st.composite
def bad_secret(draw):
    kind = draw(st.sampled_from(["nondict", "no_id", "bad_id", "no_title", "bad_title"]))
    s = {"RuleID": "aws-key", "Title": "t", "Severity": "HIGH", "StartLine": 2}
    if kind == "nondict":
        return draw(_non_dict)
    if kind == "no_id":
        del s["RuleID"]
    elif kind == "bad_id":
        s["RuleID"] = draw(st.one_of(_nonstr, st.just("")))
    elif kind == "no_title":
        del s["Title"]
    else:
        s["Title"] = draw(_nonstr)
    return s


@st.composite
def bad_misconf(draw):
    kind = draw(st.sampled_from(["nondict", "no_id", "bad_id", "no_msg", "bad_msg"]))
    m = {"ID": "DS001", "Message": "m", "Severity": "LOW", "Status": "FAIL"}
    if kind == "nondict":
        return draw(_non_dict)
    if kind == "no_id":
        del m["ID"]
    elif kind == "bad_id":
        m["ID"] = draw(st.one_of(_nonstr, st.just("")))
    elif kind == "no_msg":
        del m["Message"]
    else:
        m["Message"] = draw(_nonstr)
    return m


def _insert(items, extras):
    """Insert each (item, pos) of extras at pos % (len+1); returns a new list."""
    out = copy.deepcopy(items)
    for item, pos in extras:
        out.insert(pos % (len(out) + 1), copy.deepcopy(item))
    return out


_pos = st.integers(min_value=0, max_value=1000)


def _with_pos(strat):
    return st.lists(st.tuples(strat, _pos), max_size=8)


@st.composite
def valid_trivy_raw(draw):
    results = []
    for _ in range(draw(st.integers(0, 4))):
        results.append({
            "Target": draw(safe_path),
            "Vulnerabilities": draw(st.lists(trivy_vuln(), max_size=4)),
            "Secrets": draw(st.lists(trivy_secret(), max_size=4)),
            "Misconfigurations": draw(st.lists(trivy_misconf(), max_size=4)),
        })
    return {"Results": results}


@st.composite
def bad_trivy_result(draw):
    kind = draw(st.sampled_from(["nondict", "no_target", "bad_target", "unsafe_target"]))
    if kind == "nondict":
        return draw(_non_dict)
    r = {
        "Target": "x/y.txt",
        "Vulnerabilities": draw(st.lists(trivy_vuln(), max_size=2)),
        "Secrets": draw(st.lists(trivy_secret(), max_size=2)),
        "Misconfigurations": draw(st.lists(trivy_misconf(), max_size=2)),
    }
    if kind == "no_target":
        del r["Target"]
    elif kind == "bad_target":
        r["Target"] = draw(st.one_of(_nonstr, st.just("")))
    else:
        r["Target"] = draw(st.sampled_from(["../x", "/etc/passwd", f"{CLONE_PREFIX}/../x", "C:\\x"]))
    return r


@st.composite
def mixed_case(draw):
    """(clean_semgrep, mixed_semgrep, clean_trivy, mixed_trivy)."""
    sg = draw(valid_semgrep_raw())
    sg_mixed = {**sg, "results": _insert(sg["results"], draw(_with_pos(bad_semgrep_item())))}

    tv = draw(valid_trivy_raw())
    tv_mixed = copy.deepcopy(tv)
    for res in tv_mixed["Results"]:
        for key, bad in (
            ("Vulnerabilities", bad_vuln()),
            ("Secrets", bad_secret()),
            ("Misconfigurations", bad_misconf()),
        ):
            res[key] = _insert(res[key], draw(_with_pos(bad)))
    tv_mixed["Results"] = _insert(tv_mixed["Results"], draw(_with_pos(bad_trivy_result())))
    return sg, sg_mixed, tv, tv_mixed


def _all_outputs(semgrep, trivy):
    full = normalize_full(semgrep, trivy, CLONE_PREFIX)
    capped, truncated = normalize(semgrep, trivy, CLONE_PREFIX)
    capped2, truncated2, summary = normalize_with_summary(semgrep, trivy, CLONE_PREFIX)
    return full, capped, truncated, capped2, truncated2, summary


@settings(max_examples=150, deadline=None)
@given(mixed_case())
def test_malformed_items_do_not_change_output(case):
    sg, sg_mixed, tv, tv_mixed = case
    assert _all_outputs(sg_mixed, tv_mixed) == _all_outputs(sg, tv)
    # each tool in isolation as well
    assert normalize_full(sg_mixed, _EMPTY_TRIVY, CLONE_PREFIX) == normalize_full(
        sg, _EMPTY_TRIVY, CLONE_PREFIX
    )
    assert normalize_full(_EMPTY_SEMGREP, tv_mixed, CLONE_PREFIX) == normalize_full(
        _EMPTY_SEMGREP, tv, CLONE_PREFIX
    )


@settings(max_examples=100, deadline=None)
@given(valid_semgrep_raw(), valid_trivy_raw(), semgrep_raw_odd, trivy_raw_odd)
def test_odd_top_level_inputs_contribute_nothing(sg, tv, sg_odd, tv_odd):
    # odd semgrep, valid trivy: trivy findings still returned
    assert _all_outputs(sg_odd, tv) == _all_outputs(_EMPTY_SEMGREP, tv)
    # valid semgrep, odd trivy
    assert _all_outputs(sg, tv_odd) == _all_outputs(sg, _EMPTY_TRIVY)
    # both odd: nothing
    full, capped, truncated, _, _, summary = _all_outputs(sg_odd, tv_odd)
    assert full == [] and capped == [] and truncated is False
    assert sum(summary.values()) == 0


_extra_odd_trivy = st.one_of(
    st.just({"Results": {"a": 1}}),
    st.just({"Results": 5}),
    st.just({"Results": [{"Target": "a.txt", "Vulnerabilities": {"x": 1}}]}),
    st.just({"Results": [{"Target": "a.txt", "Secrets": "s", "Misconfigurations": 3}]}),
    st.just([]),
    st.just("Results"),
    st.just(0),
)
_extra_odd_semgrep = st.one_of(
    st.just({"results": {"a": 1}}),
    st.just({"results": 5}),
    st.just([]),
    st.just("results"),
    st.just(0),
)


@settings(max_examples=100, deadline=None)
@given(valid_semgrep_raw(), valid_trivy_raw(), _extra_odd_semgrep, _extra_odd_trivy)
def test_wrong_container_types_contribute_nothing(sg, tv, sg_odd, tv_odd):
    assert _all_outputs(sg_odd, tv) == _all_outputs(_EMPTY_SEMGREP, tv)
    assert _all_outputs(sg, tv_odd) == _all_outputs(sg, _EMPTY_TRIVY)
