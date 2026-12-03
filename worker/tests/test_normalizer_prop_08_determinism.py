"""Feature: scan-worker, Property 8: Deterministic ordering

**Validates: Requirements 7.12**

The expected ordering key is computed independently here (``_sort_key`` is not
imported): severity rank critical<high<medium<low<info, then file, then line
(None last), then tool, then rule. Strings compare by Python code point.
"""

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from scanner_worker.normalizer import normalize, normalize_full
from tests import strategies as S

PREFIX = S.CLONE_PREFIX
_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _key(f):
    return (
        _RANK[f.severity],
        f.file,
        1 if f.line is None else 0,
        0 if f.line is None else f.line,
        f.tool,
        f.rule,
    )


@settings(max_examples=100, deadline=None)
@given(S.raw_inputs())
def test_same_input_twice_gives_identical_lists(inputs):
    s, t, p = inputs
    assert normalize_full(s, t, p) == normalize_full(s, t, p)
    assert normalize(s, t, p) == normalize(s, t, p)


@settings(max_examples=100, deadline=None)
@given(S.raw_inputs())
def test_output_is_sorted_by_req_7_12_key(inputs):
    s, t, p = inputs
    for out in (normalize_full(s, t, p), normalize(s, t, p)[0]):
        for a, b in zip(out, out[1:]):
            assert _key(a) <= _key(b)


@settings(max_examples=100, deadline=None)
@given(S.valid_semgrep_raw(), st.randoms(use_true_random=False))
def test_permuting_semgrep_results_with_distinct_keys_keeps_output(raw, rnd):
    results = raw["results"]
    base = normalize_full(raw, None, PREFIX)
    # distinct keys: nothing was de-duplicated or dropped
    assume(len(base) == len(results) and len(results) >= 2)
    shuffled = list(results)
    rnd.shuffle(shuffled)
    assert normalize_full({"results": shuffled}, None, PREFIX) == base
    assert normalize({"results": shuffled}, None, PREFIX) == normalize(raw, None, PREFIX)
