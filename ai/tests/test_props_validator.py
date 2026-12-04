"""Property tests for ai_triage.validator."""
import json
import re

from hypothesis import given, settings, strategies as st

from ai_triage.errors import ClassifiedAiError
from ai_triage.models import Finding, Snippet, TriageItem
from ai_triage.validator import validate

SETTINGS = settings(max_examples=150, deadline=None)
FILES = ["src/a.py", "b.js", "lib/deep/c.go"]
FINDINGS = [
    Finding(tool="semgrep", severity="high", file=f, line=10, rule="r", message="m") for f in FILES
]
SNIPPETS = [Snippet(finding_index=i, file=f, start_line=8, end_line=14, text="t") for i, f in enumerate(FILES)]
BAD_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

any_text = st.text(alphabet=st.characters(exclude_categories=()), max_size=300)
json_scalar = st.one_of(
    st.none(), st.booleans(), st.integers(min_value=-(10**400), max_value=10**400),
    st.floats(), any_text,
)
json_value = st.recursive(
    json_scalar,
    lambda c: st.one_of(st.lists(c, max_size=5), st.dictionaries(any_text, c, max_size=5)),
    max_leaves=30,
)
diff_like = st.one_of(
    any_text,
    st.sampled_from(FILES).map(
        lambda f: f"--- a/{f}\n+++ b/{f}\n@@ -10,2 +10,2 @@\n-x\n-y\n+X\n+Y\n"
    ),
)
item_dict = st.fixed_dictionaries(
    {},
    optional={
        "finding_index": st.one_of(st.integers(-2, 5), json_scalar),
        "rank": st.one_of(st.integers(-2, 5), json_scalar),
        "explanation": st.one_of(any_text, st.text(min_size=700, max_size=900)),
        "diff": st.one_of(st.none(), diff_like),
    },
)
structured = st.lists(st.one_of(item_dict, json_value), max_size=8).map(lambda l: {"items": l})
deep = st.integers(1, 5000).map(lambda n: "[" * n + "]" * n)


def check_result(out):
    assert isinstance(out, list) and out
    seen = set()
    for it in out:
        assert isinstance(it, TriageItem)
        assert 0 <= it.finding_index < len(FINDINGS)
        assert it.finding_index not in seen
        seen.add(it.finding_index)
        assert it.rank >= 1
        assert 1 <= len(it.explanation) <= 600
        assert not BAD_CTRL.search(it.explanation)
        if it.diff is not None:
            assert not BAD_CTRL.search(it.diff.replace("\n", ""))
    keys = [(i.rank, i.finding_index) for i in out]
    assert keys == sorted(keys)


def run_or_classified(text):
    try:
        out = validate(text, FINDINGS, SNIPPETS)
    except ClassifiedAiError:
        return None
    check_result(out)
    return out


# Feature: ai-triage, Property 1: Validator totality
@SETTINGS
@given(st.one_of(any_text, deep))
def test_totality_arbitrary_text(text):
    run_or_classified(text)


# Feature: ai-triage, Property 1: Validator totality
@SETTINGS
@given(st.one_of(json_value, structured), st.booleans())
def test_totality_arbitrary_json(value, ascii_only):
    run_or_classified(json.dumps(value, ensure_ascii=ascii_only))


# Feature: ai-triage, Property 1: Validator totality
@SETTINGS
@given(structured)
def test_totality_structured(value):
    run_or_classified(json.dumps(value))


# ---- Property 2 ----

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@")


def diff_strategy(file):
    @st.composite
    def build(draw):
        f = draw(st.one_of(st.just(file), st.sampled_from(FILES + ["/etc/x", "../x", "a/../b"])))
        old_start = draw(st.integers(0, 20))
        old_n = draw(st.integers(0, 4))
        new_n = draw(st.integers(0, 4))
        ctx = draw(st.integers(0, 2))
        body = "".join(f"-o{i}\n" for i in range(old_n - ctx if old_n >= ctx else old_n))
        n_ctx = ctx if old_n >= ctx else 0
        body += "".join(f" c{i}\n" for i in range(n_ctx))
        body += "".join(f"+n{i}\n" for i in range(max(new_n - n_ctx, 0)))
        if draw(st.booleans()):
            hdr_old, hdr_new = old_n, new_n
        else:
            hdr_old, hdr_new = draw(st.integers(0, 5)), draw(st.integers(0, 5))
        return f"--- a/{f}\n+++ b/{f}\n@@ -{old_start},{hdr_old} +{old_start},{hdr_new} @@\n{body}"

    return build()


# Feature: ai-triage, Property 2: Diff safety
@SETTINGS
@given(st.data())
def test_diff_safety(data):
    idx = data.draw(st.integers(0, len(FILES) - 1))
    start = data.draw(st.integers(1, 15))
    end = start + data.draw(st.integers(0, 8))
    snippets = [Snippet(finding_index=idx, file=FILES[idx], start_line=start, end_line=end, text="t")]
    diff = data.draw(diff_strategy(FILES[idx]))
    text = json.dumps({"items": [{"finding_index": idx, "rank": 1, "explanation": "e", "diff": diff}]})
    out = validate(text, FINDINGS, snippets)
    d = out[0].diff
    if d is None:
        return
    lines = d.split("\n")
    assert lines[0] == f"--- a/{FILES[idx]}" and lines[1] == f"+++ b/{FILES[idx]}"
    assert sum(1 for l in lines if l.startswith(("--- ", "+++ "))) >= 2
    assert ".." not in FILES[idx].split("/") and not lines[0][6:].startswith("/")
    hunks = [l for l in lines if l.startswith("@@")]
    assert len(hunks) == 1
    m = HUNK.match(hunks[0])
    old_start, old_n = int(m.group(1)), 1 if m.group(2) is None else int(m.group(2))
    if old_n == 0:
        assert start - 1 <= old_start <= end
    else:
        assert start <= old_start and old_start + old_n - 1 <= end


# Feature: ai-triage, Property 2: Diff safety (no snippet or secret => no diff)
@SETTINGS
@given(diff_like, st.booleans())
def test_no_diff_without_snippet(diff, secret):
    fs = [Finding(tool="trivy", severity="high", file=FILES[0], line=3,
                  rule="aws-key" if secret else "DS002", message="m")]
    text = json.dumps({"items": [{"finding_index": 0, "rank": 1, "explanation": "e", "diff": diff}]})
    assert validate(text, fs, [])[0].diff is None
    if secret:
        sn = [Snippet(finding_index=0, file=FILES[0], start_line=1, end_line=20, text="t")]
        assert validate(text, fs, sn)[0].diff is None


# Feature: ai-triage, Property 1/2: round-trip (Requirement 6.11)
@SETTINGS
@given(structured)
def test_round_trip(value):
    out = run_or_classified(json.dumps(value))
    if out is None:
        return
    again = validate(json.dumps({"items": [i.model_dump() for i in out]}), FINDINGS, SNIPPETS)
    assert again == out
