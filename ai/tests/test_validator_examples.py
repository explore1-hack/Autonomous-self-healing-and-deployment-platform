"""Example tests for ai_triage.validator (Requirement 6)."""
import json

import pytest

from ai_triage.errors import INVALID_OUTPUT, ClassifiedAiError
from ai_triage.models import Finding, Snippet
from ai_triage.validator import validate

FILE = "src/a.py"
DIFF = f"--- a/{FILE}\n+++ b/{FILE}\n@@ -10,2 +10,2 @@\n-x\n-y\n+X\n+Y\n"


def finding(file=FILE, tool="semgrep", rule="r.rule", line=10):
    return Finding(tool=tool, severity="high", file=file, line=line, rule=rule, message="m")


def snip(index=0, file=FILE, start=8, end=14):
    return Snippet(finding_index=index, file=file, start_line=start, end_line=end, text="t")


def raw(*items):
    return json.dumps({"items": list(items)})


def item(index=0, rank=1, explanation="because", **extra):
    return {"finding_index": index, "rank": rank, "explanation": explanation, **extra}


def run(text, findings=None, snippets=None):
    return validate(text, findings or [finding()], [snip()] if snippets is None else snippets)


def rejects(text, findings=None, snippets=None):
    with pytest.raises(ClassifiedAiError) as e:
        run(text, findings, snippets)
    assert INVALID_OUTPUT in str(e.value) or getattr(e.value, "code", INVALID_OUTPUT) == INVALID_OUTPUT


def test_valid_result():
    out = run(raw(item(diff=DIFF)))
    assert len(out) == 1
    assert out[0].finding_index == 0 and out[0].rank == 1
    assert out[0].explanation == "because" and out[0].diff == DIFF


@pytest.mark.parametrize("idx", [-1, 1, 99, "0", 0.0, True, None])
def test_bad_index_dropped(idx):
    out = run(raw(item(index=idx), item(index=0, rank=2)))
    assert [i.finding_index for i in out] == [0]


def test_duplicate_index_keeps_first():
    out = run(raw(item(rank=3, explanation="first"), item(rank=1, explanation="second")))
    assert len(out) == 1 and out[0].explanation == "first" and out[0].rank == 3


@pytest.mark.parametrize("rank", [0, -1, "1", 1.5, True, None])
def test_bad_rank_dropped(rank):
    rejects(raw(item(rank=rank)))


@pytest.mark.parametrize("expl", ["", "   \n\t", None, 5, [], "\x00\x01"])
def test_bad_explanation_dropped(expl):
    rejects(raw(item(explanation=expl)))


def test_oversize_input_rejected():
    rejects(raw(item(explanation="a" * (64 * 1024))))


def test_just_under_limit_accepted():
    pad = " " * (64 * 1024 - len(raw(item())) - 10)
    assert len(run(raw(item()) + pad)) == 1


@pytest.mark.parametrize(
    "text", ["not json", "", "[]", '[{"finding_index":0}]', "{}", '{"items": 5}', "null", "{} {}"]
)
def test_non_object_or_schema_mismatch(text):
    rejects(text)


def test_fenced_json_rejected():
    rejects("```json\n" + raw(item()) + "\n```")


def test_non_text_rejected():
    with pytest.raises(ClassifiedAiError):
        validate(None, [finding()], [])  # type: ignore[arg-type]


def test_non_dict_items_skipped():
    out = run(raw(5, "x", None, item()))
    assert len(out) == 1


def test_control_chars_stripped_keeps_newline_and_tab():
    out = run(raw(item(explanation="a\x00b\x07c\x1bd\x7fe\x85f\ng\th\r")))
    assert out[0].explanation == "abcdef\ng\th"


def test_explanation_capped_at_600():
    out = run(raw(item(explanation="x" * 5000)))
    assert len(out[0].explanation) == 600


# ---- diffs ----

def diff_for(path_a=FILE, path_b=None, hunk="@@ -10,2 +10,2 @@", body="-x\n-y\n+X\n+Y\n"):
    return f"--- a/{path_a}\n+++ b/{path_b or path_a}\n{hunk}\n{body}"


def kept(diff, findings=None, snippets=None):
    return run(raw(item(diff=diff)), findings, snippets)[0].diff


def test_diff_wrong_file():
    assert kept(diff_for("src/other.py")) is None
    assert kept(diff_for(FILE, "src/other.py")) is None


@pytest.mark.parametrize("p", ["/etc/passwd", "C:/x/a.py", "C:\\x\\a.py", "src/../a.py", "../a.py", "src\\a.py"])
def test_diff_unsafe_path(p):
    f = [finding(file=p)]
    assert kept(diff_for(p), f, [snip(file=p)]) is None


def test_diff_absolute_path_mismatch_with_finding():
    assert kept(diff_for("/src/a.py")) is None


def test_diff_nul_never_survives():
    # Control characters (incl. NUL) are stripped from every string before the
    # diff checks (Req 6.4), so a NUL never reaches the stored diff.
    assert kept(DIFF.replace("-x", "-x\x00")) == DIFF
    assert "\x00" not in (kept(DIFF.replace("a.py", "a.py\x00")) or "")


@pytest.mark.parametrize("hunk", ["@@ -1,2 +1,2 @@", "@@ -14,2 +14,2 @@", "@@ -20,2 +20,2 @@"])
def test_diff_out_of_range(hunk):
    assert kept(diff_for(hunk=hunk)) is None


def test_diff_range_boundaries_kept():
    assert kept(diff_for(hunk="@@ -8,2 +8,2 @@")) is not None
    assert kept(diff_for(hunk="@@ -13,2 +13,2 @@")) is not None
    assert kept(diff_for(hunk="@@ -14,1 +14,1 @@", body="-x\n+X\n")) is not None


def test_diff_malformed_hunk_header():
    assert kept(diff_for(hunk="@@ -10,2 @@")) is None
    assert kept(diff_for(hunk="@@ bogus @@")) is None


def test_diff_counts_mismatch_body():
    assert kept(diff_for(hunk="@@ -10,3 +10,2 @@")) is None
    assert kept(diff_for(hunk="@@ -10,2 +10,3 @@")) is None


def test_diff_two_files():
    d = DIFF + f"--- a/{FILE}\n+++ b/{FILE}\n@@ -10,1 +10,1 @@\n-x\n+X\n"
    assert kept(d) is None


def test_diff_two_hunks():
    d = DIFF + "@@ -12,1 +12,1 @@\n-x\n+X\n"
    assert kept(d) is None


def test_diff_over_4096_bytes():
    body = "-x\n" + "".join("+" + "y" * 100 + "\n" for _ in range(45))
    d = diff_for(hunk="@@ -10,1 +10,45 @@", body=body)
    assert len(d.encode()) > 4096
    assert kept(d) is None


def test_diff_no_snippet():
    assert kept(DIFF, snippets=[]) is None
    assert kept(DIFF, snippets=[snip(index=3)]) is None
    assert validate(raw(item(diff=DIFF)), [finding()])[0].diff is None


def test_secret_finding_diff_dropped_explanation_kept():
    f = [finding(tool="trivy", rule="aws-access-key-id", line=10)]
    out = run(raw(item(explanation="rotate it", diff=DIFF)), f)
    assert out[0].diff is None and out[0].explanation == "rotate it"


def test_trivy_misconfig_diff_kept():
    f = [finding(tool="trivy", rule="DS002", line=10)]
    assert kept(DIFF, f) == DIFF


def test_zero_old_lines_hunk_inside_range_kept():
    # Decision: a pure insertion (old count 0) is kept when it is placed after a
    # line in [start-1, end]; the insertion point never leaves the snippet window.
    d = diff_for(hunk="@@ -10,0 +11,1 @@", body="+new\n")
    assert kept(d) == d
    d = diff_for(hunk="@@ -7,0 +8,1 @@", body="+new\n")
    assert kept(d) == d
    assert kept(diff_for(hunk="@@ -6,0 +7,1 @@", body="+new\n")) is None
    assert kept(diff_for(hunk="@@ -15,0 +16,1 @@", body="+new\n")) is None


def test_no_newline_marker_accepted_and_not_counted():
    d = diff_for(hunk="@@ -10,1 +10,1 @@", body="-x\n\\ No newline at end of file\n+X\n\\ No newline at end of file\n")
    assert kept(d) == d


def test_blank_body_line_rejected():
    assert kept(diff_for(hunk="@@ -10,1 +10,1 @@", body="-x\n\n+X\n")) is None


def test_ordering_by_rank_then_index():
    fs = [finding(), finding(), finding()]
    out = validate(raw(item(2, 1), item(0, 2), item(1, 1), item(1, 5)), fs, [])
    assert [(i.rank, i.finding_index) for i in out] == [(1, 1), (1, 2), (2, 0)]


def test_zero_usable_items():
    rejects(raw())
    rejects(raw(item(index=7)))
