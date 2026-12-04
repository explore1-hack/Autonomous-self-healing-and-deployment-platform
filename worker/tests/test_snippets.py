"""Tests for scanner_worker.snippets (ai-triage Requirement 2)."""

import os
import string

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from scanner_worker.config import (
    SNIPPET_CONTEXT_LINES,
    SNIPPET_MAX_BYTES,
    TRIAGE_MAX_FINDINGS,
)
from scanner_worker.models import Finding
from scanner_worker.snippets import MAX_FILE_BYTES, capture_snippets

MAX_WINDOW = 2 * SNIPPET_CONTEXT_LINES + 1
PBT = settings(
    max_examples=100,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)


def F(file="a.py", line=1, tool="semgrep", rule="py.rule", severity="high", message="m"):
    return Finding(tool=tool, severity=severity, file=file, line=line, rule=rule, message=message)


def write(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)
    return p


def numbered(n):
    return "\n".join(f"line{i}" for i in range(1, n + 1))


# ---------- windows ----------


def test_window_middle(tmp_path):
    write(tmp_path, "a.py", numbered(20))
    (s,) = capture_snippets(str(tmp_path), [F(line=10)])
    assert (s["start_line"], s["end_line"]) == (7, 13)
    assert s["text"].splitlines() == [f"line{i}" for i in range(7, 14)]
    assert s["finding_index"] == 0 and s["file"] == "a.py"


def test_window_clamped_at_start(tmp_path):
    write(tmp_path, "a.py", numbered(20))
    (s,) = capture_snippets(str(tmp_path), [F(line=2)])
    assert (s["start_line"], s["end_line"]) == (1, 5)


def test_window_clamped_at_end(tmp_path):
    write(tmp_path, "a.py", numbered(20))
    (s,) = capture_snippets(str(tmp_path), [F(line=19)])
    assert (s["start_line"], s["end_line"]) == (16, 20)


def test_line_out_of_range_or_empty_file_omitted(tmp_path):
    write(tmp_path, "a.py", numbered(5))
    write(tmp_path, "empty.py", "")
    assert capture_snippets(str(tmp_path), [F(line=6), F(line=0), F(file="empty.py", line=1)]) == []


# ---------- selection ----------


def test_top_k_by_input_order(tmp_path):
    write(tmp_path, "a.py", numbered(30))
    findings = [F(line=i + 1) for i in range(25)]
    out = capture_snippets(str(tmp_path), findings)
    assert TRIAGE_MAX_FINDINGS == 20
    assert [s["finding_index"] for s in out] == list(range(20))


def test_no_snippet_for_none_line(tmp_path):
    write(tmp_path, "a.py", numbered(5))
    assert capture_snippets(str(tmp_path), [F(line=None)]) == []


def test_trivy_secret_findings_have_no_snippet(tmp_path):
    write(tmp_path, "a.py", numbered(5))
    findings = [
        F(tool="trivy", rule="aws-access-key-id", line=2),
        F(tool="trivy", rule="github-pat", line=2),
        F(tool="trivy", rule="private-key", line=2),
    ]
    assert capture_snippets(str(tmp_path), findings) == []


def test_trivy_misconfig_ids_keep_snippet(tmp_path):
    write(tmp_path, "a.py", numbered(5))
    findings = [F(tool="trivy", rule=r, line=2) for r in ("AVD-AWS-0086", "DS002", "KSV001")]
    assert len(capture_snippets(str(tmp_path), findings)) == 3


def test_trivy_vulnerability_rules(tmp_path):
    write(tmp_path, "a.py", numbered(5))
    # Vulnerabilities have line None, so no snippet either way.
    assert capture_snippets(
        str(tmp_path),
        [F(tool="trivy", rule="CVE-2021-44228", line=None), F(tool="trivy", rule="GHSA-jfh8-c2jp-5v3q", line=None)],
    ) == []
    # If a vuln ever had a line: the CVE id matches the misconfig shape (snippet kept);
    # the lowercase GHSA id does not, so it is treated as a secret (fail closed, no snippet).
    cve = capture_snippets(str(tmp_path), [F(tool="trivy", rule="CVE-2021-44228", line=2)])
    ghsa = capture_snippets(str(tmp_path), [F(tool="trivy", rule="GHSA-jfh8-c2jp-5v3q", line=2)])
    assert len(cve) == 1 and ghsa == []


# ---------- redaction ----------


def _snippet_text(tmp_path, content, line=1):
    write(tmp_path, "a.py", content)
    out = capture_snippets(str(tmp_path), [F(line=line)])
    assert len(out) == 1
    return out[0]["text"]


def test_redacts_akia_key(tmp_path):
    key = "AK" + "IA" + "QWERTYUIOP" + "123456"
    text = _snippet_text(tmp_path, f"x = '{key}'\n")
    assert key not in text and "[REDACTED]" in text


def test_redacts_pem_block(tmp_path):
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
    pem = "-----BEGIN " + "RSA PRIVATE KEY-----\n" + body + "\n-----END " + "RSA PRIVATE KEY-----"
    text = _snippet_text(tmp_path, f"a\n{pem}\nb\n", line=2)
    assert body not in text and "PRIVATE KEY" not in text


def test_redacts_github_token(tmp_path):
    tok = "gh" + "p_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL5"
    text = _snippet_text(tmp_path, f"t = {tok}\n")
    assert tok not in text


def test_redacts_slack_token(tmp_path):
    tok = "xo" + "xb-" + "1234567890-abcdefghij"
    text = _snippet_text(tmp_path, f"t = {tok}\n")
    assert tok not in text


def test_redacts_password_assignment(tmp_path):
    text = _snippet_text(tmp_path, 'password = "hunter2hunter2"\n')
    assert "hunter2" not in text and "[REDACTED]" in text


def test_redacts_high_entropy_token(tmp_path):
    tok = "Zq8Xv3Lm9Pw2Rt7Yb4Nc6Hd1Kf5Jg0"
    text = _snippet_text(tmp_path, f"value {tok} end\n")
    assert tok not in text


def test_plain_code_is_kept(tmp_path):
    text = _snippet_text(tmp_path, "def hello():\n    return 1\n")
    assert "def hello()" in text and "[REDACTED]" not in text


# ---------- skipped files ----------


def test_symlink_skipped(tmp_path):
    write(tmp_path, "real.py", numbered(5))
    try:
        os.symlink(tmp_path / "real.py", tmp_path / "link.py")
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink creation not permitted here: {exc}")
    assert capture_snippets(str(tmp_path), [F(file="link.py", line=2)]) == []


def test_binary_file_skipped(tmp_path):
    write(tmp_path, "b.bin", b"abc\x00def\nline2\nline3\n")
    assert capture_snippets(str(tmp_path), [F(file="b.bin", line=2)]) == []


def test_non_regular_file_skipped(tmp_path):
    (tmp_path / "adir").mkdir()
    assert capture_snippets(str(tmp_path), [F(file="adir", line=1)]) == []


def test_oversize_file_skipped(tmp_path):
    write(tmp_path, "big.txt", "a\n" * (MAX_FILE_BYTES // 2 + 10))
    assert capture_snippets(str(tmp_path), [F(file="big.txt", line=1)]) == []


@pytest.mark.parametrize(
    "rel",
    ["../outside.py", "a/../../outside.py", "/etc/passwd", "C:/Windows/win.ini", "a\\b.py", "", "a//b.py", "."],
)
def test_unsafe_paths_rejected(tmp_path, rel):
    clone = tmp_path / "clone"
    clone.mkdir()
    write(tmp_path, "outside.py", numbered(5))
    assert capture_snippets(str(clone), [F(file=rel, line=2)]) == []


# ---------- sanitizing ----------


def test_control_chars_stripped(tmp_path):
    # \x85, \x0c, \x1c etc. are line breaks for str.splitlines, so they are not used here.
    text = _snippet_text(tmp_path, "a\x01b\x1bc\x7fd\x9fe\ttab\r\nnext\n")
    assert text.splitlines()[0] == "abcde\ttab"
    assert not any(ord(c) < 32 and c not in "\t\n" for c in text)


def test_byte_cap_on_utf8_boundary(tmp_path):
    line = "日" * 300
    write(tmp_path, "a.py", "\n".join([line] * 7))
    (s,) = capture_snippets(str(tmp_path), [F(line=4)])
    raw = s["text"].encode("utf-8")
    assert 0 < len(raw) <= SNIPPET_MAX_BYTES
    assert raw.decode("utf-8") == s["text"]
    assert "\ufffd" not in s["text"]
    assert s["text"] == ("\n".join([line] * 7))[: len(s["text"])]


# ---------- robustness ----------


def test_one_failing_finding_omits_only_itself(tmp_path):
    write(tmp_path, "a.py", numbered(5))
    findings = [F(line=2), F(file="missing.py", line=1), F(line=3)]
    out = capture_snippets(str(tmp_path), findings)
    assert [s["finding_index"] for s in out] == [0, 2]


def test_never_raises_on_garbage(tmp_path):
    write(tmp_path, "a.py", numbered(5))
    garbage = [
        Finding.model_construct(tool=None, severity=None, file=None, line=None, rule=None, message=None),
        Finding.model_construct(tool="trivy", severity="x", file="a.py", line=2, rule=123, message=1),
        Finding.model_construct(tool="semgrep", severity="x", file="a.py", line="two", rule="r", message=""),
        Finding.model_construct(tool="semgrep", severity="x", file=42, line=1, rule="r", message=""),
        Finding.model_construct(tool="semgrep", severity="x", file="a\x00b", line=1.5, rule="r", message=""),
        object(),
        None,
    ]
    assert isinstance(capture_snippets(str(tmp_path), garbage), list)
    assert capture_snippets(str(tmp_path), None) == []
    assert capture_snippets(str(tmp_path / "nonexistent"), [F()]) == []


# ---------- properties ----------

_line_text = st.text(
    alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters="\r\n"),
    max_size=400,
)


@PBT
@given(
    files=st.lists(st.lists(_line_text, min_size=0, max_size=40), min_size=1, max_size=3),
    picks=st.lists(
        st.tuples(st.integers(0, 3), st.one_of(st.none(), st.integers(-2, 45)), st.sampled_from(["semgrep", "trivy"]),
                  st.sampled_from(["py.rule", "AVD-AWS-0086", "aws-access-key-id"])),
        max_size=40,
    ),
)
def test_property_7_snippet_bounds(tmp_path_factory, files, picks):
    # Feature: ai-triage, Property 7: Snippet bounds
    root = tmp_path_factory.mktemp("p7")
    line_counts = []
    for i, lines in enumerate(files):
        write(root, f"f{i}.txt", "\n".join(lines))
        # The implementation splits with str.splitlines (which also breaks on \x0c, \x85, ...).
        line_counts.append(len("\n".join(lines).splitlines()))
    findings = [F(file=f"f{fi}.txt", line=ln, tool=tool, rule=rule) for fi, ln, tool, rule in picks]
    out = capture_snippets(str(root), findings)
    assert len(out) <= TRIAGE_MAX_FINDINGS
    seen = set()
    for s in out:
        assert 0 <= s["finding_index"] < min(len(findings), TRIAGE_MAX_FINDINGS)
        assert s["finding_index"] not in seen
        seen.add(s["finding_index"])
        src = findings[s["finding_index"]]
        assert src.line is not None
        assert not (src.tool == "trivy" and src.rule == "aws-access-key-id")
        assert len(s["text"].encode("utf-8")) <= SNIPPET_MAX_BYTES
        assert s["end_line"] - s["start_line"] + 1 <= MAX_WINDOW
        n = line_counts[int(src.file[1:-4])]
        assert 1 <= s["start_line"] <= src.line <= s["end_line"] <= n


_ALNUM = string.ascii_letters + string.digits
_upper_digit = string.ascii_uppercase + string.digits


@st.composite
def secret_tokens(draw):
    kind = draw(st.sampled_from(["akia", "ghp", "xoxb", "entropy", "password"]))
    if kind == "akia":
        return "AK" + "IA" + draw(st.text(_upper_digit, min_size=16, max_size=16))
    if kind == "ghp":
        return "gh" + "p_" + draw(st.text(_ALNUM, min_size=20, max_size=40))
    if kind == "xoxb":
        return "xo" + "xb-" + draw(st.text(string.digits + "abcdef", min_size=10, max_size=30))
    if kind == "password":
        return "password = " + draw(st.text(_ALNUM, min_size=6, max_size=20))
    chars = draw(st.lists(st.sampled_from(_ALNUM), min_size=20, max_size=40, unique=True))
    return "".join(chars)  # >= 20 distinct chars: entropy >= log2(20) > 4.0


@PBT
@given(
    tokens=st.lists(secret_tokens(), min_size=1, max_size=3),
    before=st.lists(st.text(string.ascii_lowercase + " (){}=", max_size=30), max_size=4),
    after=st.lists(st.text(string.ascii_lowercase + " (){}=", max_size=30), max_size=4),
)
def test_property_3_no_secret_leakage_capture(tmp_path_factory, tokens, before, after):
    # Feature: ai-triage, Property 3: No secret leakage (capture side)
    root = tmp_path_factory.mktemp("p3")
    lines = list(before) + [f"x {t} y" for t in tokens] + list(after)
    write(root, "a.txt", "\n".join(lines))
    findings = [F(file="a.txt", line=i + 1) for i in range(len(lines))]
    out = capture_snippets(str(root), findings)
    for s in out:
        for t in tokens:
            secret = t.split(" = ", 1)[1] if t.startswith("password = ") else t
            assert secret not in s["text"]
