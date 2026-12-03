"""Feature: scan-worker, Property 6: Message bound and sanitization

Rule (normalizer._clean_message): remove every character whose Unicode
category is Cc (C0, DEL, C1, including NUL, TAB, LF, CR), then keep the first
500 code points. Surrogates (Cs) and other categories are kept.

**Validates: Requirements 7.9**
"""

import unicodedata

from hypothesis import given, settings
from hypothesis import strategies as st

from scanner_worker.normalizer import normalize_full
from tests import strategies as S

PREFIX = S.CLONE_PREFIX
LIMIT = 500

_ctrl_chars = st.sampled_from(
    ["\x00", "\x01", "\x07", "\t", "\n", "\r", "\x1b", "\x1f", "\x7f", "\x80", "\x85", "\x9f"]
)
_pieces = st.one_of(
    st.text(max_size=30),
    st.text(alphabet=st.characters(codec="utf-8"), max_size=30),
    st.text(alphabet=st.characters(min_codepoint=0xD800, max_codepoint=0xDFFF), max_size=3),
    _ctrl_chars,
)
any_message = st.one_of(
    st.just(""),
    st.lists(_pieces, max_size=15).map("".join),
    st.lists(_pieces, min_size=1, max_size=5).map("".join).flatmap(
        lambda s: st.integers(min_value=1, max_value=700).map(lambda n: (s * n)[: LIMIT + 200])
    ),
    st.integers(min_value=LIMIT - 2, max_value=LIMIT + 50).map(lambda n: "a\n" * n),
)


def _expected(text: str) -> str:
    stripped = "".join(c for c in text if unicodedata.category(c) != "Cc")
    return stripped[:LIMIT]


def _check_shape(msg):
    assert isinstance(msg, str)
    assert len(msg) <= LIMIT
    assert all(unicodedata.category(c) != "Cc" for c in msg)


def _semgrep(msg):
    return {
        "results": [
            {
                "check_id": "opt.semgrep-rules.r1",
                "path": f"{PREFIX}/a.py",
                "start": {"line": 1},
                "extra": {"severity": "ERROR", "message": msg},
            }
        ]
    }


def _trivy_secret(msg):
    sec = {"RuleID": "k", "Severity": "HIGH", "Title": msg, "StartLine": 1}
    return {"Results": [{"Target": "a.txt", "Secrets": [sec]}]}


def _trivy_misconf(msg):
    mis = {"ID": "DS001", "Severity": "LOW", "Message": msg, "Status": "FAIL"}
    return {"Results": [{"Target": "Dockerfile", "Misconfigurations": [mis]}]}


@settings(max_examples=100, deadline=None)
@given(S.raw_inputs())
def test_all_emitted_messages_bounded_and_clean(inputs):
    # Feature: scan-worker, Property 6: Message bound and sanitization
    semgrep, trivy, prefix = inputs
    for f in normalize_full(semgrep, trivy, prefix):
        _check_shape(f.message)


@settings(max_examples=100, deadline=None)
@given(any_message)
def test_semgrep_message_exact_sanitization(msg):
    # Feature: scan-worker, Property 6: Message bound and sanitization
    out = normalize_full(_semgrep(msg), {}, PREFIX)
    assert len(out) == 1
    _check_shape(out[0].message)
    assert out[0].message == _expected(msg)


@settings(max_examples=100, deadline=None)
@given(any_message)
def test_trivy_secret_message_exact_sanitization(msg):
    # Feature: scan-worker, Property 6: Message bound and sanitization
    out = normalize_full({}, _trivy_secret(msg), PREFIX)
    assert len(out) == 1
    _check_shape(out[0].message)
    assert out[0].message == _expected(msg)


@settings(max_examples=100, deadline=None)
@given(any_message)
def test_trivy_misconfig_message_exact_sanitization(msg):
    # Feature: scan-worker, Property 6: Message bound and sanitization
    out = normalize_full({}, _trivy_misconf(msg), PREFIX)
    assert len(out) == 1
    _check_shape(out[0].message)
    assert out[0].message == _expected(msg)


_ver = st.one_of(st.none(), st.just(""), any_message)
_pkg = any_message.filter(lambda s: s != "")


@settings(max_examples=100, deadline=None)
@given(_pkg, _ver, _ver)
def test_trivy_vulnerability_message(pkg, installed, fixed):
    # Feature: scan-worker, Property 6: Message bound and sanitization (Req 7.10)
    vuln = {"VulnerabilityID": "CVE-1", "PkgName": pkg, "Severity": "HIGH"}
    if installed is not None:
        vuln["InstalledVersion"] = installed
    if fixed is not None:
        vuln["FixedVersion"] = fixed
    raw = {"Results": [{"Target": "package.json", "Vulnerabilities": [vuln]}]}
    out = normalize_full({}, raw, PREFIX)
    assert len(out) == 1
    msg = out[0].message
    _check_shape(msg)

    text = pkg
    if installed:
        text += f": installed {installed}"
    if fixed:
        text += f", fixed in {fixed}"
    assert msg == _expected(text)


@settings(max_examples=100, deadline=None)
@given(
    st.text(alphabet="abcdefghij-_", min_size=1, max_size=20),
    st.text(alphabet="0123456789.", min_size=1, max_size=10),
    st.one_of(st.none(), st.text(alphabet="0123456789.", min_size=1, max_size=10)),
)
def test_trivy_vulnerability_message_contains_parts_when_short(pkg, installed, fixed):
    # Feature: scan-worker, Property 6: Message bound and sanitization (Req 7.10)
    vuln = {
        "VulnerabilityID": "CVE-1",
        "PkgName": pkg,
        "InstalledVersion": installed,
        "Severity": "HIGH",
    }
    if fixed is not None:
        vuln["FixedVersion"] = fixed
    raw = {"Results": [{"Target": "package.json", "Vulnerabilities": [vuln]}]}
    (f,) = normalize_full({}, raw, PREFIX)
    assert pkg in f.message and installed in f.message
    if fixed is not None:
        assert fixed in f.message
    else:
        assert "fixed" not in f.message
