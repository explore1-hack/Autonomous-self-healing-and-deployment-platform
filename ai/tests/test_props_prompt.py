"""Property tests for prompt construction."""

import copy
import json

from hypothesis import given, settings
from hypothesis import strategies as st

from ai_triage.prompt import build_prompt, select_triage_set

# Ordinary text never contains 'Q', so planted markers cannot occur by chance.
_text = st.text(alphabet=st.characters(blacklist_characters="Q", blacklist_categories=("Cs",)), max_size=60)
_marker = st.integers(min_value=0, max_value=10**9).map(lambda n: f"QQMARK{n}QQ")


@st.composite
def _finding(draw, secret=None, marker=None):
    is_secret = draw(st.booleans()) if secret is None else secret
    msg = draw(_text)
    if marker:
        msg = msg + marker
    return {
        "tool": "trivy" if is_secret else draw(st.sampled_from(["semgrep", "trivy"])),
        "severity": draw(st.sampled_from(["low", "medium", "high", "critical"])),
        "file": draw(_text),
        "line": draw(st.none() | st.integers(1, 5000)),
        "rule": "aws-access-key-id" if is_secret else draw(
            st.sampled_from(["rule.x", "CVE-2023-1234", "AVD-AWS-0086"])
        ),
        "message": msg,
    }


@st.composite
def _inputs(draw):
    findings = draw(st.lists(_finding(), max_size=30))
    snippets = [
        {
            "finding_index": i,
            "start_line": 1,
            "end_line": 5,
            "text": draw(_text),
        }
        for i in range(len(findings))
        if draw(st.booleans())
    ]
    return findings, snippets


# Feature: ai-triage, Property 4: Cache determinism (determinism half): equal inputs
# give byte-identical prompt messages and data section.
@settings(max_examples=100, deadline=None)
@given(_inputs())
def test_property_4_prompt_deterministic(inp):
    findings, snippets = inp
    a = build_prompt(select_triage_set(findings, snippets))
    b = build_prompt(
        select_triage_set(copy.deepcopy(findings), copy.deepcopy(snippets))
    )
    assert a == b
    assert a["data_section"].encode() == b["data_section"].encode()
    assert json.dumps(a["messages"]).encode() == json.dumps(b["messages"]).encode()


# Feature: ai-triage, Property 3: No secret leakage (prompt side): markers in secret
# findings' messages and in their snippets never appear in the prompt.
@settings(max_examples=100, deadline=None)
@given(
    st.lists(st.tuples(st.booleans(), _marker, _marker), max_size=25),
    st.data(),
)
def test_property_3_no_secret_leakage_in_prompt(spec, data):
    findings, snippets, markers = [], [], []
    for i, (is_secret, m_msg, m_snip) in enumerate(spec):
        findings.append(data.draw(_finding(secret=is_secret, marker=m_msg if is_secret else None)))
        if is_secret:
            markers += [m_msg, m_snip]
            snippets.append(
                {"finding_index": i, "start_line": 1, "end_line": 3, "text": "code " + m_snip}
            )
    prompt = build_prompt(select_triage_set(findings, snippets))
    rendered = json.dumps(prompt["messages"], ensure_ascii=False) + prompt["data_section"]
    for m in markers:
        assert m not in rendered
