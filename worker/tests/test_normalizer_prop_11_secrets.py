"""Feature: scan-worker, Property 11: No secret value leakage

The normalizer must never copy Trivy ``Match``/``Code``/``Secret`` values or
Semgrep ``extra.lines`` into any Finding field.

Edge case (excluded from generation): if a secret-like value also appears in a
field the normalizer DOES copy (e.g. ``Title``), it is not scrubbed. Req 7.16
forbids copying the matched-value fields, not scrubbing arbitrary text, so the
Title/RuleID/Category/Target generated here never contain the secret.

**Validates: Requirements 7.16**
"""

import string

from hypothesis import given, settings
from hypothesis import strategies as st

from scanner_worker.normalizer import (
    normalize,
    normalize_full,
    normalize_with_summary,
)
from tests.strategies import CLONE_PREFIX, SECRET_MARKER, raw_inputs

_ordinary = st.text(alphabet=string.ascii_lowercase + " -_", min_size=1, max_size=20)
_rule = st.text(alphabet=string.ascii_lowercase + string.digits + "-", min_size=1, max_size=12)

_noise = st.text(alphabet=string.ascii_letters + string.digits + "+/=!@#$%^&*", max_size=24)
_embedded = st.tuples(_noise, _noise).map(lambda t: f"{t[0]}{SECRET_MARKER}{t[1]}")
_aws = st.text(alphabet=string.ascii_uppercase + string.digits, min_size=16, max_size=16).map(
    lambda s: "AKIA" + s
)
_secret = st.one_of(_embedded, _aws)


def _dump(obj) -> str:
    if isinstance(obj, tuple):
        return "".join(_dump(o) for o in obj)
    if isinstance(obj, list):
        return "[" + ",".join(f.model_dump_json() for f in obj) + "]"
    return str(obj)


@settings(max_examples=100)
@given(raw_inputs())
def test_marker_never_in_output(inp):
    s, t, prefix = inp
    outputs = (
        normalize_full(s, t, prefix),
        normalize(s, t, prefix),
        normalize_with_summary(s, t, prefix),
    )
    for out in outputs:
        assert SECRET_MARKER not in _dump(out)


@settings(max_examples=100)
@given(
    secret=_secret,
    code_form=st.sampled_from(["string", "lines"]),
    secret_key=_secret,
    rule=_rule,
    title=_ordinary,
    category=_ordinary,
    line=st.integers(min_value=1, max_value=100000),
)
def test_trivy_secret_value_never_copied(secret, code_form, secret_key, rule, title, category, line):
    code = (
        secret
        if code_form == "string"
        else {"Lines": [{"Number": line, "Content": secret, "Highlighted": secret}]}
    )
    trivy = {
        "Results": [
            {
                "Target": "app/config.py",
                "Class": "secret",
                "Secrets": [
                    {
                        "RuleID": rule,
                        "Category": category,
                        "Severity": "HIGH",
                        "Title": title,
                        "StartLine": line,
                        "EndLine": line,
                        "Match": secret,
                        "Code": code,
                        "Secret": secret_key,
                    }
                ],
            }
        ]
    }
    for out in (
        normalize_full({}, trivy, CLONE_PREFIX),
        normalize({}, trivy, CLONE_PREFIX),
        normalize_with_summary({}, trivy, CLONE_PREFIX),
    ):
        findings = out if isinstance(out, list) else out[0]
        assert len(findings) == 1
        assert findings[0].rule == rule
        assert findings[0].line == line
        dumped = _dump(out)
        assert secret not in dumped
        assert secret_key not in dumped
