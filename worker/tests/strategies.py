"""Shared Hypothesis strategies for normalizer property tests.

Raw dicts mimic real semgrep/trivy JSON, mixed with malformed, missing-key and
wrong-type entries. Secret ``Match``/``Code`` always contain SECRETMARK so
property 11 can assert the marker never reaches any output field.
"""

from hypothesis import strategies as st

CLONE_PREFIX = "/work/clones/job-abc"
SECRET_MARKER = "SECRETMARK"

_ident = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-_", min_size=1, max_size=12)
_segment = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=1, max_size=8)

# ---- paths -----------------------------------------------------------------
_rel_path = st.lists(_segment, min_size=1, max_size=4).map("/".join)
_traversal = st.tuples(_rel_path, _rel_path).map(lambda t: f"{t[0]}/../{t[1]}")

safe_path = st.one_of(
    _rel_path,
    _rel_path.map(lambda p: f"{CLONE_PREFIX}/{p}"),
)
unsafe_path = st.one_of(
    _traversal,
    _traversal.map(lambda p: f"{CLONE_PREFIX}/{p}"),
    _rel_path.map(lambda p: f"/etc/{p}"),  # absolute, outside clone dir
    _rel_path.map(lambda p: f"/work/clones/other-job/{p}"),
    _rel_path.map(lambda p: f"/{p}"),
    _rel_path.map(lambda p: p.replace("/", "\\")),  # backslashes (safe, relative)
    _traversal.map(lambda p: p.replace("/", "\\")),  # backslash traversal
    st.just(CLONE_PREFIX),
    st.just(""),
)
any_path = st.one_of(safe_path, safe_path, unsafe_path)

# ---- scalars ---------------------------------------------------------------
garbage_severity = st.one_of(
    st.text(max_size=12),
    st.sampled_from(["", "error", "Warning", "critical", "UNKNOWN", "  HIGH ", "None"]),
    st.none(),
    st.integers(),
    st.lists(st.integers(), max_size=2),
)
semgrep_severity = st.one_of(st.sampled_from(["ERROR", "WARNING", "INFO"]), garbage_severity)
trivy_severity = st.one_of(
    st.sampled_from(["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]), garbage_severity
)

_control = st.sampled_from(["\x00", "\x07", "\x1b", "\n", "\r", "\t", "\x7f", "\x85"])
messages = st.one_of(
    st.text(max_size=80),
    st.lists(st.one_of(st.text(max_size=20), _control), min_size=1, max_size=12).map("".join),
    st.text(alphabet="abc \x00\n\x1b", min_size=501, max_size=900),  # > 500 chars
)
# line values: valid, zero, negative, wrong type
lines = st.one_of(
    st.integers(min_value=1, max_value=100000),
    st.integers(min_value=-5, max_value=0),
    st.none(),
    st.booleans(),
    st.text(max_size=3),
    st.floats(allow_nan=False, allow_infinity=False),
)
_good_line = st.integers(min_value=1, max_value=100000)

secret_value = st.tuples(st.text(max_size=10), st.text(max_size=10)).map(
    lambda t: f"{t[0]}{SECRET_MARKER}{t[1]}"
)

junk = st.one_of(
    st.none(), st.integers(), st.text(max_size=5), st.booleans(),
    st.lists(st.integers(), max_size=2), st.dictionaries(st.text(max_size=3), st.integers(), max_size=2),
)


def _drop_key(d: dict, key: str) -> dict:
    return {k: v for k, v in d.items() if k != key}


# ---- semgrep ---------------------------------------------------------------
check_id = st.tuples(
    st.sampled_from(["", "opt.semgrep-rules.", "a.b.c."]), _ident
).map("".join)


@st.composite
def semgrep_result_valid(draw, path=None):
    extra = {"severity": draw(semgrep_severity), "message": draw(messages)}
    if draw(st.booleans()):
        extra["lines"] = draw(secret_value)  # must never be read
    return {
        "check_id": draw(check_id),
        "path": draw(path if path is not None else any_path),
        "start": {"line": draw(lines), "col": 1},
        "end": {"line": 1, "col": 2},
        "extra": extra,
    }


@st.composite
def semgrep_result_malformed(draw):
    base = draw(semgrep_result_valid(path=safe_path))
    kind = draw(st.sampled_from(["missing", "wrongtype", "nonobject", "bad_extra"]))
    if kind == "missing":
        return _drop_key(base, draw(st.sampled_from(["check_id", "path", "extra"])))
    if kind == "wrongtype":
        base[draw(st.sampled_from(["check_id", "path", "start"]))] = draw(junk)
        return base
    if kind == "bad_extra":
        base["extra"] = draw(st.one_of(junk, st.just({}), st.just({"severity": "ERROR"})))
        return base
    return draw(junk)


semgrep_result = st.one_of(
    semgrep_result_valid(), semgrep_result_valid(), semgrep_result_malformed()
)


@st.composite
def semgrep_raw(draw, max_size=30):
    results = draw(st.lists(semgrep_result, max_size=max_size))
    return {"results": results, "errors": []}


semgrep_raw_odd = st.one_of(
    st.just({}), st.just({"results": None}), st.just({"results": "x"}), st.none(), junk
)

# ---- trivy -----------------------------------------------------------------
_version = st.one_of(st.none(), st.text(alphabet="0123456789.", max_size=8))


@st.composite
def trivy_vuln(draw):
    v = {
        "VulnerabilityID": "CVE-" + draw(st.text(alphabet="0123456789-", min_size=3, max_size=10)),
        "PkgName": draw(_ident),
        "InstalledVersion": draw(_version),
        "FixedVersion": draw(_version),
        "Severity": draw(trivy_severity),
        "Title": draw(messages),
    }
    return v


@st.composite
def trivy_secret(draw):
    return {
        "RuleID": draw(_ident),
        "Category": draw(_ident),
        "Severity": draw(trivy_severity),
        "Title": draw(messages),
        "StartLine": draw(lines),
        "EndLine": 1,
        "Match": draw(secret_value),
        "Code": {"Lines": [{"Number": 1, "Content": draw(secret_value)}]}
        if draw(st.booleans())
        else draw(secret_value),
    }


@st.composite
def trivy_misconf(draw):
    return {
        "ID": draw(_ident),
        "Severity": draw(trivy_severity),
        "Title": draw(messages),
        "Message": draw(messages),
        "Status": draw(st.sampled_from(["FAIL", "FAIL", "PASS", None])),
        "CauseMetadata": {"StartLine": draw(lines)},
    }


def _malform(draw, strat, keys):
    base = draw(strat)
    kind = draw(st.sampled_from(["missing", "wrongtype", "nonobject"]))
    if kind == "missing":
        return _drop_key(base, draw(st.sampled_from(keys)))
    if kind == "wrongtype":
        base[draw(st.sampled_from(keys))] = draw(junk)
        return base
    return draw(junk)


@st.composite
def _entry(draw, strat, keys):
    if draw(st.integers(0, 4)) == 0:
        return _malform(draw, strat, keys)
    return draw(strat)


@st.composite
def trivy_result(draw):
    r = {
        "Target": draw(any_path),
        "Class": draw(st.sampled_from(["lang-pkgs", "secret", "config", "os-pkgs"])),
        "Type": draw(st.sampled_from(["pip", "npm", "dockerfile", "terraform", ""])),
    }
    for key, strat, keys in (
        ("Vulnerabilities", trivy_vuln(), ["VulnerabilityID", "PkgName"]),
        ("Secrets", trivy_secret(), ["RuleID", "Title"]),
        ("Misconfigurations", trivy_misconf(), ["ID", "Message"]),
    ):
        mode = draw(st.integers(0, 5))
        if mode == 0:
            continue  # key absent
        if mode == 1:
            r[key] = draw(junk)  # wrong container type
            continue
        r[key] = draw(st.lists(_entry(strat, keys), max_size=6))
    return r


@st.composite
def trivy_raw(draw, max_size=30):
    items = draw(
        st.lists(
            st.one_of(trivy_result(), trivy_result(), trivy_result(), junk),
            max_size=max(1, max_size // 5),
        )
    )
    return {"Results": items}


trivy_raw_odd = st.one_of(
    st.just({}), st.just({"Results": None}), st.just({"Results": "x"}), st.none(), junk
)


# ---- composites ------------------------------------------------------------
@st.composite
def raw_inputs(draw):
    """(semgrep_raw, trivy_raw, prefix) with occasional odd top-level shapes."""
    s = draw(st.one_of(semgrep_raw(), semgrep_raw(), semgrep_raw_odd))
    t = draw(st.one_of(trivy_raw(), trivy_raw(), trivy_raw_odd))
    return s, t, CLONE_PREFIX


@st.composite
def valid_semgrep_raw(draw, max_size=30):
    """Only well-formed semgrep results (safe paths, valid messages)."""
    results = draw(st.lists(semgrep_result_valid(path=safe_path), max_size=max_size))
    return {"results": results, "errors": []}


@st.composite
def duplicate_semgrep_raw(draw):
    """Semgrep batch where >= 2 entries share (file, line, rule) but differ in message."""
    base = draw(semgrep_result_valid(path=safe_path))
    base["start"] = {"line": draw(_good_line)}
    copies = []
    for i in range(draw(st.integers(2, 4))):
        c = dict(base)
        c["extra"] = {"severity": draw(semgrep_severity), "message": f"dup-{i}"}
        copies.append(c)
    return {"results": copies, "errors": []}


@st.composite
def large_batch(draw, min_count=1001, max_count=1300):
    """(semgrep_raw, trivy_raw, prefix) yielding > 1000 unique valid findings.

    Built from one integer draw (no per-item draws) so it stays fast.
    """
    n = draw(st.integers(min_count, max_count))
    sev = ["ERROR", "WARNING", "INFO", "bogus"]
    tsev = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
    half = n // 2
    semgrep = {
        "results": [
            {
                "check_id": f"opt.semgrep-rules.rule-{i}",
                "path": f"{CLONE_PREFIX}/src/f{i % 50}.py",
                "start": {"line": i + 1},
                "extra": {"severity": sev[i % 4], "message": f"msg {i}"},
            }
            for i in range(half)
        ],
        "errors": [],
    }
    trivy = {
        "Results": [
            {
                "Target": "requirements.txt",
                "Class": "lang-pkgs",
                "Type": "pip",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": f"CVE-2024-{i}",
                        "PkgName": f"pkg{i}",
                        "InstalledVersion": "1.0",
                        "FixedVersion": "1.1",
                        "Severity": tsev[i % 5],
                        "Title": "t",
                    }
                    for i in range(n - half)
                ],
            }
        ]
    }
    return semgrep, trivy, CLONE_PREFIX
