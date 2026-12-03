"""Unit tests for scanner_worker.normalizer (Req 7, 14.1)."""

import json

import pytest

from scanner_worker.normalizer import (
    normalize,
    normalize_full,
    normalize_with_summary,
    summarize,
)

P = "/work/clone"
ZERO = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}


def sg(path="/work/clone/a.py", sev="ERROR", line=3, cid="opt.semgrep-rules.r1",
       msg="m", **kw):
    item = {
        "check_id": cid,
        "path": path,
        "start": {"line": line},
        "extra": {"severity": sev, "message": msg, "lines": "SEMGREPLINESECRET"},
    }
    item.update(kw)
    return {"results": [item]}


def tv_vuln(**kw):
    v = {"VulnerabilityID": "CVE-1", "PkgName": "pkg", "InstalledVersion": "1.0",
         "FixedVersion": "1.1", "Severity": "HIGH"}
    v.update(kw)
    return {"Results": [{"Target": "req.txt", "Vulnerabilities": [v]}]}


def sev1(findings):
    assert len(findings) == 1
    return findings[0]


# ---- severity ----
@pytest.mark.parametrize("raw,exp", [
    ("ERROR", "high"), ("WARNING", "medium"), ("INFO", "low"),
    ("WEIRD", "info"), (None, "info"),
])
def test_semgrep_severity(raw, exp):
    data = sg(sev=raw)
    if raw is None:
        del data["results"][0]["extra"]["severity"]
    f, _ = normalize(data, None, P)
    assert sev1(f).severity == exp


@pytest.mark.parametrize("raw,exp", [
    ("CRITICAL", "critical"), ("HIGH", "high"), ("MEDIUM", "medium"),
    ("LOW", "low"), ("UNKNOWN", "info"), ("OTHER", "info"), (None, "info"),
])
def test_trivy_severity(raw, exp):
    data = tv_vuln(Severity=raw)
    if raw is None:
        del data["Results"][0]["Vulnerabilities"][0]["Severity"]
    f, _ = normalize(None, data, P)
    assert sev1(f).severity == exp


# ---- paths ----
def test_semgrep_absolute_path_stripped():
    f, _ = normalize(sg(path="/work/clone/src/a.py"), None, P)
    assert sev1(f).file == "src/a.py"


def test_trivy_relative_target_kept():
    f, _ = normalize(None, tv_vuln(), P)
    assert sev1(f).file == "req.txt"


def test_backslashes_normalized():
    f, _ = normalize(sg(path="src\\sub\\a.py"), None, P)
    assert sev1(f).file == "src/sub/a.py"


@pytest.mark.parametrize("path", [
    "../etc/passwd", "a/../../b.py", "/work/clone/../x.py",
    "/other/place/a.py", "/work/clone", "/work/clone/", "", ".",
])
def test_unsafe_paths_dropped(path):
    f, _ = normalize(sg(path=path), None, P)
    assert f == []


def test_trivy_unsafe_target_dropped():
    data = tv_vuln()
    data["Results"][0]["Target"] = "../x"
    assert normalize(None, data, P)[0] == []


def test_rule_strips_config_prefix():
    f, _ = normalize(sg(cid="opt.semgrep-rules.python-weak-hash-md5-sha1"), None, P)
    assert sev1(f).rule == "python-weak-hash-md5-sha1"


def test_rule_without_prefix():
    f, _ = normalize(sg(cid="plain"), None, P)
    assert sev1(f).rule == "plain"


# ---- lines ----
@pytest.mark.parametrize("line", [None, 0, -1, True, False, 1.5, "3", 2.0])
def test_invalid_lines_null(line):
    f, _ = normalize(sg(line=line), None, P)
    assert sev1(f).line is None


@pytest.mark.parametrize("line", [1, 42])
def test_valid_lines_kept(line):
    f, _ = normalize(sg(line=line), None, P)
    assert sev1(f).line == line


def test_missing_start_gives_null_line():
    data = sg()
    del data["results"][0]["start"]
    assert sev1(normalize(data, None, P)[0]).line is None


# ---- message ----
def test_message_truncated_to_500():
    f, _ = normalize(sg(msg="x" * 900), None, P)
    assert len(sev1(f).message) == 500


def test_control_chars_stripped():
    f, _ = normalize(sg(msg="a\x00b\nc\td\x1b[0m\x7fe"), None, P)
    assert sev1(f).message == "abcd[0me"


def test_vuln_message_with_fix():
    f, _ = normalize(None, tv_vuln(), P)
    m = sev1(f).message
    assert "pkg" in m and "1.0" in m and "1.1" in m


def test_vuln_message_without_fix():
    f, _ = normalize(None, tv_vuln(FixedVersion=None), P)
    m = sev1(f).message
    assert "pkg" in m and "1.0" in m and "fixed" not in m
    data = tv_vuln()
    del data["Results"][0]["Vulnerabilities"][0]["FixedVersion"]
    assert "fixed" not in sev1(normalize(None, data, P)[0]).message


def test_vuln_line_is_null():
    assert sev1(normalize(None, tv_vuln(), P)[0]).line is None


# ---- misconfig ----
def mis(**kw):
    m = {"ID": "DS002", "Severity": "HIGH", "Message": "root user",
         "Status": "FAIL", "CauseMetadata": {"StartLine": 7}}
    m.update(kw)
    return {"Results": [{"Target": "Dockerfile", "Misconfigurations": [m]}]}


def test_misconfig_uses_id_and_line():
    f = sev1(normalize(None, mis(AVDID="AVD-DS-0002"), P)[0])
    assert (f.rule, f.line, f.message, f.severity) == ("DS002", 7, "root user", "high")


def test_misconfig_missing_startline_null():
    assert sev1(normalize(None, mis(CauseMetadata={}), P)[0]).line is None
    data = mis()
    del data["Results"][0]["Misconfigurations"][0]["CauseMetadata"]
    assert sev1(normalize(None, data, P)[0]).line is None


@pytest.mark.parametrize("status", ["PASS", "EXCEPTION", "pass"])
def test_misconfig_non_fail_skipped(status):
    assert normalize(None, mis(Status=status), P)[0] == []


# ---- secrets ----
FAKE = "zzFAKESECRETzz0123456789"


def test_secret_emitted_without_value():
    raw = {"Results": [{"Target": "cfg.env", "Secrets": [{
        "RuleID": "aws-access-key-id", "Severity": "CRITICAL",
        "Title": "AWS Access Key ID", "StartLine": 4, "EndLine": 4,
        "Match": f"KEY={FAKE}", "Code": {"Lines": [{"Content": FAKE}]},
        "Secret": FAKE,
    }]}]}
    findings, _ = normalize(None, raw, P)
    f = sev1(findings)
    assert (f.tool, f.rule, f.severity, f.line, f.message, f.file) == (
        "trivy", "aws-access-key-id", "critical", 4, "AWS Access Key ID", "cfg.env")
    assert FAKE not in json.dumps([x.model_dump() for x in findings])


def test_semgrep_extra_lines_never_in_findings():
    findings, _ = normalize(sg(), None, P)
    assert "SEMGREPLINESECRET" not in json.dumps([x.model_dump() for x in findings])


# ---- dedupe / ordering ----
def test_dedupe_keeps_first():
    data = sg(msg="first")
    data["results"].append(sg(msg="second")["results"][0])
    f, _ = normalize(data, None, P)
    assert sev1(f).message == "first"


def test_ordering_rule():
    def item(path, sev, line, cid="x.r"):
        return sg(path=path, sev=sev, line=line, cid=cid)["results"][0]
    semgrep = {"results": [
        item("b.py", "WARNING", 1),
        item("a.py", "WARNING", None),
        item("a.py", "WARNING", 5),
        item("a.py", "WARNING", 2),
        item("z.py", "ERROR", 9),
        item("a.py", "INFO", 1),
    ]}
    trivy = {"Results": [{"Target": "a.py", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-9", "PkgName": "p", "Severity": "CRITICAL"}]}]}
    f, _ = normalize(semgrep, trivy, P)
    got = [(x.severity, x.file, x.line) for x in f]
    assert got == [
        ("critical", "a.py", None),
        ("high", "z.py", 9),
        ("medium", "a.py", 2),
        ("medium", "a.py", 5),
        ("medium", "a.py", None),
        ("medium", "b.py", 1),
        ("low", "a.py", 1),
    ]


def test_ordering_tiebreak_tool_then_rule():
    semgrep = sg(path="a.py", sev="ERROR", line=None, cid="p.zrule")
    semgrep["results"].append(sg(path="a.py", sev="ERROR", line=None, cid="p.arule")["results"][0])
    trivy = {"Results": [{"Target": "a.py", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "PkgName": "p", "Severity": "HIGH"}]}]}
    f, _ = normalize(semgrep, trivy, P)
    assert [(x.tool, x.rule) for x in f] == [
        ("semgrep", "arule"), ("semgrep", "zrule"), ("trivy", "CVE-1")]


# ---- cap / summary ----
def many(n, sev="ERROR"):
    return {"results": [
        sg(path=f"f{i:05d}.py", sev=sev, line=1)["results"][0] for i in range(n)]}


def test_exactly_1000_not_truncated():
    f, t = normalize(many(1000), None, P)
    assert len(f) == 1000 and t is False


def test_1001_truncated():
    f, t = normalize(many(1001), None, P)
    assert len(f) == 1000 and t is True


def test_summary_from_full_list():
    f, t, s = normalize_with_summary(many(1001), None, P)
    assert len(f) == 1000 and t is True
    assert s == {**ZERO, "high": 1001}
    assert len(normalize_full(many(1001), None, P)) == 1001


def test_truncation_keeps_highest_severity():
    data = many(1000, "INFO")
    data["results"].append(sg(path="zz.py", sev="ERROR")["results"][0])
    f, t = normalize(data, None, P)
    assert t and f[0].severity == "high"


def test_summarize():
    f = normalize_full(sg(sev="ERROR"), tv_vuln(Severity="CRITICAL"), P)
    assert summarize(f) == {**ZERO, "high": 1, "critical": 1}


# ---- malformed ----
@pytest.mark.parametrize("bad", [
    {}, {"results": None}, {"results": "x"}, {"results": [None, 1, "s", []]},
    {"results": [{}]},
    {"results": [{"check_id": 5, "path": "a", "extra": {"message": "m"}}]},
    {"results": [{"check_id": "r", "path": 5, "extra": {"message": "m"}}]},
    {"results": [{"check_id": "r", "path": "a"}]},
    {"results": [{"check_id": "r", "path": "a", "extra": {"message": 5}}]},
    {"results": [{"check_id": "r", "path": "a", "extra": "x"}]},
    {"results": [{"check_id": "r", "path": "a", "extra": {}}]},
    [], "str", 5,
])
def test_malformed_semgrep_skipped(bad):
    assert normalize(bad, None, P) == ([], False)


@pytest.mark.parametrize("bad", [
    {}, {"Results": None}, {"Results": [None, 3, "x"]}, {"Results": [{}]},
    {"Results": [{"Target": 5}]},
    {"Results": [{"Target": "a", "Vulnerabilities": [None, {}, {"VulnerabilityID": "C"}]}]},
    {"Results": [{"Target": "a", "Vulnerabilities": "x"}]},
    {"Results": [{"Target": "a", "Secrets": [None, {}, {"RuleID": "r"}]}]},
    {"Results": [{"Target": "a", "Misconfigurations": [None, {}, {"ID": "i"}]}]},
    {"Results": [{"Target": "a", "Misconfigurations": [{"ID": 4, "Message": "m"}]}]},
])
def test_malformed_trivy_skipped(bad):
    assert normalize(None, bad, P) == ([], False)


def test_bad_items_do_not_affect_good_ones():
    data = sg()
    data["results"] = [None, {"check_id": 1}] + data["results"]
    assert len(normalize(data, None, P)[0]) == 1


def test_none_inputs():
    assert normalize(None, None, P) == ([], False)


def test_empty_inputs_summary():
    assert normalize_with_summary({}, {}, P) == ([], False, ZERO)
    assert normalize_with_summary({"results": []}, {"Results": []}, P)[2] == ZERO
    assert list(summarize([]).keys()) == ["critical", "high", "medium", "low", "info"]
