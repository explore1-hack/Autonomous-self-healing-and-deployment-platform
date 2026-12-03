"""Feature: scan-worker, Property 4: Path safety

**Validates: Requirements 7.5, 7.6**
"""

import re

from hypothesis import given, settings
from hypothesis import strategies as st

from scanner_worker.normalizer import normalize_full
from tests import strategies as S

PREFIX = S.CLONE_PREFIX
_seg = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-.", min_size=1, max_size=8).filter(
    lambda s: s not in (".", "..")
)
_rel = st.lists(_seg, min_size=1, max_size=4)
_DRIVE = re.compile(r"^[A-Za-z]:")


def _assert_safe_file(f: str) -> None:
    assert f
    assert not f.startswith("/")
    assert not _DRIVE.match(f)
    assert "\\" not in f
    parts = f.split("/")
    assert ".." not in parts
    assert "" not in parts
    assert not f.startswith(PREFIX)
    assert not f.startswith("/work") and not f.startswith("/opt")
    assert "/work/" not in f or f.startswith("work/")  # only a relative dir named work


def _semgrep(path):
    return {
        "results": [
            {
                "check_id": "r.rule",
                "path": path,
                "start": {"line": 1},
                "extra": {"severity": "ERROR", "message": "m"},
            }
        ]
    }


def _trivy(path):
    return {
        "Results": [
            {
                "Target": path,
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-1", "PkgName": "p", "Severity": "HIGH"}
                ],
            }
        ]
    }


def _run(path, prefix=PREFIX):
    return normalize_full(_semgrep(path), _trivy(path), prefix)


@settings(max_examples=150, deadline=None)
@given(S.raw_inputs())
def test_all_emitted_files_are_safe(raw):
    # Feature: scan-worker, Property 4: Path safety
    s, t, prefix = raw
    for f in normalize_full(s, t, prefix):
        _assert_safe_file(f.file)


@settings(max_examples=150, deadline=None)
@given(_rel)
def test_relative_path_unchanged_and_prefix_stripped(parts):
    # Feature: scan-worker, Property 4: Path safety
    rel = "/".join(parts)
    for path in (rel, f"{PREFIX}/{rel}"):
        out = _run(path)
        assert len(out) == 2
        for f in out:
            assert f.file == rel
            _assert_safe_file(f.file)


@settings(max_examples=150, deadline=None)
@given(_rel, _rel, st.sampled_from(["", PREFIX + "/"]))
def test_dotdot_dropped(a, b, base):
    # Feature: scan-worker, Property 4: Path safety
    p = "/".join(a) + "/../" + "/".join(b)
    for path in (p, base + p, p.replace("/", "\\"), "../" + "/".join(b), PREFIX + "/.."):
        assert _run(path) == []


@settings(max_examples=150, deadline=None)
@given(_rel, st.sampled_from(["/etc", "/work/clones/other-job", "/opt", "", "/work/clones"]))
def test_absolute_outside_prefix_dropped(parts, root):
    # Feature: scan-worker, Property 4: Path safety
    assert _run(root + "/" + "/".join(parts)) == []


@settings(max_examples=100, deadline=None)
@given(_rel, st.sampled_from(["C", "d", "Z"]))
def test_windows_drive_never_emitted(parts, letter):
    # Feature: scan-worker, Property 4: Path safety
    for path in (f"{letter}:/" + "/".join(parts), f"{letter}:\\" + "\\".join(parts)):
        for f in _run(path):
            _assert_safe_file(f.file)


@settings(max_examples=100, deadline=None)
@given(st.text(alphabet="abcdef0123456789-_", min_size=1, max_size=6), _rel)
def test_sibling_prefix_not_treated_as_inside(suffix, parts):
    # Feature: scan-worker, Property 4: Path safety
    path = f"{PREFIX}{suffix}/" + "/".join(parts)  # /work/clones/job-abcXYZ/...
    assert _run(path) == []


def test_tricky_prefix_examples():
    assert _run("/work/clones/job-abcdef/x") == []
    assert _run("/work/clones/job-abc/x")[0].file == "x"
    assert _run(PREFIX) == []
    assert _run(PREFIX + "/") == []
    assert normalize_full(_semgrep("/work/clones/job-abcdef/x"), {}, PREFIX) == []
    assert _run("/work/clones/job-abc/x", PREFIX + "/")[0].file == "x"
