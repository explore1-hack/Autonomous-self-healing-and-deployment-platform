"""Feature: scan-worker, Property 15: Git invariants

**Validates: Requirements 4.1, 4.4, 4.5, 4.7**
"""
import pytest
from hypothesis import given, settings, strategies as st

from scanner_worker.clone import clone_argv, run_clone, validate_github_url
from scanner_worker.errors import ClassifiedErrorException

SEG = st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-",
              min_size=1, max_size=40).filter(lambda s: s not in (".", ".."))


@st.composite
def valid_urls(draw):
    url = f"https://github.com/{draw(SEG)}/{draw(SEG)}" + draw(st.sampled_from(["", ".git"]))
    return url


DESTS = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789/_-", min_size=1, max_size=40) \
    .map(lambda s: "/tmp/" + s)


@st.composite
def invalid_urls(draw):
    owner, repo = draw(SEG), draw(SEG)
    kind = draw(st.sampled_from(
        ["scheme", "host", "extra", "dotdot", "space", "long"]))
    if kind == "scheme":
        return f"{draw(st.sampled_from(['http', 'git', 'ssh', 'file']))}://github.com/{owner}/{repo}"
    if kind == "host":
        return f"https://{draw(st.sampled_from(['gitlab.com', 'github.com.evil.io', 'evil.com']))}/{owner}/{repo}"
    if kind == "extra":
        return f"https://github.com/{owner}/{repo}/{draw(SEG)}"
    if kind == "dotdot":
        return f"https://github.com/{owner}/.."
    if kind == "space":
        return f"https://github.com/{owner}/{repo}{draw(st.sampled_from([' ', '\n', '\t']))}x"
    return "https://github.com/" + "a" * 201 + "/r"


class _Boom:
    def __call__(self, *a, **k):
        raise AssertionError("popen reached for invalid URL")


@settings(max_examples=100)
@given(url=valid_urls(), dest=DESTS)
def test_argv_invariants(url, dest):
    # Feature: scan-worker, Property 15: Git invariants
    if len(url) > 200:
        return
    assert validate_github_url(url) == url
    argv = clone_argv(url, dest)
    i = argv.index("--depth")
    assert argv[i + 1] == "1"
    for flag in ("--no-recurse-submodules", "--single-branch", "--no-tags"):
        assert flag in argv
    for pair in ("core.hooksPath=/dev/null", "protocol.allow=never",
                 "protocol.https.allow=always", "credential.helper="):
        j = argv.index(pair)
        assert argv[j - 1] == "-c"
    assert argv.count(url) == 1
    assert argv[argv.index(url) - 1] == "--"
    assert argv[-1] == dest
    assert argv.index(url) == len(argv) - 2


@settings(max_examples=100)
@given(url=invalid_urls())
def test_invalid_url_never_reaches_popen(url):
    # Feature: scan-worker, Property 15: Git invariants
    with pytest.raises(ValueError):
        validate_github_url(url)
    with pytest.raises(ClassifiedErrorException):
        run_clone(url, "/tmp/x", popen=_Boom())
