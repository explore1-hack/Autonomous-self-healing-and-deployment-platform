"""
Property-based tests for JobSubmitRequest URL validation.

Feature: github-repo-scanner-foundation
Property 1: Valid GitHub URLs are accepted

Validates: Requirements 2.1, 3.3, 3.4
"""
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from app.models import JobSubmitRequest

# Generator for valid owner/repo segments:
# characters from [A-Za-z0-9_.\-], non-empty, not "." or ".."
valid_segment = st.from_regex(r"[A-Za-z0-9_.\-]+", fullmatch=True).filter(
    lambda s: s not in (".", "..")
)


@settings(max_examples=100)
@given(owner=valid_segment, repo=valid_segment)
def test_valid_github_url_without_git_suffix(owner: str, repo: str) -> None:
    """
    **Property 1: Valid GitHub URLs are accepted**

    For any valid owner/repo pair, https://github.com/{owner}/{repo}
    must be accepted without raising a validation error, and the returned
    repo_url must equal the input unchanged.

    Validates: Requirements 2.1, 3.3, 3.4
    """
    url = f"https://github.com/{owner}/{repo}"
    request = JobSubmitRequest(repo_url=url)
    assert request.repo_url == url


@settings(max_examples=100)
@given(owner=valid_segment, repo=valid_segment)
def test_valid_github_url_with_git_suffix(owner: str, repo: str) -> None:
    """
    **Property 1: Valid GitHub URLs are accepted**

    For any valid owner/repo pair, https://github.com/{owner}/{repo}.git
    must be accepted without raising a validation error, and the returned
    repo_url field must equal the input unchanged.

    Validates: Requirements 2.1, 3.3, 3.4
    """
    url = f"https://github.com/{owner}/{repo}.git"
    request = JobSubmitRequest(repo_url=url)
    assert request.repo_url == url
