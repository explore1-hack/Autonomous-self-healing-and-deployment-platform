"""
Property-based tests for JobSubmitRequest URL validation.

Feature: github-repo-scanner-foundation
Property 2: Invalid GitHub URLs are rejected

Validates: Requirements 2.2–2.12
"""
import string

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from app.models import JobSubmitRequest

# ---------------------------------------------------------------------------
# Parametrized — deterministic coverage: at least one URL per invalid category
# ---------------------------------------------------------------------------

INVALID_URLS = [
    # 1. Wrong scheme
    "http://github.com/owner/repo",
    "git://github.com/owner/repo",
    "ftp://github.com/owner/repo",
    # 2. Non-github host
    "https://gitlab.com/owner/repo",
    "https://github.com.evil.com/owner/repo",
    "https://github-com.example.com/owner/repo",
    # 3. Credentials in URL
    "https://user:pass@github.com/owner/repo",
    # 4. Port in URL
    "https://github.com:443/owner/repo",
    # 5. Query string
    "https://github.com/owner/repo?foo=bar",
    # 6. Fragment
    "https://github.com/owner/repo#section",
    # 7. Semicolon params
    "https://github.com/owner/repo;param=val",
    # 8. Trailing slash
    "https://github.com/owner/repo/",
    # 9. Doubled slash in path
    "https://github.com//owner/repo",
    "https://github.com/owner//repo",
    # 10. Extra path segments
    "https://github.com/owner/repo/extra",
    # 11. Too few segments
    "https://github.com/owner",
    # 12. "." as owner or repo
    "https://github.com/./repo",
    "https://github.com/owner/.",
    # 13. ".." as owner or repo
    "https://github.com/../repo",
    "https://github.com/owner/..",
    # 14. Length > 200 (deterministic)
    # "https://github.com/" is 20 chars; "/" separator is 1 char → 21 overhead.
    # 90 + 1 + 90 + 20 = 201 chars → exceeds 200.
    "https://github.com/" + "a" * 90 + "/" + "b" * 91,
    # 15. Trailing newline
    "https://github.com/owner/repo\n",
    # 16. Non-ASCII character
    "https://github.com/ownér/repo",
    # 17. Embedded whitespace
    "https://github.com/owner /repo",
]


@pytest.mark.parametrize("url", INVALID_URLS)
def test_invalid_url_raises_validation_error(url: str) -> None:
    """
    **Property 2: Invalid GitHub URLs are rejected**

    Every URL in the parametrized list belongs to a distinct invalid category.
    Submitting it to JobSubmitRequest must raise ValidationError.

    Validates: Requirements 2.2–2.12
    """
    with pytest.raises(ValidationError):
        JobSubmitRequest(repo_url=url)


# ---------------------------------------------------------------------------
# Hypothesis — generative: wrong-scheme URLs
# ---------------------------------------------------------------------------

# All schemes except "https" are invalid.
_INVALID_SCHEMES = st.sampled_from(["http", "git", "ftp", "ssh", "svn", "file"])
_VALID_SEGMENT = st.from_regex(r"[A-Za-z0-9_.\-]+", fullmatch=True).filter(
    lambda s: s not in (".", "..")
)


@settings(max_examples=100)
@given(scheme=_INVALID_SCHEMES, owner=_VALID_SEGMENT, repo=_VALID_SEGMENT)
def test_wrong_scheme_is_rejected(scheme: str, owner: str, repo: str) -> None:
    """
    **Property 2: Invalid GitHub URLs are rejected**

    For any scheme that is not "https", the validator SHALL raise ValidationError.

    Validates: Requirements 2.3
    """
    url = f"{scheme}://github.com/{owner}/{repo}"
    with pytest.raises(ValidationError):
        JobSubmitRequest(repo_url=url)


# ---------------------------------------------------------------------------
# Hypothesis — generative: too-long URLs (> 200 chars)
# ---------------------------------------------------------------------------

# Build a URL that is guaranteed to exceed 200 characters.
# Base: "https://github.com/" (19 chars) + "/" (1 char) = 20 overhead.
# We need total > 200, so owner + repo > 180 combined.
# Generate owner of 95-105 chars and repo of 95-105 chars (total path ≥ 191).
_LONG_SEGMENT = st.text(
    alphabet=string.ascii_lowercase + string.digits,
    min_size=95,
    max_size=105,
)


@settings(max_examples=100)
@given(owner=_LONG_SEGMENT, repo=_LONG_SEGMENT)
def test_url_exceeding_200_chars_is_rejected(owner: str, repo: str) -> None:
    """
    **Property 2: Invalid GitHub URLs are rejected**

    For any URL whose total length exceeds 200 characters, the validator
    SHALL raise ValidationError.

    Validates: Requirements 2.2
    """
    url = f"https://github.com/{owner}/{repo}"
    # Confirm the URL actually exceeds 200 chars before testing
    assert len(url) > 200, f"URL is only {len(url)} chars; generator needs tuning"
    with pytest.raises(ValidationError):
        JobSubmitRequest(repo_url=url)
