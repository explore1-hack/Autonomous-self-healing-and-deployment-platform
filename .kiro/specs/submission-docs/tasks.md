# Implementation Plan: Submission Docs

## Overview

Produce the submission documents (`README.md`, `KIRO_USAGE.md`, `SUBMISSION.md`) from verified facts. There is no design document; tasks trace to requirements.md only. All tasks are required.

## Tasks

- [x] 1. Gather facts and write the documents
  - [x] 1.1 Gather verified facts into `.kiro/specs/submission-docs/facts.md`
    - Run the three test suites once and record the test counts
    - Record the spec list, git log highlights, IMAGE_CHECKS.md numbers, LICENSE presence and hooks presence
    - _Requirements: requirements.md (facts and traceability)_

  - [x] 1.2 Write `README.md`
    - Use only claims recorded in facts.md; keep placeholders consistent
    - _Requirements: requirements.md (README)_

  - [x] 1.3 Write `KIRO_USAGE.md`
    - Use only claims recorded in facts.md; keep placeholders consistent
    - _Requirements: requirements.md (Kiro usage)_

  - [x] 1.4 Write `SUBMISSION.md`
    - Use only claims recorded in facts.md; keep placeholders consistent
    - _Requirements: requirements.md (submission text)_

- [x] 2. Final check
  - Placeholders are present and consistent across all three documents
  - No secrets appear in any document
  - Every claim traces to facts.md
  - Markdown renders: headings, links and code blocks
  - _Requirements: requirements.md (quality and safety)_

## Notes

- All tasks are required; none are optional
- No design document exists; tasks trace to requirements.md only

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2", "1.3", "1.4"] },
    { "id": 2, "tasks": ["2"] }
  ]
}
```
