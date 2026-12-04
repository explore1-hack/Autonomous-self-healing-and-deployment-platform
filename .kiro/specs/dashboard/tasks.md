# Implementation Plan: Dashboard

## Overview

Add a Report_Builder module, a framework-free one-page UI, and the API routes and security headers that serve them. Tests follow the code. A final checkpoint rebuilds the api image and smoke-tests the running stack.

## Tasks

- [x] 1. Build report module, static UI and routes
  - [x] 1.1 Implement `backend/app/report.py`
    - Build the Report_Payload from the stored Job_Record and the Scanner_Versions constants
    - Compute the Fingerprint over canonical JSON (sorted keys, compact separators, UTF-8, `fingerprint` excluded)
    - Render the self-contained, print-friendly HTML report with HTML-escaped Untrusted_Text, an inline `<style>` block with the CSP note, and a Proof section
    - _Requirements: 5.7, 6.1, 6.2, 6.3, 6.4, 6.5, 7.1, 7.2, 7.3, 7.4, 7.5_

  - [x] 1.2 Create `backend/app/static/index.html`, `app.js`, `style.css`
    - Submit form, URL format hint, `?job=` resume, 3 s polling with a 10 minute timeout
    - Severity counts, sorted findings table, truncation notice, AI items with diff in `<pre>`, AI status messages, report download buttons
    - Render all Untrusted_Text via `textContent` only; no inline script, style or handlers; no third-party requests
    - _Requirements: 1.2, 1.3, 1.4, 1.5, 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 4.1, 4.3, 4.4_

  - [x] 1.3 Wire routes and security headers in `backend/app/main.py`
    - Serve `GET /` from `backend/app/static/` with the CSP and `X-Content-Type-Options: nosniff`
    - Add `GET /jobs/{id}/report.json` and `GET /jobs/{id}/report.html` with Content-Disposition, CSP and nosniff headers
    - Return 409 for non-Finished_Jobs, 422 for invalid UUID v4, 404 for missing or expired jobs, 503 when Redis is unavailable, all with a JSON `error` body
    - _Requirements: 1.1, 4.2, 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 5.8, 8.6, 8.7_

- [x] 2. Write tests
  - [x] 2.1 Write report tests (`test_report.py` and property tests in `test_report_props.py`)
    - Hostile text such as `<script>` and `"><img onerror>` appears escaped in the HTML report
    - Fingerprint determinism, a changed field changes the Fingerprint, and the Fingerprint recomputes from the JSON report
    - Property test: arbitrary finding and AI text never appears unescaped in the HTML report
    - _Requirements: 6.5, 7.2, 7.3, 7.4, 8.1, 8.2, 8.4_

  - [x] 2.2 Write dashboard static/header tests (`test_dashboard_static.py`)
    - `GET /` returns the Dashboard with the CSP and nosniff headers
    - 409 on non-Finished_Jobs, plus Content-Disposition and CSP headers on both report endpoints
    - _Requirements: 4.2, 5.1, 5.2, 5.3, 5.8, 8.3, 8.5_

- [-] 3. Final checkpoint - Verify full stack
  - Run the full backend test suite once
  - Clear any `REDIS_URL` in the shell, then rebuild the api image with `docker compose up -d --build api`
  - Smoke-test `/`, a real scan, and both report downloads against the running stack
  - Ensure all tests pass, ask the user if questions arise.
  - _Requirements: 1.1, 5.1, 5.2, 8.5_

## Notes

- All sub-tasks are required; none are optional
- design.md did not exist when this plan was written, so tasks trace to requirements.md only

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1", "1.2"] },
    { "id": 1, "tasks": ["1.3"] },
    { "id": 2, "tasks": ["2.1", "2.2"] },
    { "id": 3, "tasks": ["3"] }
  ]
}
```
