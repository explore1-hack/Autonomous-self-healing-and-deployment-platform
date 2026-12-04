# Requirements Document

## Introduction

The dashboard is a one-page web UI served by the existing FastAPI API. It lets a user submit a GitHub repository URL, follow the scan job, and read severity counts, findings and AI triage results. It also lets the user download a self-contained report as HTML or JSON, with a SHA-256 fingerprint. The dashboard uses plain HTML, CSS and JavaScript with no framework, no build step and no CDN. All scan data is untrusted text. The API builds reports only from the stored Job_Record and never touches cloned code.

## Glossary

- **Dashboard**: The static one-page UI made of `index.html`, one CSS file and one JavaScript file in `backend/app/static/`.
- **API**: The existing FastAPI application in `backend/`.
- **Job_Record**: The stored job data returned by `GET /jobs/{id}` (status, findings, findings_summary, ai_status, ai and related fields). Jobs expire 24 hours after creation.
- **Finished_Job**: A job whose status is `completed` or `failed`.
- **AI_Settled**: A job whose ai_status is `done`, `failed` or `skipped`.
- **Report_Builder**: The API component that builds the Report_Payload and renders it as JSON or HTML.
- **Report_Payload**: The report data: title, generated_at (UTC), job_id, repo_url, status, created_at, started_at, finished_at, scanner versions, severity summary, truncation note, findings, and AI section (or AI status and error).
- **Fingerprint**: The SHA-256 hex digest of the canonical JSON of the Report_Payload. Canonical JSON uses sorted keys, compact separators and UTF-8, and excludes the `fingerprint` field.
- **Scanner_Versions**: Semgrep 1.187.0 and Trivy 0.77.0, read from backend constants.
- **CSP**: The Content-Security-Policy header value `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`.
- **Untrusted_Text**: Findings messages, file paths, rules, repo URLs, AI explanations and AI diffs.

## Requirements

### Requirement 1: Submit a repository

**User Story:** As a user, I want to open the dashboard and submit a repository URL, so that I can start a scan from the browser.

#### Acceptance Criteria

1. WHEN a client requests `GET /`, THE API SHALL serve the Dashboard `index.html` from `backend/app/static/` from the same origin as the API.
2. WHEN the user submits the repository URL form, THE Dashboard SHALL send `POST /jobs` with the entered repo_url.
3. WHEN the API returns a job_id, THE Dashboard SHALL set the page URL to `/?job=<job_id>` without a full page reload.
4. IF the API returns an error response, THEN THE Dashboard SHALL display the `error` message from the response.
5. WHEN the entered repo_url does not match the pattern `https://github.com/<owner>/<repo>`, THE Dashboard SHALL display a hint that the URL format is invalid, and THE Dashboard SHALL still allow submission because server validation is authoritative.

### Requirement 2: Live job progress

**User Story:** As a user, I want live job progress that survives a page reload, so that I can follow a scan without losing my place.

#### Acceptance Criteria

1. WHEN the page loads with a `job` query parameter, THE Dashboard SHALL request `GET /jobs/{id}` for that job_id and resume display.
2. WHILE the job is not both a Finished_Job and AI_Settled, THE Dashboard SHALL poll `GET /jobs/{id}` every 3 seconds.
3. WHEN the job is both a Finished_Job and AI_Settled, THE Dashboard SHALL stop polling.
4. WHEN 10 minutes have elapsed since polling started, THE Dashboard SHALL stop polling and display a timeout message.
5. IF `GET /jobs/{id}` returns 404, 422 or 503, THEN THE Dashboard SHALL display the `error` message and stop polling for 404 and 422.
6. THE Dashboard SHALL display job status, created_at, started_at, finished_at and the job error when present.

### Requirement 3: Findings and AI triage

**User Story:** As a user, I want findings and AI triage shown clearly, so that I can decide what to fix first.

#### Acceptance Criteria

1. THE Dashboard SHALL display the findings_summary counts for critical, high, medium, low and info.
2. THE Dashboard SHALL display findings in a table sorted by severity from critical to info, showing tool, severity, file, line, rule and message.
3. WHERE findings_truncated is true, THE Dashboard SHALL display a notice that the findings list is truncated.
4. WHEN ai is present, THE Dashboard SHALL display the AI items ordered by rank, each with its explanation, the referenced finding, and the diff in a `<pre>` element when the diff is not null.
5. WHEN ai_status is `pending` or `running`, THE Dashboard SHALL display an AI in-progress message.
6. WHEN ai_status is `failed` or `skipped`, THE Dashboard SHALL display the ai_status and the ai_error when present.
7. WHEN a Finished_Job is displayed, THE Dashboard SHALL show buttons "Download report (HTML)" and "Download report (JSON)" linking to the report endpoints for that job_id.

### Requirement 4: Safe rendering of untrusted text

**User Story:** As a security-conscious operator, I want all scan text rendered safely, so that a hostile repository cannot run script in the dashboard.

#### Acceptance Criteria

1. THE Dashboard SHALL render every piece of Untrusted_Text by assigning to `textContent` and SHALL NOT use `innerHTML`, `outerHTML`, `insertAdjacentHTML` or `document.write`.
2. THE API SHALL include the CSP and `X-Content-Type-Options: nosniff` headers on the response to `GET /`.
3. THE Dashboard SHALL load its script and styles from separate same-origin files and SHALL contain no inline script, inline style or inline event handler attributes.
4. THE API SHALL serve the Dashboard assets without third-party network requests.

### Requirement 5: Report download endpoints

**User Story:** As a user, I want to download a report of a finished scan, so that I can keep or share the result.

#### Acceptance Criteria

1. WHEN a client requests `GET /jobs/{id}/report.json` for a Finished_Job, THE API SHALL return the Report_Payload plus the `fingerprint` field with `Content-Disposition: attachment; filename="scan-report-<id>.json"`.
2. WHEN a client requests `GET /jobs/{id}/report.html` for a Finished_Job, THE API SHALL return a self-contained HTML report with `Content-Disposition: attachment; filename="scan-report-<id>.html"`.
3. IF a client requests either report endpoint for a job that is not a Finished_Job, THEN THE API SHALL respond with status 409 and a JSON body `{"error": "<message>"}`.
4. IF the job_id is not a valid UUID v4, THEN THE API SHALL respond with status 422 and a JSON `error` body.
5. IF the job does not exist or has expired, THEN THE API SHALL respond with status 404 and a JSON `error` body.
6. IF Redis is unavailable, THEN THE API SHALL respond with status 503 and a JSON `error` body.
7. THE Report_Builder SHALL build the Report_Payload only from the stored Job_Record and the Scanner_Versions constants.
8. THE API SHALL include `X-Content-Type-Options: nosniff` and the CSP on both report responses.

### Requirement 6: Report content

**User Story:** As a reader of a report, I want complete, printable content, so that the report stands on its own.

#### Acceptance Criteria

1. THE Report_Payload SHALL contain the title, generated_at in UTC, job_id, repo_url, status, created_at, started_at, finished_at, Scanner_Versions, severity summary, truncation note, findings, and either the AI section (model, cached, items) or the ai_status and ai_error.
2. THE HTML report SHALL be print-friendly semantic HTML so that a user can save it as PDF with the browser's print function.
3. THE HTML report SHALL carry its styling in a `<style>` block inside the downloaded file, and the report SHALL state that this block is permitted only because the downloaded file is not served under the page CSP.
4. THE HTML report SHALL contain a "Proof" section with the Fingerprint and a one-line explanation of how to recompute it.
5. THE Report_Builder SHALL HTML-escape every piece of Untrusted_Text in the HTML report.

### Requirement 7: Report fingerprint

**User Story:** As a reader, I want a verifiable fingerprint, so that I can detect a modified report.

#### Acceptance Criteria

1. THE Report_Builder SHALL compute the Fingerprint as the SHA-256 hex digest of the canonical JSON of the Report_Payload.
2. WHEN the same Report_Payload is built twice, THE Report_Builder SHALL produce identical Fingerprint values.
3. WHEN any field of the Report_Payload changes, THE Report_Builder SHALL produce a different Fingerprint.
4. WHEN the `fingerprint` field is removed from the JSON report and the remainder is canonicalized, THE Report_Builder's algorithm SHALL reproduce the stored Fingerprint.
5. THE HTML report SHALL display the same Fingerprint as the JSON report for the same Report_Payload.

### Requirement 8: Automated tests

**User Story:** As a developer, I want automated tests for the report and the page, so that escaping and fingerprint behavior stay correct.

#### Acceptance Criteria

1. THE test suite SHALL include unit tests that hostile text such as `<script>` and `"><img onerror>` appears escaped in the HTML report.
2. THE test suite SHALL include unit tests for Fingerprint determinism and for a changed field producing a different Fingerprint.
3. THE test suite SHALL include tests for the 409 response on non-Finished_Jobs and for the Content-Disposition and CSP headers on both report endpoints.
4. THE test suite SHALL include a property test that arbitrary finding and AI text does not appear unescaped in the HTML report and that the Fingerprint recomputes from the JSON report.
5. THE test suite SHALL include a test that `GET /` returns the Dashboard with the CSP header.
6. THE implementation SHALL add no new Python dependencies and no new secrets.
7. THE implementation SHALL exclude user accounts, persistence beyond 24 hours, server-side PDF generation, a verify endpoint and static-site deploy.
