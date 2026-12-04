# Design Document

## Overview

The dashboard adds a static one-page UI and two report endpoints to the existing FastAPI app. No new runtime dependency is added: `StaticFiles` is avoided because the installed Starlette may lack `aiofiles`; instead the three static files are served with explicit `FileResponse` calls. Report HTML is built with plain string interpolation and `html.escape(..., quote=True)` on every untrusted value — no templating library.

## Architecture

```
Browser ──GET /──────────────► FileResponse(index.html) + CSP/nosniff
Browser ──GET /app.js,/style.css──► FileResponse + nosniff
Browser ──POST /jobs──────────► existing handler (unchanged)
Browser ──GET /jobs/{id}──────► existing handler (unchanged), polled every 3s
Browser ──GET /jobs/{id}/report.json──► report.build_report_payload + fingerprint
Browser ──GET /jobs/{id}/report.html──► report.render_html
```

`app.js` drives all behavior: form submit, URL state (`?job=`), polling with a 10-minute cap, and rendering via `textContent` only. `report.py` is pure (no I/O) and only consumes a `JobRecord`-shaped dict plus `Scanner_Versions` constants already present in the worker config.

## Components and Interfaces

### `backend/app/static/index.html`
Static shell: repo-url form, status/progress section, findings table, AI section, download buttons. No inline `<script>`/`<style>`/event attributes. Links `app.js` and `style.css` same-origin.

### `backend/app/static/app.js`
- `submitJob(url)` → `POST /jobs`; on success sets `history.pushState` to `/?job=<id>`.
- `startPolling(jobId)` → `GET /jobs/{id}` every 3s; stops when `status` is `completed`/`failed` AND `ai_status` is `done`/`failed`/`skipped`, or after 10 minutes (timeout message).
- `render(job)` → writes every field via `el.textContent = value`; never uses `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`.
- On page load, reads `job` query param and resumes polling if present.

### `backend/app/static/style.css`
Plain CSS, no `@import` of third-party URLs.

### `backend/app/report.py`
```python
def build_report_payload(record: dict) -> dict: ...
def fingerprint(payload: dict) -> str: ...
def render_html(payload_with_fp: dict) -> str: ...
```
- `build_report_payload`: pulls only from the stored `JobRecord` fields + `SCANNER_VERSIONS` constant (`{"semgrep": "1.187.0", "trivy": "0.77.0"}`); returns the Data Model dict below (no `fingerprint` key).
- `fingerprint`: `hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()`. Input must already exclude `fingerprint`.
- `render_html`: takes the payload plus its `fingerprint`, HTML-escapes every `Untrusted_Text` value with `html.escape(str(v), quote=True)`, and returns a self-contained HTML document with an inline `<style>` block (CSP does not apply to downloaded files, noted in the doc) and a "Proof" section showing the fingerprint and the recompute rule.

### `backend/app/main.py` changes
- Add constants `CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"`.
- Helper `_dashboard_headers() -> dict` returning `{"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff"}`, applied to `/`, `/app.js`, `/style.css`, and both report routes (report routes get nosniff but CSP is only required on `/` per Req 4.2; apply to both per Req 5.8 — both headers go on report responses too).
- `GET /` → `FileResponse(STATIC_DIR / "index.html", headers=_dashboard_headers())`.
- `GET /app.js`, `GET /style.css` → `FileResponse` with correct media type, nosniff header.
- `GET /jobs/{id}/report.json`: validate UUID v4 (422), fetch record (404 if missing/expired), require Finished_Job (409 `{"error": "..."}`), else `redis.exceptions.RedisError` → 503. Build payload, compute fingerprint, return `JSONResponse` with `payload | {"fingerprint": fp}`, `Content-Disposition: attachment; filename="scan-report-<id>.json"`, plus dashboard headers.
- `GET /jobs/{id}/report.html`: same validation chain, then `HTMLResponse(render_html(payload_with_fp))` with `Content-Disposition: attachment; filename="scan-report-<id>.html"` and dashboard headers.

## Data Models

`Report_Payload` (key order, JSON-serializable):
```
title, generated_at, job_id, repo_url, status, created_at, started_at,
finished_at, scanner_versions, findings_summary, findings_truncated, findings,
ai_status, ai_error, ai
```
- `ai` is `null` unless `ai_status == "done"`, in which case it is `{"model": ..., "cached": ..., "items": [...]}` (no `prompt_version`/`generated_at` duplication — report-level `generated_at` covers it).
- `fingerprint` is added only in the JSON response body and HTML "Proof" section, never part of the payload passed into `fingerprint()`.

## Error Handling

| Condition | Status | Body |
|---|---|---|
| job_id not UUID v4 | 422 | `{"error": "..."}` |
| job missing/expired | 404 | `{"error": "Job '<id>' not found"}` |
| job not Finished_Job | 409 | `{"error": "Job is not finished"}` |
| Redis unavailable | 503 | `{"error": "Service temporarily unavailable"}` |

Same validation order as existing `GET /jobs/{id}`: format → Redis error → not-found → state check.

## Correctness Properties

### Property 1: Untrusted text never appears unescaped in the HTML report
For any `Report_Payload` containing arbitrary strings (including `<script>`, `"><img onerror>`, quotes, ampersands) in `repo_url`, findings fields, `ai_error`, or AI item `explanation`/`diff`, the HTML produced by `render_html` SHALL contain the `html.escape(..., quote=True)` form of each such value and SHALL NOT contain the raw unescaped substring.
**Validates: Requirements 4.1, 6.5, 8.1, 8.4**

### Property 2: Fingerprint determinism
For any `Report_Payload`, calling `fingerprint` twice on the same payload SHALL produce the same hex digest.
**Validates: Requirements 7.2, 8.2**

### Property 3: Fingerprint sensitivity
For any `Report_Payload` and any single-field mutation that changes its value, `fingerprint(mutated) != fingerprint(original)`.
**Validates: Requirements 7.3, 8.2**

### Property 4: Fingerprint recompute round trip
For any `Report_Payload`, removing the `fingerprint` key from the JSON report and recomputing `fingerprint` on the remainder SHALL equal the stored `fingerprint` value.
**Validates: Requirements 7.1, 7.4, 8.4**

### Property 5: Report endpoints reject non-finished jobs
For any job whose status is `queued` or `running`, requesting either report endpoint SHALL return 409 with a JSON `error` body, for all such jobs.
**Validates: Requirements 5.3, 8.3**

### Property 6: Dashboard and report responses carry required headers
For any successful response from `/`, `/app.js`, `/style.css`, `/jobs/{id}/report.json`, or `/jobs/{id}/report.html`, the response SHALL include `X-Content-Type-Options: nosniff`, and `/` and both report responses SHALL include the exact CSP header value.
**Validates: Requirements 4.2, 5.8, 8.3, 8.5**

## Testing Strategy

- `backend/tests/test_report.py`: unit tests — hostile strings escape correctly (Req 8.1), 409 on non-finished job, 422/404/503 paths, Content-Disposition filenames, CSP/nosniff headers present (Req 8.3), `GET /` serves dashboard with CSP (Req 8.5). Reuses the `fake`/`client` fixtures from `test_api_stage2.py` (fakeredis + `TestClient`).
- `backend/tests/test_report_props.py`: Hypothesis property tests for Properties 1–4 (escaping, determinism, sensitivity, recompute round trip), ≥100 iterations each, tagged `Feature: dashboard, Property N: ...`.
- `backend/tests/test_dashboard_static.py`: smoke tests that `index.html`, `app.js`, `style.css` exist under `backend/app/static/` and are served with correct media types.

## Implementation Order

1. `backend/app/report.py` (`build_report_payload`, `fingerprint`, `render_html`) + unit/property tests.
2. `main.py` routes: static file serving (`/`, `/app.js`, `/style.css`) with headers helper.
3. `main.py` routes: `/jobs/{id}/report.json` and `/jobs/{id}/report.html`.
4. `backend/app/static/index.html`, `style.css`, `app.js`.
5. Static-serving and header tests; full test suite run.
