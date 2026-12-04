# Autonomous DevSecOps Scanner

Paste a public GitHub repository URL and get Semgrep and Trivy findings in one normalized format, prioritized and explained by an LLM, with a suggested fix as a diff.

- Live demo: https://REPLACE-WITH-YOUR-SUBDOMAIN.duckdns.org
- Repository: https://github.com/explore1-hack/Autonomous-self-healing-and-deployment-platform

## Demo video

[![Demo video](https://img.youtube.com/vi/REPLACE_WITH_VIDEO_ID/hqdefault.jpg)](https://youtu.be/REPLACE_WITH_VIDEO_ID)

Video: https://youtu.be/REPLACE_WITH_VIDEO_ID

## Kiroween 2026: Frankenstein angle

This project stitches separate parts into one pipeline:

- Semgrep (static analysis) and Trivy (vulnerabilities, misconfigurations, secrets) as scanners.
- A normalizer that converts both tools' output into one finding format.
- An LLM reached through Groq's OpenAI-compatible API, which prioritizes findings, explains them and proposes diffs.
- A Redis queue connecting the API, the worker and the AI service.
- Hardened sandbox containers (no Docker socket, read-only root filesystem, non-root, all capabilities dropped) that are the only place cloned code is touched.

## Features

- Submit a `https://github.com/owner/repo` URL; the API queues a job in Redis.
- The worker makes a shallow clone (depth 1), runs Semgrep and Trivy, and normalizes the findings.
- If either scanner fails, the whole job fails. A partial result is never reported as clean.
- The ai service triages findings (top 20 by default), writes explanations and suggests fixes as diffs. Diffs are advisory only.
- One LLM call per scan, cached on content with a 7-day TTL. Scans with zero findings skip the AI call.
- One-page dashboard: job status, findings by severity, explanations, suggested diffs.
- Download the report as JSON or self-contained HTML, each with a SHA-256 fingerprint.

## Architecture

```mermaid
flowchart LR
  user([Browser]) --> api
  subgraph internal [internal network - no external access]
    api[api<br/>FastAPI]
    redis[(redis<br/>queue + job store)]
    worker[worker<br/>git + Semgrep + Trivy]
    ai[ai<br/>LLM triage]
  end
  api <--> redis
  worker <--> redis
  ai <--> redis
  worker -- shallow clone --> github[(GitHub)]
  ai -- OpenAI-compatible API --> groq[(Groq)]
```

- `api`, `worker` and `ai` are on both the `internal` and `egress` networks. `redis` is on `internal` only (an `internal: true` network).
- The worker needs egress to clone from GitHub. The ai service needs egress to reach Groq.
- Redis is not published to a host port.
- The API never touches cloned code; only the worker does.

## Security model

- **Sandboxed worker.** The hardened container is the sandbox. The worker runs as non-root (uid 10001) with a read-only root filesystem, one 512 MiB tmpfs at `/work`, `cap_drop: ALL`, `no-new-privileges`, 2 GiB memory, 1 CPU and a 256 PID limit.
- **No Docker socket** is mounted in any container.
- **Scanned repos are untrusted.** They are read only by Semgrep and Trivy, and are never executed, built, installed or imported. Clones are shallow, and clone directories are deleted after every job.
- **Strict URL validation.** Only `https://github.com/owner/repo` is accepted, by parse-based checks.
- **Redis is unpublished.** It is reachable only on the internal network.
- **LLM key isolation.** `LLM_API_KEY` is passed only to the ai service. The api and worker do not receive it.
- **LLM output is untrusted text.** It is validated and rendered as text, and suggested diffs are advisory.
- **Content-Security-Policy.** The page is served with `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`. The downloadable HTML report uses `default-src 'none'`.
- **Report fingerprint.** Each report carries a SHA-256 fingerprint of its canonical JSON (sorted keys, compact separators, UTF-8, `fingerprint` field excluded) so it can be recomputed and checked.
- Secrets live only in `.env`, which is not committed. The platform does not accept or store user cloud credentials.

## Run locally

1. Install Docker Desktop.
2. Copy the example environment file in PowerShell: `Copy-Item .env.example .env`. Fill in values; never commit `.env`.
3. Start the stack:

   ```bash
   docker compose up -d --build
   ```

4. Open http://localhost:8000.

**Gotcha: stale `REDIS_URL` shell variable.** Docker Compose gives a variable set in your shell precedence over `.env`. If an old `REDIS_URL` is exported in your terminal, the containers use it instead of the value in `.env`. Clear it in PowerShell and start again:

```powershell
Remove-Item Env:REDIS_URL
docker compose up -d --build
```

## Configure the LLM (Groq)

The ai service calls any OpenAI-compatible endpoint. Provider and model come from environment variables in `.env`:

```env
LLM_PROVIDER=groq
LLM_BASE_URL=https://api.groq.com/openai/v1
LLM_MODEL=openai/gpt-oss-120b
LLM_API_KEY=<your Groq API key>
```

Without a key, scans still complete. The AI step is marked `failed` with `ai_unavailable`, and the dashboard shows the scanner findings.

## Deploy (EC2)

Summary of the deployment:

1. Launch an EC2 `t3.medium` with a 30 GB disk and attach an Elastic IP.
2. Security group: SSH (22) from your IP only, and 80 and 443 open. Nothing else.
3. Point a DuckDNS subdomain at the Elastic IP.
4. Install Docker, clone the repository, create `.env` (`cp .env.example .env`), and set `API_PORT=127.0.0.1:8000` so the API listens on loopback only.
5. Run `docker compose up -d --build`.
6. Run Caddy on the host as the HTTPS reverse proxy for `https://REPLACE-WITH-YOUR-SUBDOMAIN.duckdns.org`, forwarding to `127.0.0.1:8000`.

## API reference

| Method | Path | Description |
|---|---|---|
| GET | `/health` | Service and Redis health. |
| POST | `/jobs` | Submit a repository URL. Returns 202 with a job id. |
| GET | `/jobs/{job_id}` | Job status, findings and AI triage. |
| GET | `/jobs/{job_id}/report.json` | Downloadable JSON report with fingerprint. |
| GET | `/jobs/{job_id}/report.html` | Downloadable self-contained HTML report. |
| GET | `/` | Dashboard page. |
| GET | `/static/app.js` | Dashboard script. |
| GET | `/static/style.css` | Dashboard styles. |

Interactive FastAPI docs are served at `/docs`.

## Tests

Counts measured when this README was written:

| Suite | Command | Result |
|---|---|---|
| worker | `pytest -q` (in `worker/`) | 351 passed, 6 skipped, 3 deselected |
| ai | `pytest -q` (in `ai/`) | 105 passed |
| backend | `pytest backend/tests -q` (from the repo root) | 158 passed |

Total: 614 passed, 6 skipped, 3 deselected. Property-based tests use Hypothesis.

## Limitations and roadmap

- The AI sees only the top 20 findings per scan; the rest are reported without AI triage.
- AI diffs are suggestions and are not applied or verified.
- Roadmap (not implemented): self-healing cloud, pull requests, and static-site deploy after a clean scan.
- Public GitHub repositories only: no credentials are ever used, so private repositories fail as `repo_private` or `repo_not_found`.

## License

License: see LICENSE (owner to choose an OSI-approved license, e.g. MIT, before submitting).

## Before submitting

- [ ] Replace `REPLACE-WITH-YOUR-SUBDOMAIN` with your DuckDNS subdomain (search and replace across this file).
- [ ] Replace `REPLACE_WITH_VIDEO_ID` with the YouTube video ID (appears in the thumbnail image URL and both links).
- [ ] Choose an OSI-approved license, put it in `LICENSE` (currently empty), and update the License line.
- [ ] Confirm no secrets are in this file or committed anywhere.
