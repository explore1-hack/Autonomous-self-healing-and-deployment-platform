# Devpost Submission Text

Ready to paste. Category: Kiroween 2026, Frankenstein.

## Links

- Live demo: https://REPLACE-WITH-YOUR-SUBDOMAIN.duckdns.org
- Demo video: https://youtu.be/REPLACE_WITH_VIDEO_ID
- GitHub repo: https://github.com/explore1-hack/Autonomous-self-healing-and-deployment-platform

## Project name and tagline

**Autonomous DevSecOps Platform**
Paste a GitHub URL. Get a scanned, AI-triaged security report with suggested fixes.

## Inspiration

Security scanners produce long, noisy lists. Semgrep finds code issues, Trivy finds vulnerable dependencies, and someone still has to read, rank and explain it all. For Frankenstein, we stitched separate tools into one creature: scanners, an LLM, a Redis queue and locked-down containers, each doing one job inside a single pipeline.

## What it does

- Takes a `https://github.com/owner/repo` URL and queues a scan.
- A sandboxed worker shallow-clones the repo and runs Semgrep and Trivy on it. Code is only read, never run, built or installed.
- Findings from both tools are normalized into one format.
- An LLM (Groq, `openai/gpt-oss-120b`) prioritizes the findings, explains them and suggests fixes as diffs. Diffs are advisory only.
- A one-page dashboard shows live job status, findings by severity, explanations and diffs.
- You can download the report as HTML or JSON. The report carries a SHA-256 fingerprint.

Real runs: OWASP/NodeGoat gave 8 critical, 52 high, 20 medium and 10 low findings.

## How we built it

- **Stack:** Python, FastAPI, Redis (simple queue, no Celery), Docker Compose, one-page frontend.
- **Four services:** `api`, `redis`, `worker`, `ai`, on separate networks. Redis has no host port.
- **Worker:** Semgrep 1.187.0, Trivy 0.77.0 and git in one image. It runs as non-root (uid 10001) with a read-only root filesystem, dropped capabilities and CPU/memory limits. There is no Docker socket anywhere.
- **AI service:** holds the only LLM key. The model is chosen by environment variables. One call per scan, cached on content. LLM output is treated as untrusted text.
- **Kiro:** steering files (tech, security, product) set the rules. Every feature started from a spec (requirements, design, tasks) in `.kiro/specs/`: foundation, scan-worker, ai-triage, dashboard and submission-docs. Sub-agents ran tasks in parallel waves. Hypothesis property tests covered the normalizer and validators.
- **Deploy:** EC2 with DuckDNS and Caddy for HTTPS.

## Challenges we ran into

- **Trivy DB size:** measured at 1782 MB, which cannot fit the 512 MiB tmpfs. We redesigned so the DB is baked read-only into the image.
- **No Docker socket:** the hardened worker container itself became the sandbox.
- **Silent failures:** one failed scanner now fails the whole job, so a partial result never looks clean.
- **Key leakage:** the API's `env_file` would have exposed `LLM_API_KEY`. Compose now gives the API only `REDIS_URL`.
- **Live-stack bugs:** `blpop(key, timeout=5)` raising a redis-py `TimeoutError` on an empty queue (redis-py 8.2.0) that the loop treated as a lost connection, backing off up to 30 s; a git "not found" classifier that matched too much (found in test review); and Windows drive paths slipping through the normalizer (found by the Property 4 path-safety test).

## Accomplishments that we're proud of

- 614 automated tests passing across worker (351), ai (105) and backend (158).
- A security model that holds up: scanned code is never executed, and only the worker touches it.
- Offline hardened run checked: with no network, a read-only root, cap-drop ALL and 1 CPU, Trivy and Semgrep both completed.
- Specs, steering and property tests drove the work from the first commit.

## What we learned

- Specs catch design problems early. Measuring the real Trivy DB changed the architecture.
- Property-based tests find edge cases that examples miss.
- Treat LLM output as untrusted, and keep its key in as few places as possible.
- Real-environment runs find bugs that unit tests cannot.

## What's next

- Self-healing cloud remediation.
- Pull requests with suggested fixes.
- Static-site deploy after a clean scan.

## Built with

Python, FastAPI, Redis, Docker, Docker Compose, Semgrep, Trivy, Groq, OpenAI-compatible API, gpt-oss-120b, Hypothesis, pytest, Caddy, DuckDNS, AWS EC2, HTML, JavaScript, Kiro

## Demo video script (3:00)

| Time | Shot | On screen | Narration |
|---|---|---|---|
| 0:00-0:15 (15s) | Hook, problem | Title card, then a long scanner output scrolling | "Security scanners give you hundreds of findings and no answers. We stitched Semgrep, Trivy and an LLM into one pipeline that tells you what matters." |
| 0:15-0:35 (20s) | Submit a repo | Dashboard. Paste `https://github.com/OWASP/NodeGoat`, click scan | "Paste a GitHub URL. We validate it strictly and queue the job in Redis." |
| 0:35-1:00 (25s) | Live status | Job status moving through its stages | "A sandboxed worker clones the repo and runs Semgrep and Trivy. Nothing from the repo is ever executed." |
| 1:00-1:30 (30s) | Severity summary and findings | Severity counts (8 critical, 52 high, 20 medium, 10 low), then the findings list | "Both tools feed one normalized format, so you see everything by severity in one place." |
| 1:30-2:00 (30s) | AI triage | Open a finding: Groq explanation and suggested diff | "The AI service ranks findings, explains each one and proposes a fix as a diff. Diffs are advisory, and the LLM output is treated as untrusted." |
| 2:00-2:20 (20s) | Report | Download HTML report, use Save as PDF, show the SHA-256 fingerprint | "Download the report as HTML, save it as PDF, and check the SHA-256 fingerprint to prove it was not altered." |
| 2:20-2:40 (20s) | Architecture and security slide | Diagram of api, redis, worker, ai and networks | "Four services. Non-root worker, read-only filesystem, dropped capabilities, no Docker socket, Redis never published, and the LLM key lives only in the AI service." |
| 2:40-2:52 (12s) | Kiro usage | Show `.kiro/specs`, `.kiro/steering`, a Hypothesis test run | "Kiro drove it: steering files, specs for every feature, and property tests that found real bugs." |
| 2:52-3:00 (8s) | Close | Live URL on screen | "Try it at REPLACE-WITH-YOUR-SUBDOMAIN dot duckdns dot org. Thanks for watching." |

### Recording tips

- Record at 1080p.
- Hide `.env` and any terminal showing secrets. Close editor tabs that contain them.
- Scans take about 30-60 s. Have a finished scan open as a backup, and cut or speed up the wait.
- Run the dashboard on the live HTTPS URL if it is up.
- Upload to YouTube as Unlisted or Public (not Private), then put the video ID in the placeholder.

## Before submitting

- [ ] Replace `REPLACE-WITH-YOUR-SUBDOMAIN` with your DuckDNS subdomain (search and replace in this file).
- [ ] Replace `REPLACE_WITH_VIDEO_ID` with the YouTube video ID.
- [ ] Confirm the GitHub repo URL in Links is correct and the repo is public.
- [ ] Record the demo video (3 minutes or less) and upload it as Unlisted or Public.
- [ ] Confirm the live site loads over HTTPS and a scan completes.
- [ ] Add an OSI-approved license: `LICENSE` is currently empty.
- [ ] Check that no secrets appear in the repo, screenshots or video.
- [ ] Submit before Dec 4, 2026, 2:00 PM PT (Dec 5, about 3:30 AM IST).
