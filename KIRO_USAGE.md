# How we used Kiro to build RepoExorcist

## Kiro features used

- [x] Steering files (`.kiro/steering/`: tech, security, product)
- [x] Spec-driven development (requirements, design, tasks) for five specs
- [x] Orchestrator with sub-agents executing tasks in parallel waves
- [x] Property-based testing with Hypothesis, driven from spec properties
- [ ] Hooks (none in `.kiro/hooks/`)
- [ ] MCP servers (no MCP config in the workspace)

## Summary

Every feature in this project started as a spec in `.kiro/specs/`: foundation (API, Redis, queue), scan-worker (sandboxed clone, Semgrep, Trivy, normalizer), ai-triage (LLM prioritization, explanations, suggested diffs), dashboard (report and download) and submission-docs (these documents). Three steering files set the rules before any code existed. Kiro's orchestrator split each spec's tasks across sub-agents, and we reviewed the output, often changing requirements or design before accepting it. Hypothesis tests covered the normalizer, validator and prompt builder. The most useful work came from running the real stack: measuring the Trivy database, running the container checks offline, and scanning real repositories. Those runs found problems that unit tests had not. The system is 614 passing tests (worker 351, ai 105, backend 158; 6 skipped, 3 deselected), and one spec (ai-triage) still has 4 open task lines.

Demo video: see the video section of the [README](README.md).

## Steering

Three files in `.kiro/steering/` applied to every spec and task.

| File | What it says |
|---|---|
| `tech.md` | Python 3.13, FastAPI, Redis, Docker Compose, AWS, one-page frontend. A simple Redis queue instead of Celery. Semgrep and Trivy run in sandbox containers. Every feature starts from a spec. The findings normalizer has tests. The LLM is called through an OpenAI-compatible interface chosen by environment variables, one call per scan with caching, and its output is untrusted text. |
| `security.md` | Secrets only in `.env`. No user cloud credentials. No Docker socket anywhere. Redis never published. Repo URLs validated strictly (`https://github.com/owner/repo`). Scanned repos are only read by static tools, never executed. Only the worker touches cloned code, as non-root with limits, a read-only root filesystem, shallow clone, and cleanup after every job. |
| `product.md` | Kiroween 2026, Frankenstein category. Core stages 1 to 4, dashboard, and EC2 with DuckDNS and Caddy. Static deploy is stretch. AWS self-healing, PRs, Nuclei, Checkov and server-side app deploys are cut. Deadline Dec 4, 2026, 2:00 PM PT. |

Decisions the steering forced:

1. **No Docker socket, so the hardened worker container is the sandbox.** The usual way to isolate a scanner is to launch a throwaway container per job, which needs the Docker socket. `security.md` forbids that, so the scan-worker spec records the "Sandbox model" in its Assumptions: Semgrep, Trivy and git are installed in the worker image, which runs non-root with CPU and memory limits and a read-only root filesystem. The image checks in `worker/IMAGE_CHECKS.md` verify this (uid 10001, `--cap-drop ALL`, read-only root, `--network none`).
2. **LLM output is untrusted, so there is a strict validator.** `tech.md` says the model's text is untrusted. ai-triage therefore has `ai/ai_triage/validator.py` with its own property tests, stores code snippets in Redis but never returns them from the API, and treats suggested diffs as advisory only. The dashboard HTML-escapes every untrusted value and carries a Content-Security-Policy and a report fingerprint.
3. **Secrets only in `.env`, so the LLM key lives only in the ai service.** The foundation spec defined the api with `env_file: [.env]`, which would have handed `LLM_API_KEY` to the internet-facing container. `docker-compose.yml` now gives the api only `REDIS_URL` through `environment:`, and `LLM_API_KEY` appears only in the ai service. The worker likewise runs with no secrets other than `REDIS_URL`.

## Spec-driven development

| Spec | Requirements | Tasks done | Tasks open |
|---|---|---|---|
| github-repo-scanner-foundation | 7 | 32 | 0 |
| scan-worker | 14 | 57 | 0 |
| ai-triage | 12 | 25 | 4 (6, 6.3, 6.9, 7) |
| dashboard | 8 | 8 | 0 |
| submission-docs | 5 | in progress | n/a |

Task counts are `[x]` lines against open lines in each `tasks.md`, parent tasks included. ai-triage's open lines are the cache/store/recovery/service tests (6.3), the integration smoke test (6.9) and the final checkpoint (7).

**github-repo-scanner-foundation**
- The first design was generated from stale requirements. The user caught it in review and had it regenerated. The Stage 1 design went through three revisions before tasks were generated (from the earlier version of this file).
- URL validation moved from a loose regex to parse-based checks (commit `bcb5c1c`, "validating urls").
- Settings loading rejected extra keys in `.env`. `backend/app/config.py` now sets `extra="ignore"`, where the design had only `env_file=".env"`.

**scan-worker**
- The worker image uses `python:3.12-slim` with `semgrep==1.187.0` pinned, by user direction. This deviates from the Python 3.13 steering, and the spec records it.
- One scanner failing fails the whole job. We rejected partial findings so that a half-finished scan cannot be read as clean.
- The Trivy database is baked read-only into the image (see "Verifying against reality").

**ai-triage**
- Plain `httpx` instead of the `openai` package, to keep dependencies down.
- A missing LLM key marks `ai_status` as `failed` with `ai_unavailable`, not `skipped`, so a misconfiguration is visible.
- Zero-finding scans are `skipped` with no AI call, and the AI cache is keyed on content with a 7-day TTL.

**dashboard**
- The spec defines a self-contained, print-friendly HTML report in which every untrusted value goes through `html.escape(..., quote=True)`, with an inline style block, a CSP note and a Proof section. We did not record review-driven revisions for this spec, so we list none.

**submission-docs**
- Task 1.1 gathered verified facts into `facts.md` first, and the three documents may only use claims recorded there.
- Facts gathering found `LICENSE` is an empty file, so the README cannot name a license until the owner picks one.
- The spec has no design document; tasks trace to requirements only.

## Agentic task execution

Kiro's orchestrator reads a spec's `tasks.md`, which ends with a dependency graph of waves (for example submission-docs: wave 0 is task 1.1, wave 1 is tasks 1.2 to 1.4 in parallel, wave 2 is the final check). It dispatches each task to a sub-agent with the requirements, design and task text, and the sub-agent writes code and tests and reports back. Only the orchestrator changes task status.

Early in the project we ran one task at a time and reviewed each result before moving on. That is where most spec revisions came from. Once the patterns were settled, we batched tasks into parallel waves and reviewed per wave, which was faster. The cost was that a mistake in one task could be copied by sibling tasks before review.

## Property-based testing

Hypothesis properties come from the correctness properties in each spec's design.

- **Foundation:** 8 properties, 36 property tests passing at the Stage 1 milestone (from the earlier version of this file). A flaky Property 6 test was fixed.
- **Worker:** the findings normalizer has one property file per property (for example `worker/tests/test_normalizer_prop_04_paths.py` and `test_normalizer_prop_10_malformed.py`).
- **ai-triage:** `ai/tests/test_props_validator.py` and `ai/tests/test_props_prompt.py`.

Real bugs found and fixed:

- **Windows drive paths in the normalizer.** `worker/scanner_worker/normalizer.py` now rejects paths such as `C:\x.py`; the path property uses a `_DRIVE` strategy and the malformed-input property has explicit `"C:\\x.py"` cases. It was found by the Property 4 path-safety test (`test_windows_drive_never_emitted`); `_relativize` now returns no path for `X:` prefixes.
- **Git "not found" classifier too broad.** Found in test review. `worker/scanner_worker/clone.py` now matches only `repository ... not found`, so `git: command not found` is an internal error and `Repository not found` is a missing repo (tests in `worker/tests/test_clone_subprocess.py`).
- **Flaky Property 6.** Fixed in Stage 1. `backend/tests/test_app_p6.py` now filters `.` and `..` from the generated ids, with a comment: the HTTP client normalizes those dot-segments before routing, so the handler is never reached.

## Verifying against reality

Unit tests passed while real runs still found problems.

- **Trivy database size forced a redesign.** In task 1.4 we built the worker image and measured the Trivy DB: 1782 MB (`trivy.db` is 1,867,984,896 bytes). It cannot fit the 512 MiB `/work` tmpfs, so the DB is baked read-only into the image at `/opt/trivy-db` and Trivy runs with `--cache-dir /opt/trivy-db --cache-backend memory` (strategy P). The image is 3.06 GB uncompressed against a 3500 MB cap.
- **Offline scan checks.** `worker/IMAGE_CHECKS.md` records a run with `--network none`, read-only root, 2 GiB, 1 CPU, pids 256 and `--cap-drop ALL`. Trivy exited 0 with 49 vulnerabilities, 3 misconfigurations and 1 secret. Semgrep exited 0 with 7 findings from 8 local rules. `git clone file://` was rejected ("transport 'file' not allowed"). The check that runs `semgrep --validate` passes at build time with network but fails offline; we kept that evidence rather than hiding it.
- **Redis BLPOP timeout in the live stack.** `blpop(key, timeout=5)` raised `redis.exceptions.TimeoutError: Timeout reading from redis:6379` on an empty queue with redis-py 8.2.0, and the consumer loop treated it as a lost connection and backed off for up to 30 s. We found it by running the stack (user-stated). The fix sets `socket_timeout` above the block time (`BLPOP_TIMEOUT_SECONDS + 10`, in `ai/ai_triage/service.py` and `worker/scanner_worker/queue.py`) and treats a BLPOP `TimeoutError` as an idle poll. Tests are in `ai/tests/test_redis_and_recovery.py` and `worker/tests/test_redis_idle_and_stderr.py`.
- **Groq model 404.** The first model name we configured returned 404 from Groq, and we switched to `openai/gpt-oss-120b` (user-stated). Provider, model and base URL are environment variables (`LLM_PROVIDER`, `LLM_MODEL`, `LLM_BASE_URL`), so this was a configuration change with no code change.
- **Real scans (user-stated).** OWASP/NodeGoat produced 8 critical, 52 high, 20 medium and 10 low findings. `explore1-hack/Ramaflow-` produced 1, 6, 6 and 2, with AI triage done.

## What we'd do differently

- Run the real stack earlier. The BLPOP bug and the Trivy DB size both appeared only when we ran real containers.
- Check each spec's Python version against the steering up front. The worker is on 3.12, and the worker spec's note that the API stays on 3.11-slim does not match the backend Dockerfile, which uses 3.13-slim.
- Finish the ai-triage test tasks (6.3, 6.9) and the final checkpoint before starting the dashboard.
- Write commit messages that say what changed. Several early ones do not, which made this write-up harder to verify.

## Hooks and MCP

We used neither. `.kiro/hooks/` and `.kiro/settings/` do not exist in this repository, and there is no MCP configuration.
