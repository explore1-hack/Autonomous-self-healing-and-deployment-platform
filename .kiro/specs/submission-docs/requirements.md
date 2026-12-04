# Requirements Document

## Introduction

This feature produces the three documents required to submit the platform to Kiroween 2026 (Frankenstein category): `README.md`, `KIRO_USAGE.md` and `SUBMISSION.md`, all at the repository root. The documents describe only features that exist. Roadmap items (self-healing cloud, pull requests, static-site deploy) appear only under roadmap or limitations.

## Glossary

- **Docs_Set**: The three files `README.md`, `KIRO_USAGE.md` and `SUBMISSION.md` at the repository root.
- **README**: The file `README.md`, the public project description and operating guide.
- **Kiro_Usage_Doc**: The file `KIRO_USAGE.md`, the write-up of how Kiro was used to build the project.
- **Submission_Doc**: The file `SUBMISSION.md`, the ready-to-paste Devpost text.
- **Placeholder**: One of the exact strings `REPLACE-WITH-YOUR-SUBDOMAIN` (DuckDNS subdomain) or `REPLACE_WITH_VIDEO_ID` (YouTube video ID), plus a repository URL placeholder in the Submission_Doc.
- **Checklist**: A section titled "Before submitting" at the end of a Docs_Set file, listing every Placeholder and manual step in that file.
- **Repo_Evidence**: Any of the specs under `.kiro/specs/`, `tasks.md` files, test files, `worker/IMAGE_CHECKS.md`, `.kiro/hooks`, `.kiro/steering` and the git log.

## Requirements

### Requirement 1: README Content

**User Story:** As a hackathon judge, I want a README that explains what the project is and how to run it, so that I can evaluate it quickly.

#### Acceptance Criteria

1. THE README SHALL contain the project name, a one-line pitch, and a section on the Kiroween 2026 Frankenstein angle describing the stitching of Semgrep, Trivy, an LLM via Groq, a Redis queue and hardened sandbox containers into one pipeline.
2. THE README SHALL contain a live demo URL `https://REPLACE-WITH-YOUR-SUBDOMAIN.duckdns.org` and a demo video section using the link `https://youtu.be/REPLACE_WITH_VIDEO_ID` and the thumbnail pattern `[![Demo video](https://img.youtube.com/vi/REPLACE_WITH_VIDEO_ID/hqdefault.jpg)](https://youtu.be/REPLACE_WITH_VIDEO_ID)`.
3. THE README SHALL contain sections for features, an architecture diagram of the api, redis, worker and ai services and their networks, and an API reference listing each endpoint that exists in the backend code.
4. THE README SHALL contain a security model section covering the sandboxed worker, absence of the Docker socket, read-only root filesystem, non-root user, dropped capabilities, unpublished Redis, the LLM key held only by the ai service, LLM output treated as untrusted, the Content-Security-Policy, and the report fingerprint.
5. THE README SHALL contain a limitations and roadmap section that lists self-healing cloud, pull requests and static-site deploy only as roadmap or cut items.

### Requirement 2: Run, Deploy and Test Instructions

**User Story:** As an operator, I want exact run, deploy and test instructions, so that I can reproduce the system locally and on EC2.

#### Acceptance Criteria

1. THE README SHALL describe local setup as: install Docker Desktop, copy `.env.example` to `.env`, run `docker compose up -d --build`, and open `localhost:8000`.
2. THE README SHALL document the stale `REDIS_URL` shell variable gotcha and the command to clear the variable.
3. THE README SHALL summarize deployment on EC2 with DuckDNS and Caddy, including the setting `API_PORT=127.0.0.1:8000`.
4. THE README SHALL list the command for each of the three test suites and the test counts as measured by running those suites at writing time.
5. IF a file named `LICENSE` exists at the repository root, THEN THE README SHALL state the license named in that file, and IF no such file exists, THEN THE README SHALL include a line instructing the owner to add an OSI-approved license.

### Requirement 3: Kiro Usage Write-up

**User Story:** As a hackathon judge, I want an honest account of how Kiro was used, so that I can score the Kiro usage criterion.

#### Acceptance Criteria

1. THE Kiro_Usage_Doc SHALL describe the steering files tech, security and product and give at least one concrete decision each constrained, taken from Repo_Evidence.
2. THE Kiro_Usage_Doc SHALL describe spec-driven development across the specs github-repo-scanner-foundation, scan-worker, ai-triage, dashboard and submission-docs, following requirements, design and tasks, with concrete examples of revisions made during review.
3. THE Kiro_Usage_Doc SHALL describe task orchestration with sub-agents and parallel waves, property-based testing with Hypothesis and the real bugs found, and real-environment verification including the measured Trivy DB size of 1782 MB that led to the read-only DB design change and the Redis BLPOP timeout bug found in the live stack.
4. WHEN `.kiro/hooks` or MCP settings exist in the repository, THE Kiro_Usage_Doc SHALL describe them, and IF neither exists, THEN THE Kiro_Usage_Doc SHALL omit hooks and MCP.
5. THE Kiro_Usage_Doc SHALL support every factual claim with Repo_Evidence.

### Requirement 4: Devpost Submission Text

**User Story:** As the project owner, I want ready-to-paste Devpost text and a demo script, so that I can submit without writing from scratch.

#### Acceptance Criteria

1. THE Submission_Doc SHALL contain the sections Inspiration, What it does, How we built it, Challenges, Accomplishments, What we learned, What's next, and Built with (as tags).
2. THE Submission_Doc SHALL contain placeholders for the live URL, the video URL and the repository URL.
3. THE Submission_Doc SHALL contain a demo video script of at most 3 minutes, written as a shot list with a start time and duration for each shot.
4. THE Submission_Doc SHALL describe self-healing cloud, pull requests and static-site deploy only under What's next.

### Requirement 5: Placeholders and Secrets

**User Story:** As the project owner, I want placeholders and secrets handled safely, so that I can finish the docs and publish them without leaking anything.

#### Acceptance Criteria

1. THE Docs_Set SHALL use the exact Placeholder strings so that a single search-and-replace per string updates every occurrence.
2. THE Docs_Set SHALL end each file with a Checklist listing every Placeholder present in that file.
3. THE Docs_Set SHALL contain no secret values, and the authoring process SHALL NOT read or quote the contents of `.env`.
4. IF a statement in the Docs_Set cannot be verified from Repo_Evidence, THEN THE authoring process SHALL remove the statement.
