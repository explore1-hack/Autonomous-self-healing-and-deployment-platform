# Security rules

## Secrets and access
- Secrets only in .env, never committed. .kiro/ is never in .gitignore.
- Never accept or store user cloud credentials.
- No Docker socket anywhere: not in the API, not in the worker, not in any container.
- Redis is never published to a host port.

## Untrusted input
- Repo URLs are untrusted: https://github.com/owner/repo only, strict parse-based validation.
- Scanned repos are untrusted. They are only read by static analysis tools (Semgrep, Trivy). They are never executed, built, installed or imported.
- The worker is the only component that touches cloned code. The API never does.

## Worker
- Semgrep, Trivy and git are installed inside the worker image.
- Runs as non-root, with CPU and memory limits, a read-only root filesystem except one temp volume, and no secrets other than REDIS_URL.
- Clones are shallow (depth 1), no submodules, hooks disabled, a timeout, a size cap, symlinks ignored.
- Clone directories are deleted after every job, success or failure.

## Static deploy (stretch only)
- Static files only (html, css, js, images, fonts), with size and file-count caps.
- Read-only nginx on an isolated network with no access to Redis or the API.
- Auto-delete after about 1 hour. Deploy button only when the scan has no high or critical findings.