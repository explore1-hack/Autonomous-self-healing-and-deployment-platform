Python 3.13, FastAPI, Redis, Docker Compose, AWS (CLI already configured), one-page frontend.
No extra frameworks unless a spec requires them. Prefer a simple Redis-backed queue over Celery unless the design justifies it.
Semgrep and Trivy are installed locally for manual testing only. The platform must always run them inside sandbox containers.
Every feature starts from a spec in .kiro/specs/.
Tests for the findings normalizer.
the LLM is called through an OpenAI-compatible interface, with provider and model chosen by environment variables; one call per scan with caching; LLM output is untrusted text.