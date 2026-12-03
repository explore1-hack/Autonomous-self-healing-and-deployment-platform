# Scan worker image (spec: scan-worker, design section 9).
# No secrets, no .env, no Docker socket. Scanned code is only read by static tools.

# ---- stage: trivy-db ----
# Downloads only the vulnerability DB (no scan target needed with --download-db-only).
FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivydb
RUN trivy image --download-db-only --cache-dir /opt/trivy-db \
    && test -f /opt/trivy-db/db/trivy.db

# ---- stage: deps ----
FROM python:3.12-slim AS deps
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# ---- final ----
FROM python:3.12-slim
# Runaway-growth guard (MB) for the baked Trivy DB; the DB is read in place from /opt/trivy-db, never copied at startup
ARG TRIVY_DB_MAX_MB=2500
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=deps /install /usr/local
COPY --from=trivydb /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=trivydb /opt/trivy-db /opt/trivy-db
COPY semgrep-rules /opt/semgrep-rules

# Read-only, root-owned, world-readable data
RUN chown -R root:root /opt/trivy-db /opt/semgrep-rules \
    && chmod -R a+rX,go-w /opt/trivy-db /opt/semgrep-rules

# Build-time smoke checks: fail the build on toolchain incompatibility
RUN semgrep --version && trivy --version && git --version
RUN semgrep --validate --config /opt/semgrep-rules
RUN trivy fs --help | grep -q -- '--skip-check-update' \
    && trivy fs --help | grep -q -- '--skip-java-db-update' \
    && trivy fs --help | grep -q -- '--offline-scan'
# A file:// clone must be rejected by the protocol allow-list
RUN git -c protocol.allow=never -c protocol.https.allow=always clone -- file:///nonexistent /tmp/x 2>&1 | grep -qi 'not allowed'

# Build-time runaway-growth guard for the baked Trivy DB (plain /bin/sh)
RUN size="$(du -sm /opt/trivy-db | cut -f1)" \
    && echo "trivy-db size: ${size} MB (max ${TRIVY_DB_MAX_MB} MB)" \
    && if [ "$size" -le "$TRIVY_DB_MAX_MB" ]; then \
         echo "trivy-db size check passed"; \
       else \
         echo "ERROR: trivy-db is ${size} MB, over the ${TRIVY_DB_MAX_MB} MB runaway-growth limit (TRIVY_DB_MAX_MB)" >&2; \
         exit 1; \
       fi

RUN groupadd -g 10001 worker \
    && useradd -u 10001 -g 10001 -M -s /usr/sbin/nologin worker \
    && mkdir /work
ENV HOME=/work/home \
    XDG_CACHE_HOME=/work/cache \
    XDG_CONFIG_HOME=/work/config \
    TMPDIR=/work/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
COPY scanner_worker /app/scanner_worker
WORKDIR /app
USER 10001
ENTRYPOINT ["python3", "-m", "scanner_worker"]
