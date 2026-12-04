# AI triage image (spec: ai-triage). No secrets, no .env, no Docker socket.
# LLM_* and REDIS_URL are injected at runtime by compose.
FROM python:3.13-slim
RUN groupadd -g 10002 ai \
    && useradd -u 10002 -g 10002 -M -s /usr/sbin/nologin ai
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
ENV HOME=/tmp/home \
    TMPDIR=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
COPY ai_triage /app/ai_triage
USER 10002
ENTRYPOINT ["python", "-m", "ai_triage"]
