# syntax=docker/dockerfile:1

# ---- Builder stage: compile/install dependencies ----
FROM python:3.12-slim AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# ---- Final stage: slim runtime image ----
FROM python:3.12-slim

LABEL org.opencontainers.image.title="CyberRecon" \
      org.opencontainers.image.description="AI Assisted Security Recon Framework" \
      org.opencontainers.image.authors="Goktug Kosklu"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# CYBERRECON_THREADS / CYBERRECON_TIMEOUT / CYBERRECON_LOG_LEVEL are intentionally
# not preset here: config/config.yaml is the default source, and env vars sit
# above profiles in precedence. Presetting them would silently override every
# --profile value. Set them explicitly (-e) only when you want to force a value.

WORKDIR /app

COPY --from=builder /install /usr/local

RUN groupadd -g 1000 cyberrecon \
    && useradd -u 1000 -g cyberrecon -m -s /bin/bash cyberrecon

COPY --chown=cyberrecon:cyberrecon . .

RUN mkdir -p /app/output && chown cyberrecon:cyberrecon /app/output

USER cyberrecon

VOLUME ["/app/output"]

ENTRYPOINT ["python", "cyberrecon.py"]
CMD ["--help"]
