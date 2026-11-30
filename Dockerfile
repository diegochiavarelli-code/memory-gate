# Minimal image for the Memory Gate MCP server. No secrets are baked in: configure consumers at run time with
# MG_CONSUMER_<NAME>_TOKEN and MG_CONSUMER_<NAME>_DSN (see .env.example and docs/server.md).
#
# Targets: the default (last) target is the server image. `--target tools` adds git, for memory-gate-writer on a
# vault that is a git work tree (the demo uses it for the writer, the review tool and the vault copy).
FROM python:3.12-slim AS app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    MG_HOST=0.0.0.0 \
    PORT=8000

WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY memory_gate ./memory_gate
RUN pip install . \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin memorygate

USER 10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('PORT', '8000') + '/health', timeout=2)"
CMD ["memory-gate"]

FROM app AS tools
USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/*
USER 10001

FROM app AS server
