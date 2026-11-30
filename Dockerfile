# Minimal image for the Memory Gate MCP server. No secrets are baked in: configure consumers at run time with
# MG_CONSUMER_<NAME>_TOKEN and MG_CONSUMER_<NAME>_DSN (see .env.example and docs/server.md).
#
# Reproducible: every dependency is installed from uv.lock, at the locked version and with its hash checked
# (`uv sync --locked` stops when the lock does not match pyproject.toml). The package itself is installed as a
# built wheel, not as a link to the sources, so the image holds what `pip install memory-gate` would: the six
# commands and the schema files that `memory-gate-admin schema apply` reads.
#
# Targets: the default (last) target is the server image. `--target tools` adds git, for memory-gate-writer on a
# vault that is a git work tree (the demo uses it for the writer, the review tool and the vault copy).
FROM python:3.12-slim AS build

# uv is needed only to build: it is copied from its own image at a pinned version and stays out of the final image.
COPY --from=ghcr.io/astral-sh/uv:0.11.7 /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_NO_CACHE=1 \
    UV_PROJECT_ENVIRONMENT=/app/.venv

WORKDIR /src
# Dependencies first, in their own layer: it is rebuilt only when the lock file changes.
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY README.md LICENSE NOTICE ./
COPY memory_gate ./memory_gate
COPY schema ./schema
RUN uv sync --locked --no-dev --no-editable

FROM python:3.12-slim AS app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/app/.venv/bin:$PATH \
    MG_HOST=0.0.0.0 \
    PORT=8000

WORKDIR /app
# The environment was created at /app/.venv on the same base image, so its interpreter and its scripts resolve here.
COPY --from=build /app/.venv /app/.venv
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin memorygate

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
