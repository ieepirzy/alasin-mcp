# SPDX-License-Identifier: Apache-2.0
# alasin-mcp: Streamable HTTP on :8000. Configuration is a TOML file named by
# ALASIN_CONFIG (default /etc/alasin/config.toml); see README.md.
FROM python:3.13-slim-trixie AS build

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1

WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
# Non-editable install so the venv is self-contained and src/ is not needed at runtime.
RUN pip install --no-cache-dir uv==0.13.0 \
    && uv sync --locked --no-dev --no-editable --extra origo

FROM python:3.13-slim-trixie

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    ALASIN_CONFIG=/etc/alasin/config.toml

WORKDIR /app
RUN groupadd --system --gid 10001 alasin \
    && useradd --system --uid 10001 --gid 10001 --home-dir /var/lib/alasin alasin \
    && mkdir -p /var/lib/alasin/audit \
    && chown -R 10001:10001 /var/lib/alasin
COPY --from=build /app/.venv /app/.venv
USER 10001:10001
# Work sessions, delegated tokens (encrypted) and audit files live here.
VOLUME ["/var/lib/alasin"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/app/.venv/bin/python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)"]

CMD ["/app/.venv/bin/alasin-mcp"]
