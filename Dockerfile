# syntax=docker/dockerfile:1.7

# =============================================================================
# Stage 1: Builder (compiles wheels & installs into isolated venv)
# =============================================================================
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --upgrade pip \
    && pip install .

# =============================================================================
# Stage 2: Test target (optional: `docker build --target test .`)
# =============================================================================
FROM builder AS test

COPY tests ./tests
RUN pip install ".[dev]" \
    && pytest -v

# =============================================================================
# Stage 3: Minimal hardened runtime image
# =============================================================================
FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="garmin-connect-mcp" \
      org.opencontainers.image.description="Security-hardened MCP server wrapping official Garmin Connect APIs" \
      org.opencontainers.image.source="https://github.com/cjelliman/garmin-connect-mcp" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONFAULTHANDLER=1 \
    PATH="/opt/venv/bin:$PATH" \
    MCP_TRANSPORT="streamable-http" \
    MCP_HOST="0.0.0.0" \
    MCP_PORT="8080" \
    TOKEN_STORE_DIR="/var/lib/garmin-mcp"

# Patch base OS packages and remove apt cache (no curl/wget/git installed)
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Create unprivileged non-root user and encrypted token store directory
RUN groupadd --gid 10001 --system mcpuser \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin mcpuser \
    && mkdir -p /var/lib/garmin-mcp \
    && chown 10001:10001 /var/lib/garmin-mcp \
    && chmod 0700 /var/lib/garmin-mcp

# Copy only the built virtual environment (strip pip/wheel to minimize runtime attack surface)
COPY --from=builder --chown=root:root /opt/venv /opt/venv
RUN /opt/venv/bin/python -m pip uninstall -y pip setuptools wheel 2>/dev/null || true \
    && rm -rf /opt/venv/lib/python*/site-packages/pip* \
              /opt/venv/lib/python*/site-packages/wheel* \
              /opt/venv/lib/python*/site-packages/setuptools*

WORKDIR /app
USER 10001:10001

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request, sys; r = urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3); sys.exit(0 if r.status == 200 else 1)"]

ENTRYPOINT ["garmin-connect-mcp"]
