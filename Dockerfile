# =========================================================
# Multi-stage Dockerfile for Multi-Tenant Support AI MCP Server
# Streamable HTTP (/mcp) default + direct PostgreSQL RLS & Backend-only refunds
# =========================================================

# Stage 1: Build virtual environment with dependencies
FROM python:3.11-slim AS builder

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN python -m venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH"

COPY pyproject.toml uv.lock* requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Stage 2: Minimal hardened production runtime
FROM python:3.11-slim AS runner

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH="/app" \
    PATH="/app/.venv/bin:$PATH" \
    ENVIRONMENT="production" \
    MCP_TRANSPORT="streamable-http" \
    MCP_HOST="0.0.0.0" \
    MCP_PORT="8001"

# Install runtime libpq for psycopg direct PostgreSQL connections and run as non-root user
RUN apt-get update && \
    apt-get install -y --no-install-recommends libpq5 && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -g 10001 appgroup && \
    useradd -u 10001 -g appgroup -s /bin/sh -d /app appuser

# Copy virtual environment from builder
COPY --from=builder --chown=appuser:appgroup /app/.venv /app/.venv

# Copy MCP server source code
COPY --chown=appuser:appgroup config.py server.py /app/
COPY --chown=appuser:appgroup data /app/data
COPY --chown=appuser:appgroup db /app/db
COPY --chown=appuser:appgroup models /app/models
COPY --chown=appuser:appgroup services /app/services
COPY --chown=appuser:appgroup tools /app/tools
COPY --chown=appuser:appgroup utils /app/utils

USER appuser

EXPOSE 8001

CMD ["python", "server.py"]
