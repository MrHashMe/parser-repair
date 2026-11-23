# Multi-stage local-only container for Workbench Control Plane API (Lecture 09 parity).
# Enforces python:3.11-slim, slim runtime-only `-r requirements-api.lock -c requirements-transitive.lock`, --no-cache-dir,
# build-only toolchain (pip==24.3.1, wheel==0.45.1, setuptools==84.0.0) stripped before runtime,
# non-root USER 1000:1000, /app/var ownership, WORKBENCH_PROJECT_ROOT=/app,
# WORKBENCH_VAR_DIR=/app/var, loopback-by-default API_HOST=127.0.0.1, and /health probe.
# Tier-2 note: floating python:3.11-slim tag is pending @sha256 digest pin on Tier-2 Mac pull.

FROM python:3.11-slim AS builder

WORKDIR /build

# Copy slim runtime + transitive constraints lockfiles and package metadata first for Docker layer caching
COPY pyproject.toml requirements-api.lock requirements-transitive.lock README.md ./

# Build-only toolchain (pip, wheel, setuptools>=78.1.1 clearing CVE-2024-6345 & CVE-2025-47273)
# is installed solely in builder, used to install parser-repair, and stripped before copying /opt/venv.
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir "pip==24.3.1" "wheel==0.45.1" "setuptools==84.0.0" \
    && /opt/venv/bin/pip install --no-cache-dir -r requirements-api.lock -c requirements-transitive.lock

COPY src/ src/
RUN /opt/venv/bin/pip install --no-cache-dir --no-build-isolation --no-deps . \
    && /opt/venv/bin/python -m pip uninstall -y setuptools wheel pip

# Tier-2 note: floating python:3.11-slim tag is pending @sha256 digest pin on Tier-2 Mac pull.
FROM python:3.11-slim AS runtime

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WORKBENCH_PROJECT_ROOT=/app \
    WORKBENCH_VAR_DIR=/app/var \
    WORKBENCH_ADAPTER_MODE=mock \
    API_HOST=127.0.0.1 \
    WORKBENCH_BIND_HOST=127.0.0.1 \
    WORKBENCH_BIND_PORT=8000 \
    LLM_BASE_URL=http://127.0.0.1:8080 \
    EVAL_ES_CONTAINER=eval-es \
    SANDBOX_ES_CONTAINER=sandbox-es

RUN groupadd --gid 1000 appuser \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin appuser

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=1000:1000 pyproject.toml requirements-api.lock README.md ./
COPY --chown=1000:1000 src/ src/
COPY --chown=1000:1000 docs/specs/ docs/specs/
COPY --chown=1000:1000 configs/ configs/

RUN mkdir -p /app/var/secrets && chown -R 1000:1000 /app/var

USER 1000:1000

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"

# Standalone container runs stay strictly loopback-bound (API_HOST defaults to 127.0.0.1).
# compose.yaml overrides API_HOST inside its isolated internal bridge network while
# binding the published host port strictly to 127.0.0.1:8000.
CMD ["sh", "-c", "exec uvicorn parser_repair.api.app:create_app --factory --host \"${API_HOST:-127.0.0.1}\" --port \"${WORKBENCH_BIND_PORT:-8000}\""]
