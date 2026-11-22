# Multi-stage local-only container for Workbench Control Plane API (Lecture 09 parity).
# Enforces python:3.11-slim, --no-cache-dir, layer caching, non-root USER, and /health probe.

FROM python:3.11-slim AS builder

WORKDIR /build

# Copy dependency manifests first for optimal Docker build layer caching
COPY pyproject.toml requirements.lock ./

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/venv/bin/pip install --no-cache-dir \
        "PyYAML==6.0.2" \
        "jsonschema>=4.23,<5.0" \
        "fastapi>=0.115,<1.0" \
        "uvicorn>=0.30,<1.0" \
        "pydantic>=2.9,<3.0" \
        "httpx>=0.27,<1.0"

COPY src/ src/
RUN /opt/venv/bin/pip install --no-cache-dir --no-build-isolation --no-deps .

FROM python:3.11-slim AS runtime

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WORKBENCH_ADAPTER_MODE=mock \
    WORKBENCH_BIND_HOST=127.0.0.1 \
    WORKBENCH_BIND_PORT=8000 \
    LLM_BASE_URL=http://127.0.0.1:8080 \
    EVAL_ES_CONTAINER=eval-es \
    SANDBOX_ES_CONTAINER=sandbox-es

RUN groupadd --gid 1000 appuser \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin appuser

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=1000:1000 pyproject.toml requirements.lock ./
COPY --chown=1000:1000 src/ src/
COPY --chown=1000:1000 docs/specs/ docs/specs/
COPY --chown=1000:1000 configs/ configs/

RUN mkdir -p /app/var && chown -R 1000:1000 /app/var

USER 1000:1000

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"

CMD ["uvicorn", "parser_repair.api.app:create_app", "--factory", "--host", "127.0.0.1", "--port", "8000"]
