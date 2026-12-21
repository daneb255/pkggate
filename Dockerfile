# Builder stage: compile and install dependencies
FROM python:3.15.3-slim AS builder

WORKDIR /build

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN python -m pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir --prefix=/opt/pkggate .


# Runtime stage: minimal final image
FROM python:3.15.3-slim

LABEL org.opencontainers.image.title="pkggate" \
      org.opencontainers.image.description="Self-hosted npm and PyPI package firewall" \
      org.opencontainers.image.source="https://github.com/daneb255/pkggate" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

COPY --from=builder /opt/pkggate /opt/pkggate
COPY config ./config

ENV PATH=/opt/pkggate/bin:$PATH \
    PYTHONPATH=/opt/pkggate/lib/python3.15/site-packages \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PKGGATE_HOST=0.0.0.0 \
    PKGGATE_PORT=8080 \
    PKGGATE_NPM_PUBLIC_BASE_URL=http://127.0.0.1:8080 \
    PKGGATE_POLICY_FILE=/app/config/policy.yaml \
    PKGGATE_AUDIT_LOG=/app/data/audit.log \
    PKGGATE_MIRROR_DB=/app/data/mirror.db

RUN python -c "import pkggate; print(f'pkggate {pkggate.__version__} import OK')"

RUN useradd -m -u 1000 pkggate \
    && mkdir -p /app/data \
    && chown -R pkggate:pkggate /app

USER pkggate

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=120s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/-/pkggate/health', timeout=3)"]

CMD ["pkggate"]
