# syntax=docker/dockerfile:1

# Python 3.12-slim multi-arch manifest index (linux/amd64, linux/arm64).
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

RUN python -m venv /opt/venv

COPY requirements.lock requirements-build.lock ./
RUN /opt/venv/bin/pip install --no-cache-dir --require-hashes -r requirements.lock \
    && python -m venv /tmp/build-venv \
    && /tmp/build-venv/bin/pip install --no-cache-dir --require-hashes -r requirements-build.lock

COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src/ ./src/
RUN /tmp/build-venv/bin/pip wheel --no-cache-dir --no-build-isolation --no-deps --wheel-dir /tmp/wheels . \
    && /opt/venv/bin/pip install --no-cache-dir --no-deps /tmp/wheels/community_watcher-*.whl


FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

LABEL org.opencontainers.image.title="community-watcher" \
      org.opencontainers.image.description="Self-hosted Discord security watcher with minimum permissions" \
      org.opencontainers.image.source="https://github.com/ReDzinDev/community-watcher" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    PATH="/opt/venv/bin:$PATH"

RUN groupadd --gid 10001 --system watcher \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin watcher \
    && mkdir -p /app /data \
    && chown 10001:10001 /data \
    && chmod 0700 /data

COPY --from=builder --chown=root:root /opt/venv /opt/venv
COPY --chown=root:root config.example.yaml /app/config.example.yaml

WORKDIR /app
# Mount /data at runtime (Docker Compose named volume or Railway Volume).
USER 10001:10001

ENTRYPOINT ["community-watcher"]
CMD ["run"]
