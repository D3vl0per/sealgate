# syntax=docker/dockerfile:1
# Base images are pinned by digest. The tag stays in front of the digest so Dependabot can bump both.
FROM ghcr.io/astral-sh/uv:0.13.12@sha256:9a080616fc96583cc7014041433121eec66b0e00d255a25b4d9ba81397716fbb AS uv

FROM python:3.15-slim-bookworm@sha256:498829c717b1e59fc42f0e7865eafe4e04ca0f70a3769d4ae70ba218df54507c AS builder
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PROJECT_ENVIRONMENT=/app/.venv \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1
# py-tlsh has no wheel for every platform and builds from source
RUN apt-get update \
    && apt-get install -y --no-install-recommends g++ cmake make \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY pyproject.toml uv.lock build-constraints.txt LICENSE NOTICE ./
COPY licenses ./licenses
COPY packages ./packages
# uv.lock does not lock build-system requirements, so the two workspace wheels are built with
# the hash-pinned backend from build-constraints.txt. Third-party dependencies come from
# uv.lock (hash checked by uv sync), then the built wheels are added without dependencies.
RUN uv build --wheel --package sealgate -o /wheels \
        --build-constraints build-constraints.txt --require-hashes \
    && uv build --wheel --package sealgate-server -o /wheels \
        --build-constraints build-constraints.txt --require-hashes \
    && uv sync --frozen --no-dev --no-install-workspace --package sealgate-server \
    && uv pip install --python /app/.venv/bin/python --no-deps /wheels/*.whl \
    && /app/.venv/bin/python -m compileall -q /app/.venv

FROM python:3.15-slim-bookworm@sha256:498829c717b1e59fc42f0e7865eafe4e04ca0f70a3769d4ae70ba218df54507c AS prep
RUN apt-get update \
    && apt-get install -y --no-install-recommends util-linux fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt /var/log/apt /var/log/dpkg.log \
    && rm -rf /usr/local/lib/python3.12/site-packages/pip* \
              /usr/local/lib/python3.12/site-packages/setuptools* \
              /usr/local/lib/python3.12/site-packages/wheel* \
              /usr/local/lib/python3.12/test /usr/local/lib/python3.12/idlelib \
              /usr/local/lib/python3.12/lib2to3 /usr/local/lib/python3.12/ensurepip \
    && rm -f /usr/local/bin/pip* /usr/local/bin/idle* /usr/local/bin/2to3* /usr/local/bin/pydoc* \
    && mkdir -p /var/lib/sealgate/templates /etc/sealgate /run/secrets \
    && chown -R 10001:10001 /var/lib/sealgate
COPY --from=builder /app/.venv /app/.venv
RUN find /app/.venv -type d \( -name tests -o -name test \) -prune -exec rm -rf {} +
COPY deploy/container-config.yaml /etc/sealgate/config.yaml

# Flatten into one layer so the removals above shrink the image.
FROM scratch
ARG VERSION=unknown
ARG REVISION=unknown
ARG SOURCE=
LABEL org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="LicenseRef-MPL-2.0-with-Commons-Clause"
COPY --from=prep / /
LABEL org.opencontainers.image.source="${SOURCE}"
ENV PATH=/app/.venv/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
USER 10001:10001
VOLUME ["/var/lib/sealgate/templates"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["/app/.venv/bin/python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status == 200 else 1)"]
ENTRYPOINT ["/app/.venv/bin/sealgate-server"]
CMD ["--config", "/etc/sealgate/config.yaml"]
