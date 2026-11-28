# TODO: Pin python:3.11-slim to an immutable manifest digest before production builds.
# Look up the current multi-arch digest via:
#   docker buildx imagetools inspect python:3.11-slim
# (or `docker manifest inspect python:3.11-slim`), then set:
#   FROM python:3.11-slim@sha256:<digest>
FROM python:3.11-slim

LABEL org.opencontainers.image.title="CRY Security Scanner" \
      org.opencontainers.image.description="Open-source security testing platform for indie developers and small teams" \
      org.opencontainers.image.version="0.5.2"

WORKDIR /src

# Install git (required for scanning remote git repositories) and TLS certificates
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy only packaging metadata and CRY source, then install globally and clean /src
COPY pyproject.toml README.md LICENSE /src/
COPY cry /src/cry/
RUN pip install --no-cache-dir /src && rm -rf /src

# Create dedicated non-root user and prepare default workspace mount point
RUN groupadd --gid 10001 cry \
    && useradd --uid 10001 --gid cry --create-home --shell /usr/sbin/nologin cry \
    && mkdir -p /workspace \
    && chown cry:cry /workspace

WORKDIR /workspace
USER cry

ENTRYPOINT ["cry"]
CMD ["--help"]
