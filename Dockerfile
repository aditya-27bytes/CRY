FROM python:3.11-slim

LABEL org.opencontainers.image.title="CRY Security Scanner" \
      org.opencontainers.image.description="Open-source security testing platform for indie developers and small teams" \
      org.opencontainers.image.version="0.4.1"

WORKDIR /workspace

# Install git (required for cloning and scanning remote git repositories)
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy and install CRY as a global CLI executable
COPY . /src
RUN pip install --no-cache-dir /src

ENTRYPOINT ["cry"]
CMD ["--help"]
