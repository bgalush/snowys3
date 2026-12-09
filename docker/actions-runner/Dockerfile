ARG RUNNER_VERSION=2.338.2
FROM ghcr.io/actions/actions-runner:${RUNNER_VERSION}

LABEL org.opencontainers.image.source="https://github.com/bgalush/snowys3"
LABEL org.opencontainers.image.description="GitHub Actions ARC runner image for snowys3 on alvo-gvisor"

USER root

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    file \
    jq \
    xz-utils \
    zstd \
    && rm -rf /var/lib/apt/lists/*

USER runner
