ARG RUNNER_VERSION=2.338.2
ARG MISE_VERSION=2026.12.2
ARG MISE_SHA256=dac16fb5eb713f043378f016d1c0b62119e19023e6a469e56504f0f10cb1bab5
ARG TIGRIS_SUITE_REF=1f5a825b1c0d91c74cdb7bd31d50b38f47deabd3
FROM ghcr.io/actions/actions-runner:${RUNNER_VERSION}

ARG MISE_VERSION
ARG TIGRIS_SUITE_REF
ARG MISE_SHA256

LABEL org.opencontainers.image.source="https://github.com/bgalush/snowys3"
LABEL org.opencontainers.image.description="GitHub Actions ARC runner image for snowys3 on alvo-gvisor"

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

USER root

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    curl \
    file \
    git \
    jq \
    xz-utils \
    zstd \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL -o /usr/local/bin/mise "https://github.com/jdx/mise/releases/download/v${MISE_VERSION}/mise-v${MISE_VERSION}-linux-x64" \
    && echo "${MISE_SHA256}  /usr/local/bin/mise" | sha256sum --check - \
    && chmod 0755 /usr/local/bin/mise

USER runner

ENV MISE_YES=1 \
    MISE_TRUSTED_CONFIG_PATHS="/home/runner/_work" \
    PATH="/home/runner/.local/share/mise/shims:/home/runner/.local/bin:${PATH}"

COPY --chown=runner:runner mise.toml /tmp/mise-root/mise.toml
COPY --chown=runner:runner site/mise.toml /tmp/mise-site/mise.toml
COPY --chown=runner:runner go.mod go.sum /tmp/gomod/

RUN mise trust /tmp/mise-root/mise.toml && mise trust /tmp/mise-site/mise.toml \
    && mise -C /tmp/mise-root install \
    && mise -C /tmp/mise-site install \
    && mapfile -t repo_tools < <( \
        mise -C /tmp/mise-root ls --local --json | jq -r 'to_entries[] | "\(.key)@\(.value[0].requested_version)"'; \
        mise -C /tmp/mise-site ls --local --json | jq -r 'to_entries[] | "\(.key)@\(.value[0].requested_version)"' \
    ) \
    && mise use -g "${repo_tools[@]}" node@24 python@3.12 \
    && mise reshim \
    && mise use -g go:golang.org/x/vuln/cmd/govulncheck@v1.10.0 npm:@fission-ai/openspec@2.3.0 \
    && mise reshim \
    && (cd /tmp/gomod && go mod download) \
    && mkdir -p /home/runner/.local/bin /home/runner/.local/share \
    && git init -q /tmp/tigris \
    && git -C /tmp/tigris remote add origin https://github.com/tigrisdata-community/s3-api-compat-tests.git \
    && git -C /tmp/tigris fetch --depth 1 origin "${TIGRIS_SUITE_REF}" \
    && git -C /tmp/tigris checkout -q FETCH_HEAD \
    && (cd /tmp/tigris && CGO_ENABLED=0 go build -ldflags="-s -w" -o /home/runner/.local/bin/tigris-s3-compat .) \
    && printf '%s\n' "${TIGRIS_SUITE_REF}" > /home/runner/.local/share/tigris-s3-compat.ref \
    && rm -rf /tmp/mise-root /tmp/mise-site /tmp/gomod /tmp/tigris /home/runner/.cache/mise /home/runner/.npm /home/runner/.cache/go-build

# Verify every pre-baked shim works outside /tmp/mise-* before pushing the image.
RUN cd /tmp \
    && go version \
    && golangci-lint version \
    && govulncheck -version \
    && openspec --version \
    && node --version \
    && python3 --version \
    && hugo version \
    && test -x /home/runner/.local/bin/tigris-s3-compat
