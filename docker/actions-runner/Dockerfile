ARG RUNNER_VERSION=2.338.2
FROM ghcr.io/actions/actions-runner:${RUNNER_VERSION}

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
    && curl -fsSL https://mise.run | MISE_INSTALL_PATH=/usr/local/bin/mise sh \
    && chmod 0755 /usr/local/bin/mise

USER runner

ENV MISE_YES=1 \
    MISE_TRUSTED_CONFIG_PATHS="/home/runner/_work" \
    PATH="/home/runner/.local/share/mise/shims:/home/runner/.local/bin:${PATH}"

COPY --chown=runner:runner mise.toml /tmp/mise-root/mise.toml
COPY --chown=runner:runner site/mise.toml /tmp/mise-site/mise.toml

RUN mise trust /tmp/mise-root/mise.toml /tmp/mise-site/mise.toml \
    && mise -C /tmp/mise-root install \
    && mise -C /tmp/mise-site install \
    && mapfile -t repo_tools < <( \
        mise -C /tmp/mise-root ls --local --json | jq -r 'to_entries[] | "\(.key)@\(.value[0].requested_version)"'; \
        mise -C /tmp/mise-site ls --local --json | jq -r 'to_entries[] | "\(.key)@\(.value[0].requested_version)"' \
    ) \
    && mise use -g "${repo_tools[@]}" node@24 python@3.12 \
    && mise reshim \
    && mise use -g go:golang.org/x/vuln/cmd/govulncheck@v1.10.0 npm:@fission-ai/openspec \
    && mise reshim \
    && rm -rf /tmp/mise-root /tmp/mise-site /home/runner/.cache/mise /home/runner/.npm /home/runner/go/pkg/mod /home/runner/.cache/go-build

# Verify every pre-baked shim works outside /tmp/mise-* before pushing the image.
RUN cd /tmp \
    && go version \
    && golangci-lint version \
    && govulncheck -version \
    && openspec --version \
    && node --version \
    && python3 --version \
    && hugo version
