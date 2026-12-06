# GoReleaser Artifact, Env File Permissions, and Container DataDir Polish

## Observation

In `.goreleaser.yaml`, `windows/arm64` is currently ignored despite `openspec/specs/ci-and-releases/spec.md` listing `windows` on `amd64`/`arm64`, `/etc/snowy/snowy.env` defaults to `0644` permissions, and `.github/workflows/release.yml` attestations omit `dist/checksums.txt` and GHCR image digests. Additionally, `Dockerfile.goreleaser` pre-populates `ENV SNOWY_SERVER_DATA_DIR="/data"`, requiring `-e SNOWY_SERVER_DATA_DIR=` when running `snowy serve --dev` in containers.

## Context

- Address during packaging/release polish via explicit `0640` env file permissions, `checksums.txt`/GHCR attestation coverage, and aligning `windows/arm64` between `.goreleaser.yaml` and `ci-and-releases`.
