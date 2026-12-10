# Spec Delta

## MODIFIED Requirements

### Requirement: Zero-PAT Cross-Platform Archives and Linux Packages
On every release created by `release-please`, GoReleaser SHALL publish `CGO_ENABLED=0` `snowy` archives (`linux`/`darwin`/`windows` on `amd64`/`arm64`), `checksums.txt`, Sigstore Artifact Attestations, and `.deb`/`.rpm`/`.apk`/`archlinux` packages shipping hardened `snowy.service` (`ExecReload`, `LimitNOFILE=65536`, `TimeoutStopSec=45s`), `/etc/snowy/snowy.env` (`0640`), and shell completions.

#### Scenario: Release attaches archives, Linux packages, and attestations
- **WHEN** `release-please` cuts a release
- **THEN** GoReleaser builds all target archives including `windows/arm64`, runs `packaging/generate-completions.sh` cleanly, sets `/etc/snowy/snowy.env` to mode `0640`, ships `snowy.service` hardened with `ExecReload`, `LimitNOFILE=65536`, and `TimeoutStopSec=45s`, and attaches all archives, Linux packages, `checksums.txt`, and Sigstore attestations covering archives, packages, and `checksums.txt` using `GITHUB_TOKEN`

### Requirement: Multi-Architecture GHCR Container Images
On every release created by `release-please`, the release workflow SHALL publish attested multi-arch (`linux/amd64`, `linux/arm64`) OCI images to `ghcr.io/bgalush/snowys3` using `GITHUB_TOKEN`. Images MUST declare `VOLUME /data`, configure `HEALTHCHECK` invoking `snowy healthcheck`, and default via `CMD ["serve", "--data-dir", "/data"]` so `serve --dev` runs without clearing env vars.

#### Scenario: Release publishes multi-arch image to GHCR
- **WHEN** a release completes the release pipeline
- **THEN** `ghcr.io/bgalush/snowys3` serves attested `linux/amd64` and `linux/arm64` manifests tagged with the release version, minor, major, and `latest` with `VOLUME /data` and built-in `snowy healthcheck`

#### Scenario: Container image dev override runs without clearing SNOWY_SERVER_DATA_DIR
- **WHEN** a user runs the published container image with default args versus `serve --dev`
- **THEN** default startup uses `/data` via `CMD`, and `docker run ... serve --dev` starts cleanly without passing `-e SNOWY_SERVER_DATA_DIR=`
