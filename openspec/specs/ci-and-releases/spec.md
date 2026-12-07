# CI and Releases Specification

## Purpose

Defines SnowyS3's public GitHub pull request workflow, Conventional Commit and `release-please` changelog automation, zero-PAT GoReleaser binary/package/GHCR publishing, and Hugo + Hextra documentation deployment on GitHub Pages.

## Requirements

### Requirement: Squash-Merged Conventional PRs and Synced Specs
`main` SHALL require pull requests with Conventional Commit titles (`feat:`, `fix:`, `perf:`, `docs:`, `chore:`, `test:`, `ci:`), linear squash-merge history, synced `openspec/specs/` updates in the same PR, and green CI gates (`go vet`, pinned `golangci-lint` matching root `mise.toml`, pinned `govulncheck`, `go test -race ./...`, `openspec validate --all --strict`, `CGO_ENABLED=0` build, and the `cas`-backed Tigris compatibility ratchet).

#### Scenario: Non-conventional PR title or unsynced spec fails PR validation
- **WHEN** a pull request has an unstructured title or introduces a malformed OpenSpec file
- **THEN** the GitHub Actions PR check fails and blocks squash-merging into `main`

#### Scenario: CI executes pinned linter and vulnerability scanner versions
- **WHEN** pull request CI runs `.github/workflows/ci.yml`
- **THEN** `golangci-lint` and `govulncheck` run at explicitly pinned versions rather than floating `latest` tags

### Requirement: Automated Release PRs and Changelogs via Release Please
Merges to `main` SHALL run Google `release-please` on `GITHUB_TOKEN` to maintain an automated Release PR computing the next SemVer version and updating `CHANGELOG.md`; merging that Release PR SHALL tag `vX.Y.Z` and trigger the downstream GoReleaser job within the same GitHub Actions workflow (`if: needs.release-please.outputs.release_created == 'true'`).

#### Scenario: Merging the Release Please PR publishes a full release without PATs
- **WHEN** a maintainer merges the standing `chore(main): release X.Y.Z` PR into `main`
- **THEN** `release-please` creates tag `vX.Y.Z` and the GitHub Release, and the downstream GoReleaser job in the same workflow builds and uploads all release artifacts using `GITHUB_TOKEN`

### Requirement: Zero-PAT Cross-Platform Archives and Linux Packages
On every release created by `release-please`, GoReleaser SHALL publish `CGO_ENABLED=0` `snowy` archives (`linux`, `darwin`, `windows` on `amd64`/`arm64`), SHA-256 `checksums.txt`, Sigstore Artifact Attestations covering archives, Linux packages, and `checksums.txt`, and `.deb`/`.rpm`/`.apk`/`archlinux` packages shipping `snowy.service` (with split-volume override docs), `/etc/snowy/snowy.env` (`0640`), and `snowy completion` files.

#### Scenario: Release attaches archives, Linux packages, and attestations
- **WHEN** `release-please` cuts a release
- **THEN** GoReleaser builds all target archives including `windows/arm64`, runs `packaging/generate-completions.sh` cleanly, sets `/etc/snowy/snowy.env` to mode `0640`, and attaches all archives, Linux packages, `checksums.txt`, and Sigstore attestations covering archives, packages, and `checksums.txt` using `GITHUB_TOKEN`

### Requirement: Multi-Architecture GHCR Container Images
On every release created by `release-please`, the release workflow SHALL publish attested multi-arch (`linux/amd64`, `linux/arm64`) OCI images with OpenContainers labels and Sigstore provenance over pushed image digest(s) to `ghcr.io/bgalush/snowys3` using `GITHUB_TOKEN`. Images MUST default via `CMD ["serve", "--data-dir", "/data"]` (not `ENV SNOWY_SERVER_DATA_DIR`) so `serve --dev` works without clearing env vars.

#### Scenario: Release publishes multi-arch image to GHCR
- **WHEN** a release completes the release pipeline
- **THEN** `ghcr.io/bgalush/snowys3` serves attested `linux/amd64` and `linux/arm64` manifests tagged with the release version, minor, major, and `latest`

#### Scenario: Container image dev override runs without clearing SNOWY_SERVER_DATA_DIR
- **WHEN** a user runs the published container image with default args versus `serve --dev`
- **THEN** default startup uses `/data` via `CMD`, and `docker run ... serve --dev` starts cleanly without passing `-e SNOWY_SERVER_DATA_DIR=`

### Requirement: Node-Free Hugo and Hextra Documentation on GitHub Pages
Public project documentation (`site/`, built with Hugo + Hextra and zero Node.js dependencies) SHALL deploy automatically via GitHub Actions to GitHub Pages and MUST NOT be `//go:embed`ded into `snowy`. Hugo tooling (`hugo-extended`) MUST live in `site/mise.toml` (keeping root `mise.toml` Go-only) so `go build ./cmd/snowy` and root `mise run check` require only the Go toolchain.

#### Scenario: Building snowy binary does not require Hugo installed
- **WHEN** a contributor runs `CGO_ENABLED=0 go build ./cmd/snowy` or `mise run check` on a machine without Hugo installed
- **THEN** compilation and repository checks succeed using only Go tools while `site/mise.toml` and GitHub Actions independently build `site/` and publish it to GitHub Pages
