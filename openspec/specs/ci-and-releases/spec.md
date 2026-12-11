# CI and Releases Specification

## Purpose

Defines SnowyS3's public GitHub pull request workflow, Conventional Commit and `release-please` changelog automation, zero-PAT GoReleaser binary/package/GHCR publishing, and Hugo + Hextra documentation deployment on GitHub Pages.

## Requirements

### Requirement: Squash-Merged Conventional PRs and Synced Specs
`main` SHALL require pull requests with Conventional Commit titles (exempting trusted bots like `aikido-autofix[bot]`, `dependabot[bot]`, `renovate[bot]`), linear squash-merge history, synced `openspec/specs/`, and green CI gates (`lint-and-spec`, `test`, `s3-conformance`), fast-passing Go/conformance checks on PRs touching only non-Go files and non-`ci.yml` workflows while failing safe to full checks on Go/test/`ci.yml` changes, scope errors, and pushes to `main`.

#### Scenario: Non-conventional PR title or unsynced spec fails PR validation
- **WHEN** a human pull request has an unstructured title or introduces a malformed OpenSpec file
- **THEN** the GitHub Actions PR check fails and blocks squash-merging into `main`

#### Scenario: Trusted automation bot PRs and non-Go PRs pass with minimal gates
- **WHEN** `aikido-autofix[bot]` opens a workflow-only security fix PR titled `[Aikido] ...` or `release-please` updates `CHANGELOG.md` and `.release-please-manifest.json`
- **THEN** `Conventional PR Title` passes for the trusted bot author and `lint-and-spec`, `test`, and `s3-conformance` fast-pass cleanly without running Go compilation, race tests, or S3 conformance (while any Go, test, or `ci.yml` change or scope-detection failure still executes full gates)

#### Scenario: CI executes pinned linter and vulnerability scanner versions
- **WHEN** pull request CI runs `.github/workflows/ci.yml`
- **THEN** `golangci-lint` and `govulncheck` (matching root `mise.toml`) run at explicitly pinned versions, using pre-baked runner binaries when present and falling back cleanly when absent

#### Scenario: CI race-test job covers every Go package without blind spots
- **WHEN** a pull request adds a new Go package and triggers `.github/workflows/ci.yml`
- **THEN** the `test` job runs `go test -race ./...` so every unit, property, feature, integration, and CLI package is compiled and tested under the race detector without manual package lists

### Requirement: Label-Gated Full Release Verification
`main` SHALL require the `Release Gate` check (`.github/workflows/release-gate.yml`), which passes immediately on non-release PRs and blocks merging `release-please--branches--main` PRs without running heavy suites until labeled `run-release-tests`, at which point it executes full CI (lint, vet, vulncheck, OpenSpec, Go race tests, Tigris ratchet, Litestream E2E) and Ceph `s3-tests` (`cas` and `filetree`) in parallel and unlocks merge only when all suites succeed.

#### Scenario: Unlabeled release PR fails Release Gate fast without burning CI
- **WHEN** a `release-please--branches--main` pull request runs checks without the `run-release-tests` label
- **THEN** `.github/workflows/release-gate.yml` skips the heavy test suites and fails `Release Gate` immediately so the release PR cannot be merged while routine updates or OpenCode audits run

#### Scenario: Labeling a release PR runs full CI and Ceph s3-tests to unlock merge
- **WHEN** a maintainer adds the `run-release-tests` label to a `release-please--branches--main` pull request
- **THEN** `.github/workflows/release-gate.yml` runs full `.github/workflows/ci.yml` and `.github/workflows/s3-tests.yml` (`cas` and `filetree`) in parallel and passes `Release Gate` only when every suite succeeds (re-locking immediately if the label is removed)

#### Scenario: Non-release PRs pass Release Gate immediately
- **WHEN** a non-release pull request opens, updates, or changes labels
- **THEN** `.github/workflows/release-gate.yml` skips all heavy suites and passes `Release Gate` immediately without triggering or masking `.github/workflows/ci.yml` checks

### Requirement: Dual-Model OpenCode PR Review and Pre-Release Audits
Pull request review automation (`.github/workflows/opencode-review.yml`) SHALL enforce headless read-only permissions (`external_directory: deny` and file edits denied), isolate job-level concurrency per event type, configure a bot git identity on clean runners, and route reviews using `opencode-go/muse-ember-1.1-free` for standard PRs and `opencode-go/glm-5.3` for `deep-review`, `/oc-deep`, and `release-please--branches--main` audits.

#### Scenario: Feature PR auto-reviews with fast model unless escalated
- **WHEN** a contributor opens or marks ready a non-draft feature PR without the `deep-review` label
- **THEN** OpenCode reviews it once with `opencode-go/muse-ember-1.1-free`, does not re-run automatically on subsequent `synchronize` pushes, and runs `opencode-go/glm-5.3` when labeled `deep-review` or invoked via `/oc-deep`

#### Scenario: Release Please PR triggers holistic pre-release audit on updates
- **WHEN** `github-actions[bot]` or a maintainer opens or updates `release-please--branches--main`
- **THEN** OpenCode checks out full git history and tags (`fetch-depth: 0`) and audits the cumulative commit and diff delta since the previous `v*` tag using `opencode-go/glm-5.3`

#### Scenario: Maintainer comment triggers select the matching review model
- **WHEN** an `OWNER`, `MEMBER`, or `COLLABORATOR` comments `/oc`, `/opencode`, or `/oc-deep` on a pull request
- **THEN** `/oc-deep` (and `/oc` or `/opencode` on release or `deep-review`-labeled PRs) runs `opencode-go/glm-5.3`, while `/oc` or `/opencode` on standard PRs runs `opencode-go/muse-ember-1.1-free`, executing in read-only mode without failing on missing git author identity under `contents: read`

#### Scenario: Pushing to a feature PR does not cancel an in-flight review
- **WHEN** a contributor pushes new commits (`pull_request: synchronize`) to a regular feature PR while an `issue_comment` (`/oc`) or `pull_request` review is already running
- **THEN** the skipped `synchronize` run does not cancel the in-flight review job

### Requirement: Mise-Managed Custom ARC Runner Image
The custom ARC runner image (`docker/actions-runner/Dockerfile`, rebuilt by `.github/workflows/runner-image.yml` on `main` changes to runner files, `mise.toml`, `go.mod`/`go.sum`, or `tests/conformance/snowy_conformance/suites/tigris.py`) SHALL install `mise`, pre-bake all repo-pinned tools from root `mise.toml`, pre-download `GOMODCACHE`, and pre-build the pinned `tigris-s3-compat` binary.

#### Scenario: Runner image stays synchronized with repository mise manifests and dependencies
- **WHEN** `mise.toml`, `go.mod`, `go.sum`, or `tests/conformance/snowy_conformance/suites/tigris.py` is updated on `main`
- **THEN** `.github/workflows/runner-image.yml` rebuilds and pushes `ghcr.io/bgalush/snowys3-runner` with the updated repo-pinned tool versions, pre-baked `GOMODCACHE`, and pinned `tigris-s3-compat` binary verified before push

### Requirement: Automated Release PRs and Changelogs via Release Please
Merges to `main` SHALL run Google `release-please` on `GITHUB_TOKEN` to maintain an automated Release PR computing the next SemVer version and updating `CHANGELOG.md`; merging that Release PR SHALL tag `vX.Y.Z` and trigger the downstream GoReleaser job within the same GitHub Actions workflow (`if: needs.release-please.outputs.release_created == 'true'`).

#### Scenario: Merging the Release Please PR publishes a full release without PATs
- **WHEN** a maintainer merges the standing `chore(main): release X.Y.Z` PR into `main`
- **THEN** `release-please` creates tag `vX.Y.Z` and the GitHub Release, and the downstream GoReleaser job in the same workflow builds and uploads all release artifacts using `GITHUB_TOKEN`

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

### Requirement: Node-Free Hugo and Hextra Documentation on GitHub Pages
Public project documentation (`site/`, built with Hugo + Hextra and zero Node.js dependencies) SHALL deploy automatically via GitHub Actions to GitHub Pages and MUST NOT be `//go:embed`ded into `snowy`. Hugo tooling (`hugo-extended`) SHALL be pinned in root `mise.toml` alongside the repo's other developer tools while `go build ./cmd/snowy` remains independent of Hugo and Node.js.

#### Scenario: Building snowy binary does not require Hugo or Node.js installed
- **WHEN** a contributor runs `CGO_ENABLED=0 go build ./cmd/snowy` on a machine with only the Go toolchain installed
- **THEN** compilation succeeds without Hugo or Node.js while root `mise.toml` and GitHub Actions independently build `site/` and publish it to GitHub Pages
