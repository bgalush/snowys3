# Proposal

## Why

Across the 11 specifications, over 20 `SNOWY_SERVER_*` configuration knobs, client `profiles.yaml` / TLS / session-token options, JSON/YAML CLI schemas, `snowy s3 mv` (`RenameObject`), and split-volume `snowy restore` flags are implied but unenumerated. Meanwhile, `.github/workflows/ci.yml` lacks the Tigris S3 compatibility ratchet and `packaging/generate-completions.sh` currently fails because `snowy completion` is unimplemented.

## What Changes

- Enumerate the complete `snowy serve` and `snowy restore` CLI flag, `SNOWY_SERVER_*` env var, `*_FILE` secret, and default value catalog (including split-volume flags, `MEMORY_MAX_BYTES`, `DISK_MIN_FREE_BYTES`, `MULTIPART_TTL`, scrubber, backup, proxy/TLS, and bootstrap flags).
- Specify `profiles.yaml` schema (`0700`/`0600`), `SNOWY_SESSION_TOKEN` / `AWS_SESSION_TOKEN`, client `--ca-cert` / `--insecure` flags, `snowy s3 mv`, canonical `table` columns and `snake_case` JSON/YAML schemas, confirmation prompt inventory, and `aws-sdk-go-v2` isolation.
- Specify the PR Tigris S3 compatibility ratchet configuration (explicitly overriding `--dev`'s `memory` default with `SNOWY_SERVER_DEFAULT_BUCKET_TYPE=cas`), committed Ceph `s3-tests` exclusions, and full `FuzzXxx` target coverage.

## Capabilities

### New Capabilities

### Modified Capabilities
- `cli-and-config`: Enumerate full server/restore config catalog, `profiles.yaml` schema, STS/TLS client flags, `snowy s3 mv`, canonical table/JSON/YAML schemas, and prompt inventory.
- `testing-and-quality`: Require `SNOWY_SERVER_DEFAULT_BUCKET_TYPE=cas` on PR Tigris ratchet, Ceph `s3-tests` exclusion manifest, `internal/cli` `testscript` boundary, and full fuzz target inventory.
- `ci-and-releases`: Align PR CI Tigris ratchet gate, `snowy completion` GoReleaser hook readiness, and split-volume systemd documentation.

## Impact

- `cmd/snowy/`, future `internal/cli/`, `tests/cli/`, `tests/integration/`, `.github/workflows/ci.yml`, `.github/workflows/fuzz.yml`, `packaging/`, `mise.toml`.
