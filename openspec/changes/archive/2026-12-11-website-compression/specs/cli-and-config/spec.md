# Spec Delta

## ADDED Requirements

### Requirement: Static Website Compression Server Knobs
`snowy serve` MUST wire 1:1 flags and `SNOWY_SERVER_*` environment variables for `--website-compression` (default `zstd,gzip`; accepts `off` or a non-empty deduplicated ordered subset of `zstd` and `gzip`) and `--website-compression-min-bytes` (default `1KiB`, non-negative byte size), rejecting invalid values at startup before binding the listener and registering shell completions for both flags.

#### Scenario: Website compression flags resolve with CLI > env > default precedence
- **WHEN** `snowy serve` starts with default flags, versus with `SNOWY_SERVER_WEBSITE_COMPRESSION=gzip` and `SNOWY_SERVER_WEBSITE_COMPRESSION_MIN_BYTES=4KiB`, versus overriding via `--website-compression=gzip,zstd` and `--website-compression-min-bytes=512`
- **THEN** defaults resolve to ordered encodings `[zstd, gzip]` and `1024` bytes, environment variables apply when flags are unset, explicit CLI flags override environment variables while preserving configured encoding order, and `--website-compression=off` disables website compression

#### Scenario: Invalid website compression flags fail fast before binding the listener
- **WHEN** `snowy serve` receives `--website-compression=br`, `--website-compression=zstd,zstd`, `--website-compression=off,gzip`, `--website-compression=""` (explicit empty value), or a negative/malformed `--website-compression-min-bytes` value
- **THEN** startup fails immediately with exit code `2` and a descriptive validation error before binding the HTTP listener
