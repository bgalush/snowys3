# Proposal

## Why

Before locking SnowyS3's v1.0.0 contract, out-of-the-box security defaults and Day-2 operational lifecycle controls need hardening. Newly created buckets currently leave Public Access Block unset, server encryption master-key flags collide conceptually with S3 `--secret-key` and lack symmetric `--*-file` flags, native TLS certificates cannot hot-reload on `SIGHUP` or emit HSTS, `/bootstrap` and expensive admin operations lack rate limiting, background worker shutdown wait is unbounded, and distroless containers lack a built-in healthcheck binary and volume declaration.

## What Changes

- **BREAKING** Flip `--default-block-public-access` (`SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS`) default from `false` to `true` so newly created buckets persist all four Public Access Block flags as `true` by default (opt-out per bucket or via `--default-block-public-access=false`).
- **BREAKING** Rename server master-key flags and environment variables across `serve`, `rotate-key`, and `audit hash`:
  - `--secret-key` / `SNOWY_SERVER_SECRET_KEY` (+ `_FILE`) → `--master-key` / `SNOWY_SERVER_MASTER_KEY` (+ `--master-key-file` / `SNOWY_SERVER_MASTER_KEY_FILE`)
  - `--previous-secret-keys` / `SNOWY_SERVER_PREVIOUS_SECRET_KEYS` (+ `_FILE`) → `--previous-master-keys` / `SNOWY_SERVER_PREVIOUS_MASTER_KEYS` (+ `--previous-master-keys-file` / `SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE`)
  - Add symmetric `--bootstrap-admin-password-file` on `serve` (matching `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE`).
  - Keep `--master-key` optional in production (homelab zero-config ease with legacy `plain:` fallback remains supported).
  - Remove dead `UnimplementedOverrides` from `internal/cli/config.go` and `internal/cli/cli.go`.
- Add atomic `SIGHUP` TLS certificate hot-reload (`tls.Config.GetCertificate` + `Server.ReloadTLS()`) alongside audit sink reopen, retaining the previously loaded valid certificate if reload fails.
- Emit `Strict-Transport-Security` (HSTS) when serving native TLS, configurable via `--hsts-max-age` (`SNOWY_SERVER_HSTS_MAX_AGE`, default `31536000` seconds, `0` to disable; never emitted over plain HTTP).
- Add `go.laravel.com/rate` rate limiting (`429 Too Many Requests` + `Retry-After`) on `POST /snowy/api/v1/bootstrap` (by client IP) and expensive admin endpoints (`POST /snowy/api/v1/encryption/rotate`, `POST /snowy/api/v1/backups`, `POST /snowy/api/v1/webhooks/{webhook}/test`, `POST /snowy/api/v1/buckets/{bucket}/scan`), documenting `429` in `internal/openapi/openapi.json`.
- Expose `--shutdown-timeout` (`SNOWY_SERVER_SHUTDOWN_TIMEOUT`, default `10s`) and `--shutdown-backup-timeout` (`SNOWY_SERVER_SHUTDOWN_BACKUP_TIMEOUT`, default `10s`) and bound background worker drain (`bgWG.Wait()`) under the shutdown timeout budget.
- Add built-in `snowy healthcheck` subcommand (`--url`, `--probe readyz|healthz`, `--timeout`, `--ca-cert`, `--insecure`, respecting `SNOWY_SERVER_LISTEN` and `SNOWY_SERVER_TLS_CERT` for zero-flag distroless probing), wire `VOLUME /data` and `HEALTHCHECK` in `Dockerfile.goreleaser`, and harden `packaging/snowy.service` (`ExecReload`, `LimitNOFILE=65536`, `TimeoutStopSec=45s`) and `packaging/snowy.env`.

## Capabilities

### New Capabilities

### Modified Capabilities
- `cli-and-config`: Default `--default-block-public-access=true`, rename `--master-key`/`--previous-master-keys` (+ `--*-file` flags & `--bootstrap-admin-password-file`), add `--hsts-max-age`, `--shutdown-timeout`, `--shutdown-backup-timeout`, `SIGHUP` TLS reload, and `snowy healthcheck` subcommand.
- `control-plane-and-observability`: Add `SIGHUP` TLS certificate hot-reload, native-TLS HSTS header, bounded shutdown worker drain, rate limiting (`429` + `Retry-After`) on expensive admin endpoints with OpenAPI 3.1 parity, and update `--master-key` references.
- `auth-principals-and-rbac`: Rate-limit `POST /snowy/api/v1/bootstrap` by client IP (`429` + `Retry-After`) to prevent setup-token brute-force / DoS.
- `auth-s3-credentials`: Update persistent master-key flag references from `--secret-key` / `--previous-secret-keys` to `--master-key` / `--previous-master-keys`.
- `s3-protocol`: Update persistent master-key flag reference for `SSE-S3` from `--secret-key` to `--master-key`.
- `storage-buckets`: Reflect `DefaultBlockPublicAccess` defaulting to `true` on `snowy serve` while preserving storage-layer default & opt-out semantics.
- `storage-cas`: Update key-rotation flag references from `--secret-key`/`--previous-secret-keys` to `--master-key`/`--previous-master-keys`.
- `storage-quotas-and-integrity`: Update scrubber SSE-S3 master-key flag references from `--secret-key`/`--previous-secret-keys` to `--master-key`/`--previous-master-keys`.
- `ci-and-releases`: Document `VOLUME /data`, built-in `HEALTHCHECK` (`snowy healthcheck`) in GHCR container images, and hardened `snowy.service` (`ExecReload`, `LimitNOFILE`, `TimeoutStopSec`).

## Impact

- `internal/cli/` (`config.go`, `cli.go`, `cmd_rotate_key.go`, `cmd_audit.go`, `cmd_healthcheck.go`, `sighup_unix.go`, `sighup_other.go`, tests)
- `internal/config/config.go` (`HTTPConfig.HSTSMaxAge`)
- `internal/server/` (`server.go`, TLS reload, HSTS, bounded `bgWG.Wait()`, tests)
- `actions/`, `handlers/` (`bootstrap`, `encryption`, `backups`, `webhooks`, `scan`, `bucket_encryption`), `internal/openapi/openapi.json`
- `Dockerfile.goreleaser`, `packaging/snowy.service`, `packaging/snowy.env`
- `tests/feature/`, `tests/integration/`, `tests/cli/`, `tests/conformance/`
- `site/content/docs/`, `README.md`, `openspec/specs/`
