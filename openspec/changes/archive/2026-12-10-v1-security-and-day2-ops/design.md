# Design

## Context

See `proposal.md` for motivation and breaking changes. SnowyS3 embeds `*laravel.App` inside a Cobra CLI (`internal/cli/`) and serves single-port HTTP/HTTPS traffic via a raw `http.Handler` boundary (`internal/server/server.go`). Phase 1 consolidated config into `internal/config` (`HTTPConfig`, `SecurityConfig`, etc.), Phase 3 locked Control-Plane REST v1 + OpenAPI 3.1 parity, and Phase 4 added `/snowy/readyz` drain/audit quorum checks and structured logging.

## Goals / Non-Goals

**Goals:**
- Make new buckets safe-by-default (`--default-block-public-access=true`) with clean opt-out (`--default-block-public-access=false` or per-bucket PAB deletion/update).
- Eliminate the `--secret-key` naming collision across server encryption and S3 credentials by renaming server master-key flags/env vars to `--master-key` / `--previous-master-keys` with symmetric `--*-file` flags everywhere.
- Enable zero-downtime TLS certificate rotation via `SIGHUP` without dropping active listeners or regressing to invalid certs.
- Emit HSTS only over native TLS (`r.TLS != nil`) with opt-out via `--hsts-max-age=0`.
- Rate-limit `/bootstrap` and the 4 expensive admin endpoints using `go.laravel.com/rate` with `429 Too Many Requests` + `Retry-After` and OpenAPI 3.1 parity.
- Bound graceful shutdown worker waits under `--shutdown-timeout` and expose `--shutdown-timeout` / `--shutdown-backup-timeout`.
- Provide a zero-dependency `snowy healthcheck` command and harden `Dockerfile.goreleaser`, `packaging/snowy.service`, and `packaging/snowy.env`.

**Non-Goals:**
- Reorganizing Cobra command groups or folding `snowy rotate-key` into `snowy encryption rotate --offline` (Phase 6).
- Requiring `--master-key` in production (optional homelab zero-config with `plain:` credentials stays supported).
- Emitting HSTS over plaintext HTTP behind reverse proxies (reverse proxies own their own TLS/HSTS policy).

## Decisions

### 1. Safe-by-Default Public Access Block
- **Decision:** Flip `DefaultBlockPublicAccess` default in `internal/cli/config.go` (`snowy serve` flag & `SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS` fallback) from `false` to `true`, while leaving `internal/config.SecurityConfig.DefaultBlockPublicAccess` zero-valued (`false`) for low-level storage unit tests and explicit opt-in harnesses unless overridden.
- **Rationale:** Every operator running `snowy serve` gets safe-by-default buckets automatically, while storage-layer tests that instantiate backends directly keep explicit control. Conformance scripts (`run_tigris.sh`, `run_ceph_s3tests.sh`) and CLI tests creating public/website buckets explicitly pass `--default-block-public-access=false` or remove PAB where public policies are exercised.

### 2. Symmetric Secret Flag Resolution (`--master-key` / `--*-file`)
- **Decision:** Reuse `resolveOptionalSecretFlag` (already used for `--audit-webhook-secret`/`-file` and `--audit-webhook-token`/`-file`) for `--master-key`/`--master-key-file`, `--previous-master-keys`/`--previous-master-keys-file`, and `--bootstrap-admin-password`/`--bootstrap-admin-password-file` on `serve`, plus `--master-key`/`--master-key-file` and `--previous-master-keys`/`--previous-master-keys-file` on `rotate-key`, and `--master-key`/`--master-key-file` on `audit hash`.
- **Precedence:** CLI flag (`--<flag>` or `--<flag>-file`, mutually exclusive) > `SNOWY_SERVER_<NAME>` > `SNOWY_SERVER_<NAME>_FILE` > empty.
- **Cleanup:** Remove dead `ServeConfig.UnimplementedOverrides` and its startup check in `internal/cli/cli.go`.

### 3. Atomic TLS Certificate Holder & SIGHUP Reload
- **Decision:** Encapsulate `certPath`, `keyPath`, and `atomic.Pointer[tls.Certificate]` inside a `tlsCertHolder` in `internal/server/tls.go`. `loadTLSConfig` validates and loads the initial pair at startup, stores it atomically, and configures `tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: holder.getCertificate}`.
- **Reload semantics:** `Server.ReloadTLS()` calls `tls.LoadX509KeyPair(certPath, keyPath)`. On error, it logs an `slog.Error` and leaves the existing `atomic.Pointer` untouched so TLS keeps serving the last valid cert. On `SIGHUP`, `snowy serve` invokes both `srv.ReopenAudit()` and `srv.ReloadTLS()` independently (joining errors so a failure in one never skips the other).

### 4. Native-TLS HSTS Header
- **Decision:** Add `HSTSMaxAge *int64` to `internal/config.HTTPConfig` and `--hsts-max-age` (`SNOWY_SERVER_HSTS_MAX_AGE`, default `31536000`, must be `>= 0`) to `snowy serve`. When `s.tlsConfig != nil` and effective max-age `> 0`, precompute `Strict-Transport-Security: max-age=<N>` once in `server.New` and set it at the top of `Server.dispatch` ONLY when `r.TLS != nil`.
- **Rationale:** Checking `s.tlsConfig != nil && r.TLS != nil` guarantees HSTS is never emitted over plain HTTP (even with `X-Forwarded-Proto: https`). Setting it in `dispatch` covers Control Plane, S3, Website, probes, and error responses uniformly.

### 5. Rate Limiting via `go.laravel.com/rate`
- **Decision:** Use `go.laravel.com/rate.Attempt` (matching `actions/auth.go`'s in-memory cache token bucket) so limit breaches return `*rate.TooManyAttemptsError`, which `go.laravel.com/web.Fail` automatically translates to HTTP `429 Too Many Requests` with `Retry-After` and `X-RateLimit-*` headers.
- **Limits chosen (per-minute token bucket bursts, never tripping normal workflows or test suites):**
  - `POST /snowy/api/v1/bootstrap`: `10/min` per client IP (`bootstrap:ip:<ip>`), checked at the start of `handlers/bootstrap.Store` before validation or token lookup (prevents setup-token brute force and DoS).
  - `POST /snowy/api/v1/encryption/rotate`: `10/min` per actor + `20/min` global, checked after admin authorization.
  - `POST /snowy/api/v1/backups`: `10/min` per actor + `20/min` global, checked after admin authorization.
  - `POST /snowy/api/v1/webhooks/{webhook}/test`: `20/min` per actor + `40/min` global, checked after admin authorization.
  - `POST /snowy/api/v1/buckets/{bucket}/scan`: `15/min` per actor + `30/min` global, checked after bucket-scan authorization (covers both `dry_run: true` and live workflow launches).
- **Authorization ordering:** Authenticated admin endpoints check auth/RBAC *before* consuming rate-limit tokens so unauthorized callers always receive `401`/`403` and cannot exhaust an admin's or global bucket.

### 6. Configurable & Bounded Shutdown Drain
- **Decision:** Expose `--shutdown-timeout` (`SNOWY_SERVER_SHUTDOWN_TIMEOUT`, default `10s`, positive duration) and `--shutdown-backup-timeout` (`SNOWY_SERVER_SHUTDOWN_BACKUP_TIMEOUT`, default `10s`, positive duration). In `ServeListener`, wrap `bgWG.Wait()` with a timer bounded by `ShutdownTimeout`, logging a structured warning if background workers do not exit within the budget instead of hanging indefinitely.

### 7. Built-In `snowy healthcheck` & Container/Systemd Hardening
- **Decision:** Add `snowy healthcheck` (`internal/cli/cmd_healthcheck.go`) as a pure HTTP probe client (never opening SQLite or accepting `--data-dir`).
  - Flags: `--url`, `--probe` (`readyz`|`healthz`, default `readyz`), `--timeout` (default `5s`), `--ca-cert` (`SNOWY_CA_CERT`), `--insecure` (`SNOWY_INSECURE`).
  - Zero-flag resolution when `--url` is omitted: derive host/port from `SNOWY_SERVER_LISTEN` (default `127.0.0.1:9000`; wildcard `""`/`0.0.0.0`/`*` → `127.0.0.1`, `::` → `::1`) and scheme from `SNOWY_SERVER_TLS_CERT` (`https` if set, else `http`), targeting `<scheme>://<hostport>/snowy/<probe>`. If `--url` is given with empty path or `/`, append `/snowy/<probe>`; otherwise probe `--url` directly.
  - Exit `0` only on HTTP `200`; exit non-zero otherwise.
- **Packaging:**
  - `Dockerfile.goreleaser`: add `VOLUME /data` and `HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/snowy", "healthcheck"]` (matching the binary location `/usr/local/bin/snowy`).
  - `packaging/snowy.service`: add `ExecReload=/bin/kill -HUP $MAINPID`, `LimitNOFILE=65536`, and `TimeoutStopSec=45s`.
  - `packaging/snowy.env`: document `SNOWY_SERVER_MASTER_KEY_FILE`, `SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE`, `SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS`, `SNOWY_SERVER_HSTS_MAX_AGE`, and `SNOWY_SERVER_SHUTDOWN_TIMEOUT`.

## Risks / Trade-offs

- [Existing tests or conformance suites expect newly created buckets to allow `PutBucketPolicy` without deleting PAB first] → Update affected tests and conformance runner scripts to explicitly pass `--default-block-public-access=false` or manage PAB explicitly, and add dedicated tests verifying the new `true` default.
- [Breaking flag/env rename `--secret-key` → `--master-key` could miss a doc or test reference] → Audit the entire repository via `rg` across Go code, testscripts, OpenAPI, specs, packaging, and Hugo docs.
- [Rate limits on admin endpoints could trip legitimate bursts in tests] → Keep limits realistic (`10–20/min` per actor, `20–40/min` global) and verify against the entire test suite plus dedicated rate-limit feature tests using `client.Travel(...)`.
