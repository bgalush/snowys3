# Proposal

## Why

The SnowyS3 pre-v1 codebase audit (`v0.8.0` → `v1.0.0`) uncovered seven concrete security, authorization-ordering, information-disclosure, and fail-fast correctness bugs that must be resolved before any structural refactors begin:

1. **SSE-C HTTPS enforcement bypass:** `enforceSSECTransport` checks `strings.HasPrefix(BaseURL(r), "https://")`. When `--public-url=https://...` is configured, `EffectiveBaseURL` always returns `--public-url` regardless of `r.TLS` or trusted `X-Forwarded-Proto`, allowing plaintext HTTP `SSE-C` requests in production.
2. **Virtual-hosted `Location` scheme behind TLS proxy:** `resolveExternalBaseURL` inspects raw `r.TLS != nil` rather than `RequestScheme(r)`, causing virtual-hosted `CompleteMultipartUpload` and browser `POST` responses behind TLS-terminating reverse proxies to emit `http://` `Location` URLs.
3. **`/bootstrap` CPU DoS & weak declarative password:** `RedeemBootstrapToken` runs bcrypt before validating `setup_token`, allowing unauthenticated callers to burn CPU with arbitrary tokens; `ensureDeclarativeAdmin` omits the 8-character password minimum enforced during setup-token redemption.
4. **Auth-after-validation on `/auth/tokens`:** `StoreToken` and `UpdateToken` omit `Authorize()` hooks on the request form structs, returning `422 Unprocessable Entity` before `403 Forbidden` to unprivileged callers (`auditor` or cross-user `member`).
5. **Unscoped `slog`, secret redaction & CAS blob permissions:** `actions/bootstrap.go` and `actions/buckets.go` invoke bare `slog.*Context` bypassing the configured scoped logger's level/format/redaction; `audit.RedactSecretString` omits bare `snowy_tok_` and `snowy_setup_` token prefixes; CAS blobs are written with `0444` instead of owner-only read-only `0400`.
6. **Unauthenticated `GET /snowy` information disclosure:** `GET /snowy` discloses the server version string and runs unauthenticated SQLite integrity queries to render exact corrupted object/blob counts.
7. **Silent init error swallowing & discarded worker errors:** `services.NewWithOptions` silently discards errors from `layout.Resolve`, `cas.New`, `filetree.New`, `backups.New`, and `watch.New`; `Server.ServeListener` discards non-canceled errors returned by `bootstrap.RunWorker` and `bootstrap.RunScheduler`.

## What Changes

- Enforce production `SSE-C` HTTPS transport strictly via `RequestScheme(r) == "https"` (`r.TLS != nil` or unambiguous trusted `X-Forwarded-Proto: https`) rather than `--public-url`.
- Resolve virtual-hosted S3 `Location` schemes via `RequestScheme(r)` so trusted TLS proxies yield `https://` URLs.
- Validate `setup_token` in constant time before hashing passwords in `RedeemBootstrapToken` (re-verifying atomically inside the write transaction), and enforce the 8-character minimum password length on declarative bootstrap (`ensureDeclarativeAdmin` and CLI serve config validation).
- Implement `Authorize()` (and target-user pre-validation authorization) on `handlers/tokens` `StoreToken` and `UpdateToken` so unauthorized callers receive `403 Forbidden` before `422 Unprocessable Entity`.
- Route all action/handler diagnostic logs through the configured scoped `*slog.Logger`, extend `audit.RedactSecretString` and `audit.IsSecretField` to redact bare `snowy_tok_` / `snowy_setup_` tokens and `setup_token` fields, and tighten CAS blob file permissions from `0444` to `0400`.
- Strip version disclosure and SQLite integrity/corruption counts from unauthenticated `GET /snowy`, keeping it as a minimal static HTML landing page with a link to `/snowy/api/v1/openapi.json`.
- Make `services.New` / `services.NewWithOptions` return `(Services, error)` and propagate component constructor errors cleanly (while preserving optional/unconfigured nil components), and log non-context-canceled errors from `bootstrap.RunWorker` and `bootstrap.RunScheduler` in `internal/server/server.go`.

## Capabilities

### New Capabilities

### Modified Capabilities
- `s3-protocol`: Require actual HTTPS transport (`RequestScheme(r) == "https"`) for production `SSE-C` regardless of `--public-url`, and resolve virtual-hosted `Location` schemes via `RequestScheme(r)`.
- `auth-principals-and-rbac`: Validate bootstrap `setup_token` before bcrypt hashing, enforce the 8-character minimum password length for declarative admin bootstrap, and enforce authorization before validation on `/snowy/api/v1/auth/tokens*`.
- `control-plane-and-observability`: Strip version and integrity/corruption counts from unauthenticated `GET /snowy`, redact bare `snowy_tok_` and `snowy_setup_` prefixes in log/audit scrubbing, eliminate unscoped `slog` bypasses, and log unexpected background worker/scheduler errors.
- `storage-cas`: Tighten immutable CAS blob file permissions on disk from `0444` to `0400`.
- `storage-buckets`: Update the canonical on-disk layout spec for `cas/blobs/{aa}/{sha256}` permissions from `0444` to `0400`.

## Impact

- Affected packages: `internal/s3`, `actions`, `handlers/tokens`, `internal/cli`, `internal/audit`, `internal/storage/cas`, `routes`, `services`, `bootstrap`, `internal/server`.
- Affected tests: `tests/integration/encryption_test.go`, `internal/s3/`, `tests/feature/bootstrap_test.go`, `tests/feature/tokens_test.go`, `tests/feature/scrubber_test.go`, `tests/feature/status_test.go`, `internal/audit/redact_test.go`, `internal/storage/cas/`, `internal/cli/cli_test.go`, `services/`, `internal/server/server_test.go`.
- Zero breaking changes to public APIs, CLI commands, or SQLite schema.
