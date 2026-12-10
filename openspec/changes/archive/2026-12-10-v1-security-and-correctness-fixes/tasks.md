# Tasks

## 1. S3 Transport & Proxy Scheme Fixes

- [x] 1.1 Fix production `SSE-C` HTTPS enforcement in `internal/s3/encryption_handlers.go` to check `RequestScheme(r) == "https"` (falling back to `r.TLS != nil`) instead of `BaseURL(r)` so `--public-url=https://...` never allows plaintext HTTP `SSE-C`, and update/add regression tests in `internal/s3/` and `tests/integration/encryption_test.go` (`go test -race ./internal/s3/... ./tests/integration/... -run 'Encryption|SSEC'`).
- [x] 1.2 Fix virtual-hosted `Location` scheme resolution in `internal/s3/handler.go` (`resolveExternalBaseURL`) to use `requestScheme()` instead of raw `r.TLS != nil`, and add regression tests for virtual-hosted `CompleteMultipartUpload` and `POST` uploads behind trusted vs. untrusted TLS proxies (`go test -race ./internal/s3/...`).

## 2. Bootstrap & Control-Plane Auth Hardening

- [x] 2.1 Validate `setup_token` in constant time before running bcrypt in `actions.RedeemBootstrapToken` (re-verifying atomically inside `redeemBootstrapTx`), enforce the 8-character minimum password length in `ensureDeclarativeAdmin` and `internal/cli/config.go`, and add/update regression tests in `tests/feature/bootstrap_test.go` and `internal/cli/cli_test.go` (`go test -race ./tests/feature/... -run Bootstrap && go test -race ./internal/cli/...`).
- [x] 2.2 Implement `Authorize()` (and pre-validation target-user authorization) on `StoreToken` and `UpdateToken` in `handlers/tokens/tokens.go` so unprivileged callers receive `403` before `422`, and add feature tests in `tests/feature/tokens_test.go` (`go test -race ./tests/feature/... -run Token`).

## 3. Logging, Secret Redaction, Permissions & Landing Page

- [x] 3.1 Eliminate unscoped `slog` calls in `actions/bootstrap.go`, `actions/buckets.go`, and `internal/s3/bucket_handlers.go` by using the configured scoped `*slog.Logger`, and add a regression test verifying bootstrap log routing respects the configured logger (`go test -race ./actions/... ./tests/feature/...`).
- [x] 3.2 Add bare `snowy_tok_` and `snowy_setup_` prefix redaction to `internal/audit/redact.go` (plus `setup_token` in `IsSecretField`) and add unit tests in `internal/audit/redact_test.go` (`go test -race ./internal/audit/...`).
- [x] 3.3 Tighten CAS blob file permissions from `0o444` to `0o400` in `internal/storage/cas/backend.go` and update CAS unit/property tests (`go test -race ./internal/storage/cas/...`).
- [x] 3.4 Strip version disclosure and SQLite integrity/corruption counts from unauthenticated `GET /snowy` in `routes/web.go` (keeping minimal landing page + OpenAPI link only) and update `tests/feature/status_test.go` and `tests/feature/scrubber_test.go` (`go test -race ./tests/feature/... -run 'LandingPage|Status|Scrubber|OpenAPI'`).

## 4. Fail-Fast Initialization & Worker Error Visibility

- [x] 4.1 Change `services.New` and `services.NewWithOptions` in `services/services.go` to return `(Services, error)` propagating constructor errors from `layout.Resolve`, `cas.New`, `filetree.New`, `backups.New`, `watch.New`, and encryption codecs (keeping unconfigured optional components `nil`), wire error propagation in `bootstrap/app.go`, and add unit tests in `services/services_test.go` (`go test -race ./services/... ./bootstrap/...`).
- [x] 4.2 Log non-context-canceled errors returned by `bootstrap.RunWorker` and `bootstrap.RunScheduler` in `internal/server/server.go` via `runBackgroundTask` and add unit tests in `internal/server/server_test.go` (`go test -race ./internal/server/...`).

## 5. Full Verification

- [x] 5.1 Run `mise run check` (`fmt:check`, `go vet`, `golangci-lint`, `openspec validate --all --strict`, `go test -race ./...`, `build`) and confirm 100% pass.

## Workflow follow-up

- Archive `v1-security-and-correctness-fixes` into `openspec/changes/archive/` with canonical `openspec/specs/` synced, then re-run `mise run spec:validate` and `mise run test`.
- Commit, push `fix/v1-phase0-security-correctness`, and open a non-draft PR targeting `project_retrospective_v1`.
