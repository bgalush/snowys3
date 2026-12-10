# Design

## Context

See `proposal.md` for motivation and scope. All seven Phase 0 fixes operate inside existing boundaries (`internal/s3`, `actions`, `handlers/tokens`, `internal/cli`, `internal/audit`, `internal/storage/cas`, `routes`, `services`, `bootstrap`, `internal/server`) with zero breaking changes to wire formats, CLI commands, or the SQLite schema.

## Goals / Non-Goals

**Goals:**
- Close all seven pre-v1 security, authorization-ordering, information-disclosure, and fail-fast defects with targeted regression tests.
- Keep parallel test isolation intact (no global `slog.SetDefault` mutation inside library constructors called concurrently by parallel tests).
- Preserve crisp separation between unconfigured optional services (`nil` without error) and failed component constructors (fail-fast error return).

**Non-Goals:**
- Structural refactors planned for Phases 1–7 (storage backend decomposition, nested config structs, REST API pagination, OTel metrics/tracing overhaul, or bootstrap rate limiting).

## Decisions

1. **Unified `requestScheme()` helper in `internal/s3`:**
   - Add `(rc *requestContext) requestScheme() string` returning `rc.h.cfg.RequestScheme(rc.r)` when configured (falling back to `"https"` if `rc.r.TLS != nil`, else `"http"`).
   - Use `rc.requestScheme() == "https"` in `enforceSSECTransport()` (removing `BaseURL` inspection so `--public-url=https://...` never weakens plaintext transport enforcement) and use `rc.requestScheme()` in `resolveExternalBaseURL()` for virtual-hosted `Location` generation.
   - *Alternative considered:* Adding a separate `IsHTTPS` callback on `s3.Config`. Rejected because `s3.Config.RequestScheme` is already wired to `ProxyResolver.EffectiveScheme` in `internal/server/server.go`.

2. **Two-phase bootstrap token verification & shared 8-char password minimum:**
   - Extract `verifyActiveBootstrapToken(ctx, setupHash)` in `actions/bootstrap.go` and invoke it in `RedeemBootstrapToken` before `hashPasswordOutsideGate`, then re-verify inside `redeemBootstrapTx` under `writerGate` to prevent TOCTOU races.
   - Define `minPasswordLen = 8` in `actions/bootstrap.go` and enforce it in both `ensureDeclarativeAdmin` and `RedeemBootstrapToken`, plus mirror the check in `internal/cli/config.go` (`ResolveServeConfig`) alongside the existing username slug check so invalid CLI/env configs fail immediately at flag parsing.

3. **Pre-validation authorization on `/auth/tokens` (`handlers/tokens/tokens.go`):**
   - Implement `Authorize(*web.Request) error` on `StoreToken` (authorizing `models.CreateTokenForUser(currentUser.ID)` before body binding, and checking cross-user `f.User` in `Rules` before field validation, matching `handlers/keys.StoreKey`).
   - Implement `Authorize(*web.Request) error` on `UpdateToken` (blocking unauthenticated and non-admin/non-member roles like `auditor` immediately, checking `models.ManageToken(&tok)` when `{token}` matches a `token_id`, and checking cross-user `?user=` targeting before body validation).

4. **Scoped logger injection over global `slog.SetDefault` mutation:**
   - Inject `Logger *slog.Logger` into `actions.StartupBootstrapConfig` (falling back to `services.From(ctx).Logger`, then `slog.Default()`), use `svc.Logger` in `actions/buckets.go:194`, and check `rc.svc.Logger` in `internal/s3/bucket_handlers.go` before falling back to `slog.Default()`.
   - *Alternative considered:* Calling `slog.SetDefault(logger)` inside `bootstrap.New`. Rejected because `bootstrap.New` runs concurrently across `t.Parallel()` test suites; mutating process-global `slog.Default()` leaks loggers across parallel tests. Every subsystem already receives the scoped `logger` directly.

5. **Token redaction and CAS blob permissions:**
   - Extend `audit.RedactSecretString` with `redactPrefixToken(out, "snowy_tok_")` and `redactPrefixToken(out, "snowy_setup_")`, and add `"setup_token"` to `audit.IsSecretField`.
   - Tighten `blobFileMode` in `internal/storage/cas/backend.go` from `0o444` to `0o400` (owner read-only; still maps cleanly to Windows read-only attribute and existing `layout.RemoveReadOnly` unlink helper).

6. **Minimal static `GET /snowy` landing page:**
   - Replace dynamic version and `metrics.QueryIntegritySummary` rendering in `routes/web.go` with a static HTML constant containing only the SnowyS3 title, short description, and `/snowy/api/v1/openapi.json` link.

7. **Error-returning `services.New` / `services.NewWithOptions` and background worker error logging:**
   - Change `services.New` and `services.NewWithOptions` to return `(Services, error)` and propagate errors from `layout.Resolve`, `cas.New`, `filetree.New`, `backups.New`, `watch.New`, `sse.NewKeyRing`, `s3auth.NewSecretCodec`, and `webhook.NewSecretCodec` whenever a component is configured and fails to initialize (leaving genuinely unconfigured optional components such as empty `BackupDir` or disabled `WatchSpec` as `nil, nil`).
   - Because `go.laravel.com`'s `laravel.Options.Services` signature is `func(*config.Env, *laravel.App) any`, capture service construction errors in `bootstrap.buildOptions` via an optional `*error` sink (checked immediately after `laravel.New` in `bootstrap.New` with clean `app.Close()` teardown, and panicking loudly in test-only `Options()`/`OptionsForTesting()` rather than continuing with nil backends).
   - Extract `runBackgroundTask` in `internal/server/server.go` so `ServeListener` logs any non-`context.Canceled` error returned by `bootstrap.RunWorker` or `bootstrap.RunScheduler` while `bgCtx` is still active.

## Risks / Trade-offs

- **Existing tests expecting old buggy behavior** (`tests/integration/encryption_test.go` expecting `https://` `--public-url` to allow plaintext HTTP SSE-C; `tests/feature/scrubber_test.go` asserting corruption counts on `GET /snowy`; `internal/cli/cli_test.go` passing 6-char `"secret"` password; `internal/storage/cas/` asserting `0444`) → Update those assertions explicitly alongside new regression tests.
- **Unconfigured vs error distinction in `services.NewWithOptions`** → Unit-test both failure paths (e.g., unreadable/file-backed dir causing `cas.New`/`filetree.New`/`backups.New` errors) and unconfigured paths (empty `BackupDir`, disabled `WatchSpec`) directly in `services/services_test.go`.
