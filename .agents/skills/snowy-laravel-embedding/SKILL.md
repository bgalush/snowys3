---
name: snowy-laravel-embedding
description: SnowyS3-specific invariants and go.laravel.com (v0.2.0) gotchas for embedding *laravel.App inside the Cobra CLI and single-port S3 HTTP server. Load whenever modifying cmd/snowy/, internal/cli/, bootstrap/, internal/server/, tests/tests.go, models, jobs, workflows, or database access.
---

# Embedding Laravel for Go in SnowyS3

SnowyS3 embeds `*laravel.App` inside a Vault-style dual-mode Cobra binary rather than running a standalone `laravel.Run()` web app. Preserve these invariants whenever touching server startup, config, routing, or database code:

## 1. Cobra Owns `main()`, Never `laravel.Run()`

- `laravel.Run()` hijacks `os.Args`, mutates `slog.Default()`, and exports `.env` into process globals (`command.go`).
- Keep `cmd/snowy/main.go` as a thin `os.Exit(cli.Execute(...))` wrapper over `internal/cli/` so `tests/cli/` (`testscript`) can invoke commands under `-race`.
- Only `snowy serve` and `snowy restore` touch `--data-dir` (or split-volume `--db-dir`/`--cas-dir`/`--buckets-dir`/`--backup-dir`) or SQLite. Stateless remote CLI commands must never construct `*laravel.App`.

## 2. Config Isolation Requires BOTH `Config` and `Env: config.NewEnv(nil)`

- Passing `Options.Config` alone is **not** enough: in `go.laravel.com` (`laravel.go` `prepare()`), leaving `Options.Env == nil` when `Services`, `Middleware`, or `Configure` is set causes a silent fallback to `config.ReadEnv(root)`.
- Always pass `Env: config.NewEnv(nil)` alongside `Config` in `bootstrap/app.go`.
- **Test harness (`tests/tests.go`):** Because `bootstrap.Options()` sets `Env: config.NewEnv(nil)`, `laraveltest.New` skips its internal `testEnv()` `.env` reader—so `tests/tests.go` must explicitly pass `"APP_KEY": crypt.GenerateKey(crypt.AES256CBC)` (needed by `Routes.Web` cookie middleware) and `"DATABASE_URL"` via `laraveltest.Env(...)`.

## 3. Explicit Queue, Workflow, and Cache Stores

- When `Env` has no `DATABASE_URL`, `config.Default()` sets `Queue.Default = "sync"`. Always explicitly set `lcfg.Queue.Default = "database"`, `lcfg.Workflow.Store = "database"`, and `lcfg.Cache.Store = "memory"` (so in-process worker pause/restart checks hit RAM rather than polling SQLite) in `bootstrap.New`.

## 4. Configure `middleware.TrustHosts` and `m.Proxies` Explicitly

- Laravel Go installs `middleware.TrustHosts{}` globally and returns `400 Bad Request` (`The host '...' isn't trusted.`) in `config.Production` when `Host` differs from `cfg.App.URL`. Replace `TrustHosts` with explicit allowed hosts (`localhost`, `127.0.0.1`, `::1`, `--public-url`, `--allowed-hosts`, `--s3-domain`, and non-wildcard `--listen` hosts)—never wildcard `["*"]` in production.
- Set `m.Proxies` from `--trusted-proxies` (default `127.0.0.1/8,::1/128`) and sanitize ambiguous multi-value `X-Forwarded-Host`/`X-Forwarded-Proto` headers at the top-level HTTP boundary.

## 5. In-Process Migrations, Workers, and Scheduler via `app.Call`

- `app.Serve` only runs `Ticks` (not queue workers or S3 muxing).
- Use `app.Call(ctx, silentConsole, ...)` (`bootstrap/app.go`) to run `"migrate", "--force"`, `"queue:work"`, and `"schedule:work"` in-process without `.env` side effects or signal-handler conflicts; `app.Call` drains cleanly when `ctx` is canceled.

## 6. Top-Level Raw `http.Handler` Boundary (Never `http.ServeMux`)

- Dispatch single-port traffic in `internal/server/server.go` via a raw `http.Handler` rather than Go's `http.ServeMux`—`ServeMux` cleans `//`, `/./`, and `/../` with `301` redirects before S3 handlers run, corrupting S3 keys and SigV4 canonical URIs.
- Route virtual-hosted `<bucket>.<s3-domain>` requests directly to the raw streaming S3 handler, handle `/snowy/healthz` and `/snowy/readyz` probes before `*laravel.App` (bypassing `TrustHosts`), return S3 `400 InvalidBucketName` XML for S3 requests targeting reserved `/snowy`, redirect `GET /` to `/snowy` only when unauthenticated and `Accept` prefers HTML, and never route S3 bodies through buffering, session, or CSRF middleware.

## 7. Concurrent Row Updates & Error Checks

- `model.Save` writes **every** struct column. When background jobs or workflows concurrently update status/timestamps (such as `last_verified_at`), use targeted `db.Table("...").Where("id", "=", id).Update(ctx, db.Values{...})` so sibling columns are not overwritten.
- `go.laravel.com/db` has no `db.ErrNotFound` sentinel; always use `db.IsNotFound(err)`.
