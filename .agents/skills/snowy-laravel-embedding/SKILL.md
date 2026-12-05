---
name: snowy-laravel-embedding
description: SnowyS3-specific invariants and go.laravel.com (v0.2.0) gotchas for embedding *laravel.App inside the Cobra CLI and single-port S3 HTTP server. Load whenever modifying cmd/snowy/, bootstrap/, internal/server/, tests/tests.go, models, jobs, workflows, or database access.
---

# Embedding Laravel for Go in SnowyS3

SnowyS3 embeds `*laravel.App` inside a Vault-style dual-mode Cobra binary rather than running a standalone `laravel.Run()` web app. Preserve these invariants whenever touching server startup, config, routing, or database code:

## 1. Cobra Owns `main()`, Never `laravel.Run()`

- `laravel.Run()` hijacks `os.Args`, mutates `slog.Default()`, and exports `.env` into process globals (`command.go`).
- Only `snowy serve` and `snowy restore` touch `--data-dir` or SQLite. Stateless remote CLI commands must never construct `*laravel.App`.

## 2. Config Isolation Requires BOTH `Config` and `Env: config.NewEnv(nil)`

- Passing `Options.Config` alone is **not** enough: in `go.laravel.com` (`laravel.go` `prepare()`), leaving `Options.Env == nil` when `Services`, `Middleware`, or `Configure` is set causes a silent fallback to `config.ReadEnv(root)`.
- Always pass `Env: config.NewEnv(nil)` alongside `Config` in `bootstrap/app.go`.
- **Test harness (`tests/tests.go`):** Because `bootstrap.Options()` sets `Env: config.NewEnv(nil)`, `laraveltest.New` skips its internal `testEnv()` `.env` reader—so `tests/tests.go` must explicitly pass `"APP_KEY": crypt.GenerateKey(crypt.AES256CBC)` (needed by `Routes.Web` cookie middleware) and `"DATABASE_URL"` via `laraveltest.Env(...)`.

## 3. Explicit Queue, Workflow, and Cache Stores

- When `Env` has no `DATABASE_URL`, `config.Default()` sets `Queue.Default = "sync"`. Always explicitly set `lcfg.Queue.Default = "database"`, `lcfg.Workflow.Store = "database"`, and `lcfg.Cache.Store = "memory"` (so in-process worker pause/restart checks hit RAM rather than polling SQLite) in `bootstrap.New`.

## 4. Override `middleware.TrustHosts`

- Laravel Go installs `middleware.TrustHosts{}` globally and returns `400 Bad Request` (`The host '...' isn't trusted.`) in `config.Production` when `Host` differs from `cfg.App.URL`. Keep `m.Replace(middleware.TrustHosts{Hosts: allowedHosts})` in `bootstrap/app.go` for self-hosted IP, loopback, and virtual-hosted S3 traffic.

## 5. In-Process Migrations, Workers, and Scheduler via `app.Call`

- `app.Serve` only runs `Ticks` (not queue workers or S3 muxing).
- Use `app.Call(ctx, silentConsole, ...)` (`bootstrap/app.go`) to run `"migrate", "--force"`, `"queue:work"`, and `"schedule:work"` in-process without `.env` side effects or signal-handler conflicts; `app.Call` drains cleanly when `ctx` is canceled.

## 6. Top-Level `http.ServeMux` Boundary

- Mount `/snowy*` (`/snowy/healthz`, `/snowy/readyz`, `/snowy`, `/snowy/`) on the top-level `http.ServeMux` (`internal/server/server.go`) and mount the raw streaming S3 `http.Handler` on `/`.
- Dispatch HTTP methods *inside* the S3 handler—do not register method-qualified wildcards like `GET /{bucket}/{key...}` alongside methodless `/snowy/`, which panics in Go's `http.ServeMux`. Never route S3 bodies through buffering, session, or CSRF middleware.

## 7. Concurrent Row Updates & Error Checks

- `model.Save` writes **every** struct column. When background jobs or workflows concurrently update status/timestamps (such as `last_verified_at`), use targeted `db.Table("...").Where("id", "=", id).Update(ctx, db.Values{...})` so sibling columns are not overwritten.
- `go.laravel.com/db` has no `db.ErrNotFound` sentinel; always use `db.IsNotFound(err)`.
