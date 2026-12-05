# AGENTS.md — SnowyS3

SnowyS3 is a single-node, S3-compatible object storage server and Vault-style CLI distributed as a single static binary (`snowy`, `CGO_ENABLED=0`) backed by SQLite.

v1 is intentionally headless (no SPA/Inertia frontend):
- **CLI & Daemon Entrypoint (`cmd/snowy/`):** Owned by Cobra (`snowy serve`, plus stateless remote client subcommands).
- **Control Plane (`/snowy`, `/snowy/api/*`):** Powered by **Laravel for Go** (`go.laravel.com`) — typed validation, models, auth, scheduled tasks, background queues, and durable workflows over SQLite (`go.laravel.com/db/sqlite`).
- **S3 Data Plane (`/`):** Raw, zero-buffering `net/http` streaming handler mounted beside `*laravel.App` on the same port (`internal/server/`).

## Project Layout

- `cmd/snowy/` — Binary entrypoint (`main.go`) and Cobra CLI commands.
- `internal/server/` — Top-level single-port `http.ServeMux` (`/snowy*` for probes, metrics, landing page, and Control Plane; `/` for the S3 handler—leaving `snowy` as the sole reserved bucket name) plus graceful HTTP + worker lifecycle.
- `internal/build/` — Build-time version metadata (`-ldflags`).
- `bootstrap/app.go` — `laravel.Options` wiring, programmatic `SNOWY_*` config builder (`bootstrap.New`), startup migrator (`bootstrap.Migrate`), and in-process queue/workflow worker (`bootstrap.RunWorker`).
- `routes/` — Control-plane route definitions (`web.go` for `/snowy`, `api.go` for `/snowy/api/*`).
- `handlers/` — Control-plane resource handlers (`Index`, `Show`, `Store`, `Update`, `Destroy`).
- `models/` — Database models and authorization abilities.
- `jobs/` & `workflows/` — Queued background jobs and durable multi-step workflows.
- `commands/` — Scheduled control-plane tasks (`schedule.go`).
- `services/` — Explicit application services accessed via `services.From(ctx)`.
- `database/` — Forward-only compiled Go migrations (`database/migrations/`), factories, and seeders.
- `tests/` — In-memory control-plane feature test harness (`tests.New(t)`).
- `openspec/` — Spec-Driven Development workspace (`openspec/specs/` holds canonical domain specs; `openspec/changes/` tracks proposed feature deltas and tasks).

## Commands

Toolchain versions are managed with `mise` (`go = "1.27"` in `mise.toml`):

- Run all tests: `mise exec -- go test -race ./...`
- Vet & format: `mise exec -- go vet ./...` and `mise exec -- gofmt -w .`
- Build static binary: `CGO_ENABLED=0 mise exec -- go build -o snowy ./cmd/snowy`
- Run ephemeral dev server: `./snowy serve --dev`

## Laravel for Go Conventions & Bundled Skills

**Never guess Laravel for Go APIs from Laravel PHP or other Go frameworks.** The installed `go.laravel.com` module ships complete, version-matched Markdown documentation inside `GOMODCACHE`. Locate it with:

```sh
.agents/skills/writing-laravel-go-apps/scripts/docs-path.sh
```

Load the relevant skill under `.agents/skills/` before working on control-plane code:
- `writing-laravel-go-apps` — Locating versioned framework docs, resource-oriented handlers, and Go style.
- `database-and-models` — Models, generic `model.Query[T]()`, relationships, migrations, and factories.
- `validation-and-input` — Typed request bodies (`r.Validate[T]()`), query structs (`r.Query[T]()`), and rules.
- `auth-and-authorization` — Request authentication, `models.CurrentUser`, and `auth.Ability` policies.
- `queues-and-workflows` — Queued jobs, durable workflows (`run.Step` / `run.Do`), events, and scheduling.
- `testing-laravel-go-apps` — Feature tests via `tests.New(t)` and subsystem fakes (`queuetest`, `mailtest`).
- `upgrading-laravel-go` — Upgrading `go.laravel.com` and applying `<docs>/upgrade.md` migrations.
- `openspec` (`openspec-explore`, `openspec-propose`, `openspec-apply-change`, `openspec-sync-specs`, `openspec-archive-change`) — Spec-driven workflow for exploring designs, proposing spec deltas, implementing tasks, and keeping `openspec/specs/` canonical.

## Critical Guardrails & Laravel Go (`v0.2.0`) Gotchas

Because SnowyS3 embeds `*laravel.App` inside a dual-mode CLI/daemon rather than calling `laravel.Run()`, **always preserve these invariants**:

1. **Cobra owns `main()`, NEVER `laravel.Run()`:**
   - `laravel.Run()` hijacks `os.Args` and exports `.env` into process globals (`command.go`).
   - Stateless remote CLI commands (e.g., `snowy bucket ...`, `snowy s3 cp ...`) must never construct `*laravel.App`, read `.env`, or open local SQLite. Only `snowy serve` and `snowy restore` touch `--data-dir` / SQLite.

2. **Isolate `SNOWY_SERVER_*` config with BOTH `Config` and `Env: config.NewEnv(nil)`:**
   - Server settings map 1:1 between `snowy serve` flags and `SNOWY_SERVER_*` environment variables (no `server.yaml` file; client commands use `SNOWY_ADDR` / `SNOWY_TOKEN` / `SNOWY_PROFILE`)—never unprefixed `DATABASE_URL`, `APP_KEY`, `APP_ENV`, or `.env` files in production/dev.
   - **Trap:** Passing `Options.Config` alone is NOT enough. In `go.laravel.com` (`laravel.go` `prepare()`), if `Options.Env == nil` and `Services`, `Middleware`, or `Configure` is non-nil, Laravel silently falls back to `config.ReadEnv(root)`. Always pass `Env: config.NewEnv(nil)` alongside `Config` in `bootstrap/app.go`.
   - **Test consequence:** Because `bootstrap.Options()` sets `Env: config.NewEnv(nil)`, `laraveltest.New` skips its internal `testEnv()` `.env` reader—so `tests/tests.go` must explicitly provide `"APP_KEY": crypt.GenerateKey(crypt.AES256CBC)` (required by `Routes.Web`'s `EncryptCookies` middleware) and `"DATABASE_URL"` via `laraveltest.Env(...)`.

3. **Explicitly set `Queue.Default` and `Workflow.Store` to `"database"`:**
   - When `Env` has no `DATABASE_URL`, `config.Default()` defaults `cfg.Queue.Default = "sync"`. Always set `lcfg.Queue.Default = "database"` and `lcfg.Workflow.Store = "database"` explicitly after setting `lcfg.Database.URL` in `bootstrap.New`.

4. **Override `middleware.TrustHosts` for self-hosted `Host` headers:**
   - Laravel Go installs `middleware.TrustHosts{}` globally by default, which returns `400 Bad Request` (`The host '...' isn't trusted.`) whenever `App.Env == config.Production` and `Host` does not match `cfg.App.URL`. Keep `m.Replace(middleware.TrustHosts{Hosts: allowedHosts})` in `bootstrap/app.go` so loopback, IP, and custom S3 virtual-host/path requests work out of the box.

5. **Use `app.Call(...)` for embedded migrations, queue workers, & scheduler:**
   - Unlike `app.Run()`, `app.Call(ctx, console, args...)` runs built-in commands (`"migrate", "--force"`, `"queue:work", ...`, `"schedule:work"`) without reading `.env`, mutating `slog.Default()`, or installing OS signal traps, and stops cleanly when `ctx` is canceled (`bootstrap/app.go`).
   - Note: `app.Serve` only runs `Ticks` (not queue workers or S3 muxing), so `internal/server/server.go` manages the `http.Server` alongside `bootstrap.RunWorker` and `bootstrap.RunScheduler`.

6. **Keep S3 traffic off Laravel middleware & avoid `http.ServeMux` wildcard panics:**
   - On the top-level `http.ServeMux` (`internal/server/server.go`), mount `/snowy` and `/snowy/` to `*laravel.App` and mount the raw S3 `http.Handler` on `/` (dispatching HTTP methods internally inside the S3 handler—do NOT register method-qualified wildcards like `GET /{bucket}/{key...}` alongside methodless `/snowy/`, which panics in Go's `http.ServeMux`).
   - S3 `PUT`/`GET` streams must never pass through body-buffering, session, or CSRF middleware.

7. **Watch out for full-row `model.Save` overwrites & `db.IsNotFound`:**
   - `model.Save` writes *every* column on the struct. When concurrent background jobs or workflow steps update status/timestamps on the same row, use targeted `db.Table("...").Where("id", "=", id).Update(ctx, db.Values{...})` to avoid clobbering sibling columns.
   - `go.laravel.com/db` has no `db.ErrNotFound` sentinel variable; always check `db.IsNotFound(err)`.

8. **Pure-Go static builds (`CGO_ENABLED=0`):**
   - Always maintain `CGO_ENABLED=0` compatibility (`go.laravel.com/db/sqlite` uses pure-Go `modernc.org/sqlite` with WAL, `busy_timeout(5000)`, `foreign_keys(1)`, and `_txlock=immediate` enabled automatically), and keep the repository free of Node.js build dependencies (`site/` uses Hugo + Hextra deployed to GitHub Pages, never embedded into `snowy`).

## Testing, PR & Release Conventions

- **Never hide tests behind `//go:build` tags:** `mise exec -- go test -race ./...` must run unit tests, `rapid` stateful storage property tests, `laraveltest` Control-Plane tests (`tests/feature/`), `aws-sdk-go-v2` black-box S3 integration tests (`tests/integration/`), `testscript` CLI binary tests (`tests/cli/`), and deterministic fuzz seed corpora.
- **Isolate CLI tests:** Never run `snowy` commands that write profiles against the host user's real home directory; always isolate `HOME` and `XDG_CONFIG_HOME` to `t.TempDir()` (or `testscript`'s sandbox).
- **Fuzz untrusted parsers:** Maintain native `FuzzXxx(f *testing.F)` targets for `SafePath`, SigV4 headers/queries, `Range` headers, name/source validators, and S3 XML / POST policy decoders.
- **Conventional PRs & Release Please:** PR titles must follow Conventional Commits (`feat(scope): ...`, `fix(scope): ...`, etc.) for squash-merging into `main`, and behavioral PRs must sync `openspec/specs/` in the same PR. Never manually push release tags or hand-roll `CHANGELOG.md` bumps—Google `release-please` manages Release PRs, `CHANGELOG.md`, and GoReleaser triggers automatically.
