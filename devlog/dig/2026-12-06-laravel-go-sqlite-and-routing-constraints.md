# Laravel Go v0.2.0 SQLite Embedding and HTTP Boundary Constraints

Related: [Storage Buckets](../../openspec/specs/storage-buckets/spec.md), [Control Plane and Observability](../../openspec/specs/control-plane-and-observability/spec.md), [S3 Protocol](../../openspec/specs/s3-protocol/spec.md), [Testing and Quality](../../openspec/specs/testing-and-quality/spec.md)

## Question

What concrete runtime constraints, pool behaviors, and scaffold defects exist when embedding `go.laravel.com@v0.2.0` (`modernc.org/sqlite`, HTTP routing, middleware, workflows, and `laraveltest`) inside SnowyS3's single-binary architecture?

## Approach

Inspected the installed `go.laravel.com@v0.2.0` package sources (`laravel.go`, `db/sqlite/sqlite.go`, `db/db.go`, `db/tx.go`, `web/kernel.go`, `web/proxy.go`, `auth/middleware.go`, `hash/hash.go`, `laraveltest/database.go`, `workflow/`) alongside SnowyS3's scaffold (`bootstrap/app.go`, `cmd/snowy/main.go`, `internal/server/server.go`, `tests/tests.go`) and executed the baseline validation suite (`gofmt`, `go vet`, `openspec validate --all --strict`, `go test -race ./...`, `CGO_ENABLED=0 go build ./cmd/snowy`).

## Findings

1. **Relative `DataDir` + `BasePath` Double-Join and Wrong SQLite Subdirectory (`bootstrap/app.go:87-88`):**
   - `cmd/snowy/main.go:71` defaults `dataDir` to `"./data"`, and `bootstrap/app.go:87-88` sets `lcfg.App.BasePath = cfg.DataDir` and `lcfg.Database.URL = "sqlite://" + filepath.ToSlash(filepath.Join(cfg.DataDir, "snowy.sqlite"))`.
   - `go.laravel.com/laravel.go` resolves relative `App.BasePath` against `config.Root()`, and `db/sqlite/sqlite.go:49-71` strips `"sqlite://"` leaving relative `"data/snowy.sqlite"` and joins it *again* with `cfg.BasePath`, producing `<root>/data/data/snowy.sqlite` in an uncreated directory (`SQLITE_CANTOPEN`).
   - Additionally, `bootstrap/app.go` places the database at `<DataDir>/snowy.sqlite` rather than `<DataDir>/db/snowy.sqlite` (`SNOWY_SERVER_DB_DIR/snowy.sqlite`) required by the storage buckets specification. Resolving directories via `filepath.Abs` and calling `os.MkdirAll(dbDir, 0o750)` before `bootstrap.New` eliminates both failures.

2. **SQLite Driver Defaults, Pool Contention, and `RefreshDatabase` Transaction Semantics:**
   - `go.laravel.com/db/sqlite/sqlite.go:56-68` configures file-backed SQLite with `foreign_keys(1)`, `busy_timeout(5000)`, `_time_format=sqlite`, `_timezone=UTC`, `_txlock=immediate` (`BEGIN IMMEDIATE`), `_dqs=0`, and `journal_mode(wal)`.
   - Immediate write transactions (`BEGIN IMMEDIATE`) eliminate read-to-write lock-upgrade deadlocks (`SQLITE_BUSY` where SQLite ignores `busy_timeout`) and provide linearizable serializability for `last-human-admin`, bootstrap redemption, and quota/conditional checks.
   - However, `db/db.go:254-255` defaults `MaxOpenConns = 10` on file-backed SQLite (`sqlite.go:79-85` only clamps `:memory:` to `1`). Under concurrent S3 writes + `queue:work` (`WorkerConcurrency: 4`) + `schedule:work` + `workflow` heartbeats, waiting writers can tie up all 10 connections and starve lock-free `Range GET` reads unless transactions remain strictly metadata-only, storage writes serialize in-process, and `*sql.Rows` cursors close before HTTP streaming.
   - `laraveltest.RefreshDatabase` (`laraveltest/database.go:271-273`) rewrites `sqlite:...` URLs to `sqlite::memory:` (`MaxOpenConns=1`) wrapped in a rolled-back `tx.AsCommitted()` transaction. All application metadata queries must therefore route through `db.From(ctx)` rather than side-channel `*sql.DB` handles, while black-box S3 integration tests (`tests/integration/`) must boot `server.New` on `127.0.0.1:0` without `RefreshDatabase`.

3. **Top-Level `http.ServeMux` Path Cleaning, `GET /` Redirect, and `/snowy` Collision (`internal/server/server.go:52-89`):**
   - Registering `/` on Go's `http.ServeMux` causes `ServeMux` to normalize `//`, `/./`, and `/../` with `301 Moved Permanently` redirects before S3 handlers run—breaking S3 keys with repeated slashes or dot segments and corrupting SigV4 canonical URI checks.
   - `server.go:81` redirects every unauthenticated `GET /` without query params to `/snowy`, violating `403 AccessDenied` on unsigned non-browser S3 `ListBuckets` and breaking virtual-hosted `GET /` (`ListObjects`) under `--s3-domain`.
   - `mux.Handle("/snowy", app)` routes S3 `PUT /snowy` or SigV4-signed `/snowy` into `laravel.App` instead of returning S3 XML `400 InvalidBucketName`.

4. **Security Defaults in `bootstrap/app.go` (`TrustHosts`, `m.Proxies`, Ephemeral `SecretKey`):**
   - `bootstrap/app.go:38,43` defaults `middleware.TrustHosts{Hosts: ["*"]}`, disabling `Host` header validation on `/snowy/*` in production.
   - `bootstrap/app.go` leaves `m.Proxies` unset, causing `go.laravel.com/web/proxy.go` to strip `X-Forwarded-*` even from `127.0.0.1/8` and `::1/128` (and `/` S3 requests bypass `laravel.App` completely).
   - `bootstrap/app.go:74-76` regenerates `SecretKey` on every boot when `SNOWY_SERVER_SECRET_KEY` is unset, which would invalidate `go.laravel.com/crypt`-encrypted data across restarts unless a persistent key is enforced.

5. **Durable Workflow Replay Cost (`go.laravel.com/workflow`):**
   - Workflow `Handle` replays from step 1 on every advance and persists each `run.Step` output in SQLite (`workflow_steps`). Large `filetree` scans must therefore batch work (chunked `run.Do` batches or `queue.NewBatch` + `run.WaitFor`) and guard concurrency with `workflow.StartOnce`.

## Sources

- `bootstrap/app.go`, `cmd/snowy/main.go`, `internal/server/server.go`, `tests/tests.go`
- `go.laravel.com@v0.2.0`: `laravel.go`, `db/db.go`, `db/sqlite/sqlite.go`, `web/kernel.go`, `web/proxy.go`, `auth/middleware.go`, `hash/hash.go`, `laraveltest/database.go`, `docs/workflows.md`
