# Tasks

## 1. Layout, Config, and Quota Plumbing

- [x] 1.1 Extend `internal/storage/layout` (`layout.go`, `version.go`) with optional `VectorsDir` (`<data-dir>/vectors`, `VectorsDBPath()`), lazy `.snowy-layout-version` validation/stamping when `vectors/` exists or is initialized (without creating `vectors/` eagerly on `Ensure()`), and verify with unit tests in `internal/storage/layout/layout_test.go`.
- [x] 1.2 Wire `--vectors-dir` / `SNOWY_SERVER_VECTORS_DIR` in `internal/config`, `internal/cli/cli.go` (`serve` and `restore`), `bootstrap/`, `services/`, and `internal/server/`; verify flag-over-env precedence and `disk_min_free_bytes` floor checks on `VectorsDir` (`internal/storage/quota`) with unit tests.

## 2. Pure-Go Vector Storage Engine (`internal/vectors`)

- [x] 2.1 Implement `internal/vectors` core types, strict `float32` validation (slug naming, `dimension` `1..4096`, `cosine`/`euclidean`, finite floats, non-zero cosine norm, `40 KiB` metadata JSON cap, atomic batch validation up to `500` items, duplicate-key rejection), and compact little-endian BLOB codecs, verified by unit tests in `internal/vectors/validate_test.go`.
- [x] 2.2 Implement the AWS-aligned metadata filter AST and safe SQLite compiler in `internal/vectors/filter.go` (implicit equality, `$eq`, `$ne`, `$gt`, `$gte`, `$lt`, `$lte`, `$in`, `$nin`, `$startsWith`, `$and`, `$or`, `non_filterable_metadata_keys` enforcement, max 100 predicates / depth 8, bound JSON paths, `json_type()` strict typing, and `substr()` prefix matching), verified by unit tests including SQL-injection and type-coercion edge cases.
- [x] 2.3 Implement `sqliteStore` and `Manager` in `internal/vectors/` importing `_ "modernc.org/sqlite/vec"`, supporting lazy persistent `vectors/vectors.sqlite` (`PRAGMA page_size=16384`, WAL, `synchronous=NORMAL`, own `WriterGate`, `PRAGMA wal_checkpoint(TRUNCATE)` on close) and private in-RAM `:memory:` SQLite for `memory` buckets (zero disk writes, `memory_max_bytes` reservation/release returning `403 QuotaExceeded` without eviction), per-index `idx_<id>_items` + `idx_<id>_vec` tables, paginated listing, adaptive pre-filtered querying, and optional `max_distance`; verify with `CGO_ENABLED=0 go test -race ./internal/vectors/...`.
- [x] 2.4 Add `sqlite-vec` MIT license attribution notice to repository license/notice documentation and verify `CGO_ENABLED=0 go build ./cmd/snowy` succeeds cleanly across pure-Go build constraints.

## 3. Lifecycle Coupling, Restore Reconciliation, and Observability

- [x] 3.1 Implement `internal/vectors/cleaner.go` (bounded `4096`-capacity non-blocking async cleanup queue + background worker drained during shutdown, `O(1)` skip for unindexed buckets) and wire permanent deletion hooks from S3 `DeleteObject`/`DeleteObjects` and bucket lifecycle expiration (explicitly excluding `PutObject` overwrites, versioned delete markers, and `RenameObject`); verify with unit and integration tests.
- [x] 3.2 Wire `DeleteBucket` guards across S3 (`internal/s3`) and Control Plane (`handlers/buckets`, `internal/storage`) so non-force `DeleteBucket` rejects buckets with `> 0` vectors (`409 BucketNotEmpty`) while auto-dropping empty vector indexes (`0` vectors), and `?force=true` drops all vector indexes and releases `memory` bucket vector reservations; verify in `tests/feature/` and `tests/integration/`.
- [x] 3.3 Wire `(bucket_id, bucket_name)` reconciliation in `snowy serve` startup and `internal/restore/` (`snowy restore` validating `vectors/.snowy-layout-version`, pruning orphaned/mismatched indexes in `vectors/vectors.sqlite`, preserving surviving buckets' indexes, and logging under `run_id`); verify with `internal/restore/` tests.
- [x] 3.4 Integrate `/snowy/readyz` ping (when `vectors.sqlite` is opened), clean-shutdown drain + `PRAGMA wal_checkpoint(TRUNCATE)` within `--shutdown-timeout`, and bounded Prometheus metrics (`snowy_vector_indexes_total`, `snowy_vector_items_total`, `snowy_vector_queries_total`, `snowy_vector_mutations_total`, `snowy_vector_cleanup_dropped_total`) in `internal/metrics/` and `internal/server/`; verify with metrics and server shutdown tests.

## 4. Control-Plane REST API, RBAC, Audit, and OpenAPI 3.1

- [x] 4.1 Implement Control-Plane handlers under `handlers/bucketvectors/` and register routes in `routes/api.go` (`GET|POST /buckets/{bucket}/vectors/indexes`, `GET|DELETE /buckets/{bucket}/vectors/indexes/{index}`, `POST .../put` with `.Limits(web.Limits{Body: 32 << 20})`, `POST .../get`, `GET .../items`, `POST .../delete`, `POST .../query`), enforcing Bearer-only auth, `bucket_grants` RBAC (`403` before `422`), strict JSON decoding, and `control`/`data_mutation`/`data_read` audit categories (strict-mode compatible, never logging vector floats or metadata bodies).
- [x] 4.2 Update `internal/openapi/openapi.json` with full OpenAPI 3.1 schemas and status codes (`200`, `201`, `204`, `400`, `401`, `403`, `404`, `409`, `413`, `422`, `503`, `507`) for all bucket vector routes, and verify bidirectional route/schema parity and RBAC/audit/CRUD/query behavior via `tests/feature/`.

## 5. CLI Subcommands, Completions, and Documentation

- [x] 5.1 Implement `snowy bucket vectors` in `internal/cli/cmd_bucket_vectors.go` (`index create|list|get|delete` with `rm` alias and `-y` confirmation; `put` supporting `-f`/`-` JSON/JSONL, `get`, `list`, `delete`/`rm`, `query` with `--vector`, `--top-k`, `--max-distance`, `--filter`, and `--index` defaulting to `default`), wire resource and `--metric` enum shell completions in `internal/cli/complete.go`, and verify with `tests/cli/` tests across `table`/`json`/`yaml`/`-q` and structured exit codes.
- [x] 5.2 Document bucket vector indexes, server/CLI flags, and the external embedding sidecar pattern in `site/content/docs/`, and verify `mise run docs:build` succeeds.

## 6. End-to-End Verification

- [x] 6.1 Run full repository verification (`mise run check`) covering formatting, `go vet`, `golangci-lint`, `openspec validate --all --strict`, `go test -race ./...` across unit/feature/integration/CLI suites, and `CGO_ENABLED=0` static binary build.

## Workflow follow-up

- Sync delta specs and archive `bucket-vector-indexes` via OpenSpec once implementation and review are complete.
