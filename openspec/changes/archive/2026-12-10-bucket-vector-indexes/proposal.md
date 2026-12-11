# Proposal

## Why

Self-hosted and homelab operators increasingly want semantic similarity search over objects stored in SnowyS3 without deploying and operating a separate vector database daemon (and duplicating credentials, bucket RBAC, and lifecycle cleanup). SnowyS3 already bundles pure-Go `modernc.org/sqlite/vec` (`CGO_ENABLED=0`) in its existing SQLite driver, enabling native per-bucket vector indexes with negligible binary overhead while keeping embedding generation cleanly external to the storage server.

## What Changes

- Add pure-Go (`CGO_ENABLED=0`) per-bucket named vector indexes (default index name `default`) backed by `modernc.org/sqlite/vec` (`float32`-only, `dimension` `1..4096`, `distance_metric` `cosine` or `euclidean`, immutable `non_filterable_metadata_keys`, and forward-compatible `index_mode: "standard"` seam for v2 full-text/hybrid search).
- Store persistent (`cas` and `filetree`) vector indexes in a single lazily created `vectors/vectors.sqlite` database (`--vectors-dir` / `SNOWY_SERVER_VECTORS_DIR`, independent WAL and writer gate from `db/snowy.sqlite`, excluded from default `snowy backup` metadata snapshots), and store `memory` bucket vector indexes purely in RAM using an in-memory SQLite instance counted against `memory_max_bytes`.
- Enforce strict write-time vector validation (`len(vector) == dimension`, finite floats rejecting `NaN`/`±Inf`, non-zero norm for `cosine`, `40 KiB` metadata JSON cap, atomic batch validation up to `500` items per upsert) without running inference or document parsing inside `snowy serve`.
- Support AWS S3 Vectors-aligned metadata pre-filtering (`$eq`, `$ne`, `$gt`, `$gte`, `$lt`, `$lte`, `$in`, `$nin`, `$startsWith`, `$and`, `$or`, plus implicit equality) and optional `max_distance` cutoff alongside `top_k`.
- Expose Control-Plane Bearer-authenticated REST endpoints under `/snowy/api/v1/buckets/{bucket}/vectors/indexes*` inheriting existing `bucket_grants` RBAC, with OpenAPI 3.1 parity, audit logging, bounded Prometheus metrics, `/snowy/readyz` checks once initialized, and graceful shutdown draining/checkpointing.
- Couple bucket and object lifecycle cleanly: non-force `DeleteBucket` rejects buckets whose vector indexes still hold `> 0` vectors (`409 BucketNotEmpty`) while auto-dropping empty indexes (`?force=true` drops all); permanent S3 object/version deletion and lifecycle expiration trigger best-effort async cleanup for vectors carrying a matching optional `object_key` (+ `version_id`); `snowy restore` and boot reconcile `vectors.sqlite` against surviving `(bucket_id, bucket_name)` pairs.
- Add `snowy bucket vectors` CLI subcommands (`index create|list|get|delete`, `put`, `get`, `list`, `delete`, `query`) with `--index` defaulting to `default`, `rm` aliases, shell completions, and `--vectors-dir` on `snowy serve` and `snowy restore`.

## Capabilities

### New Capabilities
- `storage-vectors`: Per-bucket named vector indexes (`float32`, `cosine`/`euclidean`), lazy `vectors/vectors.sqlite` and ephemeral in-RAM `:memory:` SQLite backends, strict vector/metadata validation, AWS-aligned metadata pre-filtering and `max_distance` querying, async permanent-delete cleanup, and v2 hybrid/S3-Vectors seams.

### Modified Capabilities
- `storage-buckets`: Add optional `vectors/` (`SNOWY_SERVER_VECTORS_DIR`) split-volume layout path and extend `memory` bucket pure-in-RAM invariants to include ephemeral vector indexes.
- `storage-quotas-and-integrity`: Extend `DeleteBucket` non-empty checks to non-empty vector indexes, enforce `disk_min_free_bytes` on `VectorsDir` and `memory_max_bytes` on `memory` vector indexes, add lazy `vectors/.snowy-layout-version` stamping, reconcile `vectors.sqlite` during `snowy restore`, and checkpoint `vectors.sqlite` WAL on clean shutdown.
- `auth-principals-and-rbac`: Map Control-Plane Bearer authorization for bucket vector index management and vector data operations onto existing roles and `bucket_grants` (`manage`, `read`, `write`, `delete`, `list`, `auditor`).
- `control-plane-and-observability`: Add `/snowy/api/v1/buckets/{bucket}/vectors/indexes*` REST routes with `32 MiB` batch `/put` limits, OpenAPI 3.1 schemas, audit categories, `/snowy/readyz` checks, bounded vector Prometheus metrics, and graceful shutdown draining of async vector cleanup.
- `cli-and-config`: Add `--vectors-dir` / `SNOWY_SERVER_VECTORS_DIR` to `snowy serve` and `snowy restore`, and add `snowy bucket vectors` CLI subcommands with shell completions.

## Impact

- **Dependencies:** Zero new Go modules; imports `_ "modernc.org/sqlite/vec"` already bundled in `modernc.org/sqlite v1.62.0` (+275 KiB stripped binary size; includes MIT attribution notice for `sqlite-vec`).
- **Server & Storage:** New `internal/vectors/` package; additive wiring in `internal/storage/layout/`, `internal/config/`, `internal/storage/quota/`, `internal/storage/`, `internal/lifecycle/`, `internal/restore/`, `internal/metrics/`, `internal/server/`, `services/`, `bootstrap/`.
- **Control Plane & CLI:** New handlers under `handlers/bucketvectors/`, routes in `routes/api.go`, OpenAPI spec updates in `internal/openapi/openapi.json`, and CLI commands in `internal/cli/cmd_bucket_vectors.go` + completions.
- **Database Schema (`db/snowy.sqlite`):** Zero migrations required in `db/snowy.sqlite` (`PRAGMA user_version` remains `1`); all persistent vector schema lives in `vectors/vectors.sqlite`.
- **Testing:** Unit/conformance tests in `internal/vectors/`, feature + OpenAPI parity tests in `tests/feature/`, S3 lifecycle/delete integration tests in `tests/integration/`, and CLI tests in `tests/cli/`.
