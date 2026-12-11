# Design: Bucket Vector Indexes (`internal/vectors`)

## Context

See `proposal.md` — Why and What Changes.

SnowyS3 runs a single static binary (`CGO_ENABLED=0`, Linux/macOS/Windows `amd64`/`arm64`) with a single-writer pure-Go SQLite database (`db/snowy.sqlite` via `modernc.org/sqlite v1.62.0`) serving both `/snowy/api/v1/*` Control Plane (`*laravel.App`) and `/` raw S3 data plane (`net/http`). `modernc.org/sqlite v1.62.0` already bundles `modernc.org/sqlite/vec` (`sqlite-vec` v0.1.9, MIT/Apache-2.0) across all six release targets with no external Go dependencies (~275 KiB stripped binary overhead).

Two existing SnowyS3 constraints shape this design:
1. `db/snowy.sqlite` relies on short metadata-only transactions under `WriterGate`, fast `VACUUM INTO` online snapshots, and lock-free `GET`/`Range` reads; multi-hundred-MiB vector payloads must not contend with S3 object metadata writes or bloat metadata backups.
2. `memory` buckets must perform zero disk or SQLite writes and bound all in-RAM state under `memory_max_bytes` (`403 QuotaExceeded` without eviction), resetting cleanly on restart.

## Goals / Non-Goals

### Goals
- Provide pure-Go (`CGO_ENABLED=0`) per-bucket named vector indexes (`float32`, `dimension` `1..4096`, `cosine` and `euclidean` L2 distance, immutable `non_filterable_metadata_keys`, default index name `default`) usable across `cas`, `filetree`, and `memory` buckets.
- Isolate persistent vector storage in a lazily created `vectors/vectors.sqlite` database (`--vectors-dir` / `SNOWY_SERVER_VECTORS_DIR`) with its own WAL, `WriterGate`, and clean-shutdown `PRAGMA wal_checkpoint(TRUNCATE)`.
- Support ephemeral in-RAM vector indexes for `memory` buckets reusing the exact same SQLite engine code against a private `:memory:` database bounded by `memory_max_bytes`.
- Enforce AWS S3 Vectors-aligned validation and metadata pre-filtering (`$eq`, `$ne`, `$gt`, `$gte`, `$lt`, `$lte`, `$in`, `$nin`, `$startsWith`, `$and`, `$or`, plus implicit equality) and optional `max_distance` cutoff.
- Inherit SnowyS3's Control-Plane Bearer auth, `bucket_grants` RBAC, audit logging, OpenAPI 3.1 parity, bounded Prometheus metrics, and S3 bucket/object lifecycle cleanup.
- Preserve clean additive seams for v2 full-text/hybrid search (`index_mode: "enhanced"` via SQLite FTS5 BM25 + RRF over metadata keys) and a future AWS `s3vectors` SigV4 protocol facade.

### Non-Goals
- Server-side embedding generation, ML inference, OpenAI/Ollama proxying, or in-process document/image/audio parsing (users and external sidecars supply precomputed `float32` vectors).
- User-facing quantization knobs (`int8`/`bit`) in v1; the API is strictly `float32` (matching AWS S3 Vectors).
- Full-text BM25 or hybrid RRF search in v1 (deferred to v2 behind `index_mode: "enhanced"`).
- Cross-bucket federated vector search or AWS `s3vectors` wire protocol endpoints in v1.
- Backing up `vectors.sqlite` inside default `db/snowy.sqlite` snapshots (`snowy backup`), or charging persistent vectors against S3 `bucket.max_bytes` / `bucket.max_objects`.

## Decisions

### 1. Dedicated Lazy `vectors/vectors.sqlite` + Private `:memory:` SQLite for `memory` Buckets
- **Decision:** Introduce `internal/vectors` with a `Manager` owning two `sqliteStore` instances running identical SQL/filtering code:
  1. **Persistent store (`vectors/vectors.sqlite`):** Lazily opened on first persistent index creation (or on boot if `vectors/vectors.sqlite` already exists). Configured with `PRAGMA page_size=16384` (eliminating ~33% 4 KiB page slack on 3 KiB 768d blobs), `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA busy_timeout=5000`, `PRAGMA foreign_keys=ON`, and its own `sqlitex.WriterGate` + reader connection pool. Once the `vectors/` directory is created, stamp `vectors/.snowy-layout-version` (`{"version":1}`, mode `0600`) using `layout.EnsureDirVersion`.
  2. **Ephemeral store (in-RAM `:memory:` SQLite):** Lazily opened in-process when the first `memory` bucket creates an index. Uses a single shared in-RAM SQLite connection (serialized via its own `WriterGate`, `MaxOpenConns(1)`) so it never touches disk, never writes to `db/snowy.sqlite` or `vectors.sqlite`, and resets completely on restart.
- **Rationale:** Keeps `db/snowy.sqlite` free of vector write contention and backup bloat (zero migrations needed in `db/snowy.sqlite`; `PRAGMA user_version` stays `1`), avoids per-bucket `.sqlite` file descriptor sprawl, and gives `memory` buckets 100% behavioral parity (critical since `snowy serve --dev` defaults new buckets to `memory`) with zero duplicated KNN/filter logic.
- **Alternatives Considered:**
  - *Tables inside `db/snowy.sqlite`*: Rejected because bulk vector upserts contend with S3 hot-path `WriterGate` and blow up `VACUUM INTO` metadata snapshots.
  - *One SQLite file per bucket*: Rejected due to file descriptor sprawl, lock coordination complexity, and redundant WAL files.
  - *Rejecting vectors on `memory` buckets*: Rejected because `--dev` defaults to `memory` buckets and tests benefit hugely from zero-disk ephemeral vector indexes.

### 2. Per-Index Table Pairs (`idx_<id>_items` + `idx_<id>_vec`) Inside `vectors.sqlite`
- **Decision:** Store an index registry table `vector_indexes` and create one dedicated table pair per index inside `vectors.sqlite`:

```sql
CREATE TABLE IF NOT EXISTS vector_indexes (
    id                           INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket_id                    INTEGER NOT NULL,
    bucket_name                  TEXT NOT NULL,
    name                         TEXT NOT NULL,
    data_type                    TEXT NOT NULL CHECK (data_type = 'float32'),
    dimension                    INTEGER NOT NULL CHECK (dimension >= 1 AND dimension <= 4096),
    distance_metric              TEXT NOT NULL CHECK (distance_metric IN ('cosine', 'euclidean')),
    index_mode                   TEXT NOT NULL DEFAULT 'standard' CHECK (index_mode IN ('standard')),
    non_filterable_metadata_keys TEXT NOT NULL DEFAULT '[]',
    created_at                   TEXT NOT NULL,
    UNIQUE(bucket_id, name)
);

CREATE TABLE idx_<id>_items (
    item_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    key            TEXT NOT NULL UNIQUE,
    object_key     TEXT NOT NULL DEFAULT '',
    version_id     TEXT NOT NULL DEFAULT '',
    content_hash   TEXT NOT NULL DEFAULT '',
    metadata_json  TEXT NOT NULL DEFAULT '{}',
    updated_at     TEXT NOT NULL
);
CREATE INDEX idx_<id>_items_object ON idx_<id>_items(object_key, version_id) WHERE object_key != '';

CREATE VIRTUAL TABLE idx_<id>_vec USING vec0(
    item_id   INTEGER PRIMARY KEY,
    embedding float[<dimension>] distance_metric=<cosine|L2>
);
```

- **Rationale:**
  - Per-index `vec0` tables allow each bucket and index to choose independent dimensions and metrics without artificial global spaces, avoid `sqlite-vec`'s `PARTITION KEY IN (...)` quirks, and make deleting an index or bucket an instant, fragmentation-free `DROP TABLE` inside one transaction.
  - Storing `(bucket_id, bucket_name)` allows boot and `snowy restore` reconciliation to detect deleted or ID-reused buckets and prune orphaned indexes deterministically.
  - Storing `index_mode = 'standard'` and keeping searchable text inside `metadata_json` preserves a zero-migration seam for v2 `"enhanced"` mode (creating `idx_<id>_fts` over selected metadata keys).
  - Compact little-endian IEEE-754 `[]byte` BLOBs (`4 * dimension` bytes) are passed directly to `vec0` `float[N]` (no JSON vector encoding in SQLite).
- **Verified `sqlite-vec` Constraints Handled:**
  - Blank-import `_ "modernc.org/sqlite/vec"` in `internal/vectors` (and include `sqlite-vec` MIT license notice in distribution/notices). Note this disables `modernc.org/sqlite.RegisterPageCache` (verified unused in SnowyS3 and `go.laravel.com`).
  - `vec0` `L2` computes standard Euclidean distance ($\sqrt{\sum (a_i - b_i)^2}$) and `cosine` computes $1 - \cos(a, b)$, matching AWS S3 Vectors' exact formulas.
  - Declaring `item_id INTEGER PRIMARY KEY` on `vec0` hides `rowid`; all pre-filter subqueries reference `item_id IN (...)`.
  - Updates to an existing `key` resolve its `item_id` and update both `idx_<id>_items` and `idx_<id>_vec` atomically inside one write transaction (or delete + insert on `vec0` cleanly, reusing chunk bitmap slots).

### 3. Strict Write Validation and Body Limits
- **Decision:**
  - Index names follow SnowyS3's natural-key slug rules (`^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$`, `2..63` chars; CLI defaults `--index` to `"default"`).
  - Upsert (`/put`) accepts up to `500` items per batch on a route configured with `.Limits(web.Limits{Body: 32 << 20})` (overriding `go.laravel.com`'s `2 MiB` `web.Kernel` default) and `apireq.DecodeStrictJSON(r, 32<<20, false)`.
  - Every item in `/put` is validated **upfront before any mutation**:
    - Non-empty `key` (`1..1024` UTF-8 bytes, no NUL bytes); no duplicate `key` within the same batch (`422`).
    - Exact vector length `len(vector) == index.Dimension` (`422`).
    - All elements finite (`!math.IsNaN` and `!math.IsInf`); for `cosine`, L2 norm must be strictly `> 0` (`422`).
    - `metadata` (when provided) must be a JSON object whose canonical serialized size is `<= 40 KiB` (`40960` bytes); omitted defaults to `{}`.
    - Optional `object_key` (`<= 1024` UTF-8 bytes, no NUL), `version_id` (`<= 256` bytes), and `content_hash` (`<= 128` bytes).
  - Batch `/get` and `/delete` cap at `100` keys per request (normal `64 KiB` or `256 KiB` cap). `query` caps `top_k` to `1..1000` (default `10`), validates optional `max_distance` (`finite && >= 0`, and `<= 2` on `cosine`), and defaults `return_distance: true` and `return_metadata: true`.

### 4. Safe AWS-Aligned Metadata Filter Compiler & Adaptive Query Planner
- **Decision:** Compile JSON `filter` objects into a typed Go AST (`internal/vectors/filter.go`) supporting AWS S3 Vectors operators:
  - Implicit equality: `{"k": v}` (equivalent to `{"k": {"$eq": v}}`)
  - Comparisons: `$eq`, `$ne`, `$gt`, `$gte`, `$lt`, `$lte`, `$in`, `$nin`, `$startsWith`
  - Logical combinators: `$and`, `$or`
  - Validation bounds: max `100` predicate nodes, max nesting depth `8`, reject unknown `$` operators, reject keys listed in `index.non_filterable_metadata_keys` (`422`), reject empty `$and`/`$or` arrays or non-array `$in`/`$nin`.
- **SQL Safety & Type Exactness:**
  - Never interpolate metadata keys raw into SQL strings. Build escaped SQLite JSON path strings (`$."escaped_key"`) and pass every path and value as bound `?` SQL parameters.
  - Pair `json_extract(metadata_json, ?)` with `json_type(metadata_json, ?)` checks so JSON booleans (`'true'`/`'false'`) never falsely match integers (`1`/`0`), and implement `$startsWith` with `json_type(metadata_json, ?) = 'text' AND substr(json_extract(metadata_json, ?), 1, length(?)) = ?` (exact case-sensitive prefix match with zero `LIKE` wildcard escaping bugs).
- **Adaptive Query Execution Plan:**
  - **Unfiltered query:** Direct `vec0` KNN query (`SELECT item_id, distance FROM idx_<id>_vec WHERE embedding MATCH ? AND k = ?`), joining `idx_<id>_items` for `key`/`object_key`/`version_id`/`metadata_json`.
  - **Filtered query:** First select matching `item_id`s from `idx_<id>_items` using the compiled filter SQL (true pre-filtering; never post-filtering).
    - If `0` matches -> return empty result immediately.
    - If matching count is below an adaptive threshold (e.g., `<= 2000` rows or `<= 20%` of index size) -> fetch candidate `item_id`s + `vec0` blobs (or run `item_id IN (...)` on `vec0` — note `idx_<id>_vec` stores the vector blobs cleanly; reading `SELECT v.item_id, vec_distance_cosine(v.embedding, ?) AS d FROM idx_<id>_vec v WHERE v.item_id IN (...) ORDER BY d LIMIT ?` avoids scanning non-matching chunks while keeping a single copy of each vector!).
    - Otherwise (broad filter) -> run `vec0` KNN with `WHERE item_id IN (SELECT item_id FROM idx_<id>_items WHERE <filter>) AND embedding MATCH ? AND k = ?`.
  - Apply optional `max_distance` filter (`distance <= max_distance`) on the top-`k` results in Go/SQL.

### 5. Control-Plane REST Surface, RBAC, and Audit Integration
- **Decision:** Mount all vector endpoints under `/snowy/api/v1/buckets/{bucket}/vectors/indexes` inside `routes.API` (`BearerUser` middleware + `snowymw.Audit{}`):
  - `GET /buckets/{bucket}/vectors/indexes` — paginated (`{"items": [...], "next_cursor": "..."}`); allowed for `admin`, bucket owner, `auditor`, or any collaborator holding a `bucket_grants` entry on `{bucket}`. Audit: `control` (read/list).
  - `POST /buckets/{bucket}/vectors/indexes` — create index (`201 Created`, `409` on duplicate name); allowed for `admin`, bucket owner, or collaborator with `manage`. Audit: `control`.
  - `GET /buckets/{bucket}/vectors/indexes/{index}` — show index metadata + `vector_count`; allowed for `admin`, owner, `auditor`, or any bucket grantee.
  - `DELETE /buckets/{bucket}/vectors/indexes/{index}` — drop index (`204 No Content`, `404` if missing); allowed for `admin`, owner, or collaborator with `manage`. Audit: `control`.
  - `POST /buckets/{bucket}/vectors/indexes/{index}/put` — batch upsert (`200 OK` `{upserted}`); requires `write` (or owner/`admin`; `auditor` denied unless explicitly granted). Audit: `data_mutation`.
  - `POST /buckets/{bucket}/vectors/indexes/{index}/get` — batch fetch by keys (`200 OK` `{items}`); requires `read` (or owner/`admin`). Audit: `data_read`.
  - `GET /buckets/{bucket}/vectors/indexes/{index}/items` — paginated list (`?limit=`, `?cursor=`, optional `?prefix=`, `?return_metadata=`); requires `list` (or owner/`admin`). Audit: `data_read`.
  - `POST /buckets/{bucket}/vectors/indexes/{index}/delete` — batch delete by keys (`200 OK` `{deleted}`); requires `delete` (or owner/`admin`). Audit: `data_mutation`.
  - `POST /buckets/{bucket}/vectors/indexes/{index}/query` — top-K similarity query (`200 OK` `{items}`); requires `read` (or owner/`admin`). Audit: `data_read`.
- **Authorization Order & Secret/Body Hygiene:** Authorize before validating (`403` before `422`), never log vector floats or metadata payloads in audit/diagnostic logs, and support `--audit-mode=strict` pre-mutation `intent` quorum on all mutating vector routes.

### 6. Quotas, Bucket/Object Lifecycle Coupling, and Restore Reconciliation
- **Disk Floor & Memory Cap:**
  - Before persistent `/put` writes, check `disk_min_free_bytes` on `VectorsDir` (returning `507 InsufficientStorage` when below floor; deletes and queries keep working).
  - Persistent vector sizes do **not** count against `bucket.max_bytes`/`max_objects` (keeping S3 object accounting exact).
  - For `memory` buckets, maintain per-index estimated RAM bytes (`len(vector)*4 + len(metadata_json) + len(key) + len(object_key) + 128` overhead per item) reserved against the shared `quota.Manager` `memory_max_bytes` pool (`403 QuotaExceeded` without eviction; released on vector delete, index delete, or bucket delete).
- **`DeleteBucket` Guard:**
  - Non-force `DeleteBucket` (both S3 `DELETE /{bucket}` and Control-Plane `DELETE /snowy/api/v1/buckets/{bucket}`) checks `vectors.BucketHasVectors(ctx, bucket)`: if any index on the bucket holds `> 0` vectors, reject with `409 BucketNotEmpty` (`storage.ErrBucketNotEmpty`). If all indexes on the bucket are empty (`0` vectors), drop them cleanly as part of bucket deletion.
  - Force `DELETE /snowy/api/v1/buckets/{bucket}?force=true` drops all vector indexes on that bucket after object lock/deletion succeeds.
- **Async Permanent-Delete Object Cleanup (`internal/vectors/cleaner.go`):**
  - Mirror `internal/notifications`: a bounded in-memory channel (`4096`, non-blocking enqueue, single background worker drained during graceful shutdown) receives `(bucketID, storageType, objectKey, versionID)` events ONLY when an object/version is **permanently removed** (unversioned `DeleteObject`, permanent version delete, or lifecycle permanent expiration)—skipping `PutObject` overwrites, versioned delete markers, and `RenameObject`.
  - The worker skips buckets with no vector indexes in `O(1)` (via an in-memory set of indexed bucket IDs), and for indexed buckets deletes matching rows (`WHERE object_key = ? AND (version_id = '' OR version_id = ?)` for permanent version deletes, or `WHERE object_key = ?` for unversioned deletes) from both `idx_<id>_items` and `idx_<id>_vec`.
- **`snowy restore` & Boot Reconciliation:**
  - On `snowy serve` startup (if `vectors/vectors.sqlite` exists) and at the end of `snowy restore` (when `--vectors-dir` / `<data-dir>/vectors/vectors.sqlite` exists), validate `vectors/.snowy-layout-version` and compare `vector_indexes(bucket_id, bucket_name)` against `db/snowy.sqlite`'s `buckets(id, name)`, dropping any index whose `(bucket_id, bucket_name)` pair is absent or mismatched and logging a structured `slog.Info`/`Warn` summary.
- **Clean Shutdown & Observability:**
  - Shutdown drains the async vector cleanup worker within `--shutdown-timeout`, runs `PRAGMA wal_checkpoint(TRUNCATE)` on `vectors.sqlite` (if opened), and closes both persistent and ephemeral handles.
  - `/snowy/readyz` pings `vectors.sqlite` if opened (`503` on failure; stays `200` when lazily unopened).
  - `/snowy/metrics` exports strictly bounded metrics (no bucket/index name labels): `snowy_vector_indexes_total`, `snowy_vector_items_total`, `snowy_vector_queries_total{metric}`, `snowy_vector_mutations_total{operation}`, and `snowy_vector_cleanup_dropped_total`.

## Risks / Trade-offs

- **[Risk] Brute-force `vec0` scan latency on very large single-bucket indexes (>100k–250k vectors on scalar pure Go)** → **Mitigation:** Per-index table isolation keeps typical single-bucket queries in single-digit to low-double-digit ms (8.7 ms at 10k 768d, 22 ms at 25k 768d on Apple M4); document homelab scale guidance (~10k–100k vectors/index) and keep the storage internals encapsulated so an invisible quantized/ANN accelerator can be added behind the same `float32` API later.
- **[Risk] Best-effort in-memory async cleanup queue can drop an object-delete cleanup event on unclean `SIGKILL` crash** → **Mitigation:** Mirrors SnowyS3's established notification trade-off (zero S3 hot-path write latency); surface drops via `snowy_vector_cleanup_dropped_total` and `slog.Warn`, while callers can delete or overwrite stale keys idempotently via `/delete` or `/put`.
- **[Risk] `DeleteBucket` crashes between dropping SQLite bucket row and dropping vector tables** → **Mitigation:** Drop empty/forced vector indexes before or immediately after bucket deletion and reconcile `(bucket_id, bucket_name)` on startup and `snowy restore`, guaranteeing no recreated bucket can ever inherit stale indexes.
- **[Risk] `modernc.org/sqlite/vec` calls `sqlite3_auto_extension` in `init()`, precluding `RegisterPageCache`** → **Mitigation:** Verified unused across SnowyS3 and `go.laravel.com@v0.2.0`; document the constraint in package comments and include `sqlite-vec`'s MIT notice in license attributions.
- **[Risk] Large `/put` JSON batches (`500 × 4096d`) increase transient Go heap allocation during JSON decoding** → **Mitigation:** Enforce `32 MiB` body cap via `web.Limits` + `apireq.DecodeStrictJSON`, convert parsed float slices straight into compact little-endian `[]byte` BLOBs before committing, and release slice references promptly.

## Migration Plan

1. Zero migrations to `db/snowy.sqlite` (`PRAGMA user_version` remains `1`); existing v1 data directories upgrade seamlessly without schema changes.
2. `vectors/` and `vectors/vectors.sqlite` are created lazily only when a persistent bucket creates its first vector index; existing installations that never create vector indexes experience zero filesystem or runtime changes.
3. Rollback: stopping the server and removing `vectors/` (if unused) reverts cleanly without impacting `db/snowy.sqlite`, `cas/`, or `buckets/`.
