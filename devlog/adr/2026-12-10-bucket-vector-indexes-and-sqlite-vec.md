# Bucket Vector Indexes: Dedicated `vectors.sqlite`, Pure-Go `sqlite-vec`, and Storage-Only Boundaries

Status: Accepted

Related: [Pure-Go Vector Storage Architecture](../dig/2026-12-10-pure-go-vector-storage-architecture.md), [SQLite Concurrency and Storage Locking](./2026-12-06-sqlite-concurrency-and-storage-locking.md), [Outbound Webhooks and In-Memory Delivery](./2026-12-08-webhooks-ssrf-and-in-memory-delivery.md), [Storage Vectors](../../openspec/specs/storage-vectors/spec.md), [Storage Buckets](../../openspec/specs/storage-buckets/spec.md), [Storage Quotas and Integrity](../../openspec/specs/storage-quotas-and-integrity/spec.md), [Auth Principals and RBAC](../../openspec/specs/auth-principals-and-rbac/spec.md), [Control Plane and Observability](../../openspec/specs/control-plane-and-observability/spec.md), [CLI and Config](../../openspec/specs/cli-and-config/spec.md)

## Problem Statement

Homelab and self-hosted SnowyS3 operators want semantic similarity search over stored objects without deploying and managing a separate vector database daemon (which splits credentials, bucket RBAC, backups, and object lifecycle). Adding built-in vector storage to a single-node, `CGO_ENABLED=0` SQLite-backed S3 server surfaces five coupled architectural tensions:

1. **Zero-CGO Static Binary vs. Vector Search Engines:** C/C++/Rust vector engines (FAISS, Lance, Bleve's `-tags=vectors`, C `sqlite-vec`) break SnowyS3's `CGO_ENABLED=0` six-target static build, while writing and maintaining a custom on-disk ANN index from scratch adds disproportionate complexity.
2. **SQLite Hot-Path Isolation vs. Single-Database Simplicity:** Storing multi-hundred-MiB vector payloads inside `db/snowy.sqlite` contends with S3 `PutObject`/`DeleteObject` under `WriterGate` and bloats `VACUUM INTO` metadata snapshots, whereas creating one SQLite database per bucket introduces file-descriptor and WAL sprawl.
3. **Storage-Only Server vs. Server-Side Inference/Parsing:** Multimodal and text embedding models (e.g., `embeddinggemma-2`, Ollama, OpenAI, vLLM, `sentence-transformers`) lack a uniform multimodal `/v1/embeddings` wire protocol, and parsing PDFs/Office/media in-process brings parser bloat, OOM blast radius, and third-party API-key/billing coupling.
4. **AWS S3 Vectors Alignment vs. SnowyS3 Ergonomics:** Exposing quantization modes or custom similarity abstractions diverges from Amazon S3 Vectors' clean `float32` + `cosine`/`euclidean` + metadata pre-filter contract, while adopting AWS's decoupled "vector buckets" immediately would split bucket RBAC and prevent tight lifecycle integration with existing S3 buckets.
5. **Memory Bucket Invariants & Lifecycle Consistency:** `memory` buckets (the default under `snowy serve --dev`) must never write to disk, and `DeleteBucket`, permanent `DeleteObject`/lifecycle expiration, and offline `snowy restore` must never leave orphaned vectors or allow recreated buckets to inherit stale `bucket_id` rows.

## Context

- `modernc.org/sqlite v1.62.0` (already pinned in `go.mod`) natively bundles `modernc.org/sqlite/vec` (`sqlite-vec` v0.1.9, MIT/Apache-2.0) in 100% pure Go across all six SnowyS3 release targets (`linux`/`darwin`/`windows` × `amd64`/`arm64`) for +275 KiB stripped binary overhead and zero new module dependencies ([Pure-Go Vector Storage Architecture](../dig/2026-12-10-pure-go-vector-storage-architecture.md)).
- Empirical pure-Go benchmarks show per-bucket `vec0` `float32` cosine scans run in 0.8–22 ms across 1k–25k vectors/bucket, selective JSON metadata pre-filtering runs in 0.13–1.7 ms, and `sqlite-vec` `cosine` (`1 - cos`) and `L2` (`sqrt` Euclidean) match Amazon S3 Vectors' exact distance formulas.
- SnowyS3 already provides bucket-level Control-Plane REST subresources (`/snowy/api/v1/buckets/{bucket}/*`), fine-grained `bucket_grants` (`read`, `write`, `delete`, `list`, `manage`), SSRF-hardened bucket event webhooks (`?notification`) for external ingestion sidecars, and bounded in-memory async dispatch patterns.

## Options Considered

1. **Keep SnowyS3 vanilla and require an external vector DB (Qdrant/pgvector/LanceDB):** Rejected as the sole path because it forces extra daemons or proprietary client SDKs and splits credentials, bucket RBAC, and object lifecycle, even when `modernc.org/sqlite/vec` is already compiled into the module tree.
2. **Store vectors inside `db/snowy.sqlite`:** Rejected because bulk embedding writes contend with S3 metadata `WriterGate` and turn fast millisecond `VACUUM INTO` metadata backups into multi-hundred-MiB I/O storms.
3. **Add server-side embedding generation (OpenAI/Ollama proxy or `PutObject` auto-embed) and user-facing quantization knobs:** Rejected for v1 because multimodal embedding wire formats are non-standard, in-process binary file parsing threatens server stability, and Amazon S3 Vectors itself keeps embedding generation external and exposes only `float32`.
4. **Implement AWS `s3vectors` SigV4 wire protocol first:** Deferred rather than chosen for v1 because separate "vector buckets" decouple from SnowyS3's bucket RBAC and lifecycle; keeping the internal `internal/vectors` schema aligned with AWS `CreateIndex`/`PutVectors`/`QueryVectors` lets a future `s3vectors` protocol facade layer on without rewriting storage.
5. **Dedicated lazy `vectors/vectors.sqlite` + ephemeral `:memory:` SQLite per-bucket named indexes (`float32`-only, storage-only):** Chosen. Preserves `CGO_ENABLED=0`, isolates vector I/O from `db/snowy.sqlite`, supports `cas`/`filetree`/`memory` buckets uniformly, inherits existing bucket RBAC, and aligns cleanly with AWS S3 Vectors semantics and v2 hybrid search.

## Decision

SnowyS3 will implement per-bucket named vector indexes with the following lasting architectural boundaries:

1. **Pure-Go `modernc.org/sqlite/vec` Storage in Dedicated `vectors/vectors.sqlite` + `:memory:` SQLite:**
   - Persistent (`cas`, `filetree`) vector indexes live in a single lazily initialized `vectors/vectors.sqlite` (`--vectors-dir` / `SNOWY_SERVER_VECTORS_DIR`, `PRAGMA page_size=16384`, WAL mode, independent `WriterGate`, lazy `vectors/.snowy-layout-version` v1 marker, clean-shutdown `PRAGMA wal_checkpoint(TRUNCATE)`, excluded from default `db/snowy.sqlite` metadata backups).
   - `memory` bucket vector indexes execute the exact same SQLite store code against a private in-RAM `:memory:` database (zero disk writes, resets on restart, estimated RAM charged against `memory_max_bytes`).
   - Each `(bucket, index)` owns dedicated tables (`idx_<id>_items` + `idx_<id>_vec`) inside the vector DB, giving independent dimensions/metrics per index and instant `DROP TABLE` reclamation.
2. **Strict Storage-Only Server and AWS-Aligned `float32` Contract:**
   - SnowyS3 performs zero inference, zero outbound embedding calls, and zero document parsing. Callers and external sidecars supply precomputed `float32` vectors (`dimension` `1..4096`, `distance_metric` `cosine` | `euclidean`, immutable `non_filterable_metadata_keys`, `40 KiB` metadata cap, atomic batch validation up to `500` items).
   - No user-facing quantization knobs in v1; internal storage optimizations remain transparent behind the `float32` API.
   - Queries support AWS-aligned metadata pre-filtering (`$eq`, `$ne`, `$gt`, `$gte`, `$lt`, `$lte`, `$in`, `$nin`, `$startsWith`, `$and`, `$or`, implicit equality) compiled to bound SQLite JSON paths with `json_type()` strictness, plus an optional `max_distance` cutoff.
   - Forward-compatible seams (`index_mode: "standard"` -> future `"enhanced"` FTS5 BM25+RRF over metadata keys; opaque `key` + optional `object_key`) preserve clean drop-in paths for v2 hybrid search and a future AWS `s3vectors` facade.
3. **Control-Plane Bearer RBAC, Bounded Guards, and Lifecycle Coupling:**
   - All v1 vector endpoints live under `/snowy/api/v1/buckets/{bucket}/vectors/indexes*` (Control-Plane Bearer auth only, `.Limits(web.Limits{Body: 32 << 20})` on `/put`), inheriting `bucket_grants` (`manage`/owner/`admin`, `read`, `write`, `delete`, `list`; `auditor` index metadata `GET` only) and Control-Plane audit/OpenAPI/bounded metrics conventions.
   - Persistent vectors stay separate from S3 `bucket.max_bytes`/`max_objects` and are guarded by `disk_min_free_bytes` (`507`) on `VectorsDir`.
   - Non-force `DeleteBucket` rejects buckets whose indexes still hold `> 0` vectors (`409 BucketNotEmpty`) while auto-dropping empty indexes (`?force=true` drops all); permanent S3 object/version deletion and lifecycle expiration trigger best-effort async cleanup matching optional `object_key` (+ `version_id`); boot and `snowy restore` prune indexes whose `(bucket_id, bucket_name)` no longer matches `db/snowy.sqlite`.

## Consequences

- **Zero External Dependencies & Full Portability:** Ships inside the existing `CGO_ENABLED=0` static binary across all six OS/arch targets with ~275 KiB overhead (requiring `sqlite-vec`'s MIT notice alongside Apache-2.0 and ruling out `modernc.org/sqlite.RegisterPageCache`, which SnowyS3 does not use).
- **Zero Impact When Unused:** Installations that never create vector indexes never create `vectors/vectors.sqlite`, run zero extra migrations on `db/snowy.sqlite`, and incur zero S3 hot-path overhead.
- **Homelab-Right Performance Profile:** Scalar pure-Go `vec0` scans deliver interactive latency for typical per-bucket homelab scales (~1k–100k vectors/index) without RAM-heavy HNSW graphs, while keeping the door open for transparent internal quantization/ANN optimization or v2 FTS5 hybrid search without API breakage.
- **Explicit Best-Effort Async Cleanup Trade-Off:** Matching SnowyS3's in-memory webhook dispatcher, async object-delete vector cleanup never stalls S3 deletes; an unclean `SIGKILL` could drop an in-flight cleanup item, which callers can overwrite or delete idempotently via `/put` or `/delete`.
