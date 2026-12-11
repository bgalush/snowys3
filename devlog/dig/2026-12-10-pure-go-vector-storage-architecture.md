# Pure-Go Vector Storage and Semantic Search Architecture (`modernc.org/sqlite/vec`)

Related: [SQLite Concurrency and Storage Locking](../adr/2026-12-06-sqlite-concurrency-and-storage-locking.md), [Top-Level HTTP Boundary and Proxy Isolation](../adr/2026-12-06-top-level-http-boundary-and-proxy-isolation.md), [Outbound Webhooks and In-Memory Delivery](../adr/2026-12-08-webhooks-ssrf-and-in-memory-delivery.md), [Storage Buckets](../../openspec/specs/storage-buckets/spec.md), [Auth Principals and RBAC](../../openspec/specs/auth-principals-and-rbac/spec.md), [Control Plane and Observability](../../openspec/specs/control-plane-and-observability/spec.md), [CLI and Config](../../openspec/specs/cli-and-config/spec.md), [S3 Protocol](../../openspec/specs/s3-protocol/spec.md)

## Question

Can SnowyS3 support built-in vector storage and semantic/hybrid search over stored objects while preserving its core invariants—single static binary (`CGO_ENABLED=0` across Linux, macOS, and Windows `amd64`/`arm64`), zero external runtime dependencies, non-blocking S3 data-plane I/O, and no embedded ML inference runtime? Specifically:

1. Are there mature pure-Go (`CGO_ENABLED=0`) vector search primitives we can build on without writing and maintaining a custom storage/indexing engine?
2. What is the real-world latency, throughput, recall, disk size, and binary-size cost of pure-Go `modernc.org/sqlite/vec` across homelab scale (10k–250k vectors)?
3. How does a single-database model (all vectors in one SQLite DB, bucket isolation enforced in the DB) compare to putting vectors in `db/snowy.sqlite` or splitting into per-bucket databases?
4. Where should embedding generation live (server vs. external Compose sidecar vs. CLI query helper)?

## Approach

1. Audited SnowyS3's current dependency tree (`go.mod`, `v0.8.0`, commit `a1cf9d4`), storage layout (`internal/storage/layout/layout.go`), Control-Plane routing (`routes/api.go`), RBAC model (`openspec/specs/auth-principals-and-rbac/spec.md`), and outbound webhook/notification architecture (`devlog/adr/2026-12-08-webhooks-ssrf-and-in-memory-delivery.md`).
2. Surveyed pure-Go (`CGO_ENABLED=0`) vector indexing and SQLite vector libraries (`modernc.org/sqlite/vec`, `coder/hnsw`, `chromem-go`, `blevesearch/bleve`) and inspected `modernc.org/sqlite@v1.62.0/vec/` directly in the Go module cache to verify OS/architecture coverage, extension registration behavior, and licensing.
3. Ran a standalone `CGO_ENABLED=0` Go benchmark suite against `modernc.org/sqlite v1.62.0` + `modernc.org/sqlite/vec` (`sqlite-vec` v0.1.9) on Apple M4 (`darwin/arm64`, `go1.27.5`), measuring:
   - Stripped and unstripped binary size delta with vs. without `_ "modernc.org/sqlite/vec"`.
   - `vec0` schema semantics: `PARTITION KEY`, `float[N]`, `int8[N]`, `bit[N]`, `DELETE`/`UPDATE` lifecycle, chunk slot reuse, multi-bucket `IN (...)` behavior, and metadata pre-filtering vs. post-filtering.
   - Query latency (median/p95 across 15 warm queries after 2 warmups, `k=10`), batched insert throughput (1,000-row transactions, WAL mode, `synchronous=NORMAL`, compact little-endian binary BLOBs), DB file sizes after `wal_checkpoint(TRUNCATE)`, and `VACUUM INTO` snapshot times across 10k–250k vectors (10 equal buckets `b0`..`b9`) for 768d `float32`, 768d `int8`, 768d `bit` + `float32` two-stage rescore, 1536d `float32`, selective JSON metadata filtering, and hybrid FTS5 BM25 + `vec0` + RRF.
   - Top-10 recall (`recall@10`) of `int8` (per-vector max-abs scaling vs. `vec_quantize_int8(..., 'unit')`) and two-stage `bit` Hamming + `float32` rescore across uncorrelated, moderately clustered, and strongly clustered 768d unit vectors.

## Findings

### 1. Pure-Go Dependency Audit: `modernc.org/sqlite/vec` Is Already in `go.mod`

Inspecting `modernc.org/sqlite@v1.62.0` (already pinned in `go.mod`) revealed that **`modernc.org/sqlite/vec`**—a CGo-free, `ccgo`-transpiled build of Alex Garcia's `sqlite-vec` `v0.1.9`—is already present in SnowyS3's dependency tree with **zero new external modules**:

- **Platform parity:** Ships pure-Go targets covering all 6 SnowyS3 release platforms (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, and `windows/arm64` via `vec_windows.go`'s `//go:build windows && (amd64 || arm64)`).
- **Registration & page-cache caveat:** Blank-importing `_ "modernc.org/sqlite/vec"` calls `sqlite3_auto_extension` during `init()`, making `vec0` virtual tables and `vec_*` SQL functions available on every SQLite connection. Doing so rules out `modernc.org/sqlite.RegisterPageCache`; verified unused in both SnowyS3 and `go.laravel.com@v0.2.0`.
- **Licensing:** `sqlite-vec` is dual-licensed MIT/Apache-2.0 (bundled in `modernc.org/sqlite` under MIT); binary distributions must include its MIT attribution notice alongside SnowyS3's Apache-2.0 license.
- **No SIMD in transpiled Go:** `vec_debug()` reports empty build flags—`float32` and `int8` cosine distances execute scalar Go loops (no AVX2/NEON). Crucially, `bit[N]` Hamming distance uses `uint64` XOR + `libc.X__builtin_popcountl` (12 iterations for 768 bits instead of 768 scalar float iterations).

Other pure-Go candidates evaluated:

| Candidate | Pure Go (`CGO=0`)? | Strengths | Why Secondary / Rejected for v1 |
| :--- | :--- | :--- | :--- |
| **`modernc.org/sqlite/vec`** | Yes (already in `go.mod`) | Single-file ACID with FTS5 + SQL metadata, `PARTITION KEY`, zero new deps, +275 KiB stripped | Exact brute-force scan (no HNSW/IVF ANN yet); scalar Go loops for `float32`/`int8` |
| **`github.com/coder/hnsw`** | Yes | Fast pure-Go HNSW graph + binary `Export`/`Import` | In-memory graph (~1.5–2× raw vector RAM); still needs SQLite for metadata/durability/filtering; better as an optional post-v1 accelerator if single-bucket indexes exceed ~250k+ vectors |
| **`github.com/philippgille/chromem-go`** | Yes | Zero-dep embedded Chroma-like API | In-memory-first; duplicates persistence and filtering already solved more cleanly by SQLite + FTS5 |
| **`blevesearch/bleve` (`-tags=vectors`)** | **No** (FTS only; vectors require **CGO + FAISS C++**) | Mature hybrid search | Violates `CGO_ENABLED=0` single-static-binary invariant |

### 2. Binary Size Delta (`CGO_ENABLED=0`, `go1.27.5`, `darwin/arm64`)

| Build | Without `sqlite/vec` | With `sqlite/vec` | Delta |
| :--- | ---: | ---: | ---: |
| Unstripped | 9,954,498 B (9.49 MiB) | 10,385,234 B (9.90 MiB) | **+420.6 KiB (+4.3%)** |
| Stripped (`-ldflags="-s -w"`) | 6,470,290 B (6.17 MiB) | 6,751,554 B (6.44 MiB) | **+274.7 KiB (+4.3%)** |

### 3. Empirical Benchmark Matrix (`modernc.org/sqlite/vec` v0.1.9 on Apple M4)

All tests used WAL mode, `PRAGMA synchronous=NORMAL`, `PRAGMA busy_timeout=5000`, 10 equal buckets (`b0`..`b9`) via `bucket_id TEXT PARTITION KEY`, 1,000-row insert transactions, compact little-endian binary `[]byte` vectors, and `k = 10`.

#### A. 768d `float32` Cosine (10k → 250k)

| Total `N` (per bucket) | Insert (vec/s) | DB Size | Single-Bkt med / p95 | Global (All 10) med / p95 | 3-Bkt `CTE IN` med / p95 | 3-Bkt Parallel (3g) med / p95 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **10k** (1k/bkt) | 2.01 s (4,976) | 30.34 MiB | 0.81 / 0.94 ms | 8.58 / 8.68 ms | 2.45 / 2.60 ms | 1.49 / 1.64 ms |
| **50k** (5k/bkt) | 10.02 s (4,992) | 151.39 MiB | 4.14 / 4.40 ms | 43.43 / 43.63 ms | 13.05 / 13.63 ms | 6.84 / 6.99 ms |
| **100k** (10k/bkt) | 19.98 s (5,004) | 302.66 MiB | 8.66 / 9.03 ms | 87.00 / 93.29 ms | 26.47 / 26.75 ms | 13.43 / 13.76 ms |
| **250k** (25k/bkt) | 50.97 s (4,905) | 756.61 MiB | 22.03 / 22.61 ms | 218.78 / 220.54 ms | 65.98 / 67.22 ms | 32.72 / 34.60 ms |

- Linear scan cost: **~0.87 ms per 1,000 scanned vectors** (~1.15M 768d cosine evals/sec/core). Storage overhead over raw `float32` payload is only **3.3%**.

#### B. 1536d `float32` Cosine (10k → 100k)

| Total `N` (per bucket) | Insert (vec/s) | DB Size | Single-Bkt med / p95 | Global (All 10) med / p95 | 3-Bkt `CTE IN` med / p95 | 3-Bkt Parallel (3g) med / p95 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **10k** (1k/bkt) | 4.26 s (2,347) | 60.45 MiB | 1.66 / 1.83 ms | 17.81 / 18.12 ms | 5.35 / 5.43 ms | 3.08 / 3.22 ms |
| **50k** (5k/bkt) | 21.37 s (2,340) | 301.64 MiB | 8.97 / 9.09 ms | 90.29 / 92.40 ms | 27.41 / 27.64 ms | 14.09 / 14.37 ms |
| **100k** (10k/bkt) | 43.19 s (2,315) | 603.11 MiB | 18.15 / 18.48 ms | 180.79 / 182.95 ms | 54.66 / 55.29 ms | 27.88 / 28.25 ms |

#### C. Quantized 768d: `int8` Cosine vs. Two-Stage `bit[768]` Hamming + `float32` Rescore

| Mode (768d) | Total `N` | Insert (vec/s) | DB Size (`vec0` / total) | Single-Bkt med / p95 | 3-Bkt med / p95 | Global (All 10) med / p95 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`int8` cosine** | 50k | 2.54 s (19,711) | 38.67 MiB | 2.81 / 2.92 ms | 3.62 / 3.71 ms (3g) | 28.81 / 29.20 ms |
| **`int8` cosine** | 100k | 5.08 s (19,671) | 77.29 MiB | 5.66 / 5.75 ms | 7.15 / 7.33 ms (3g) | 57.61 / 58.51 ms |
| **`int8` cosine** | 250k | 12.95 s (19,303) | 193.26 MiB | 14.41 / 14.87 ms | 17.54 / 17.72 ms (3g) | 144.39 / 146.87 ms |
| **`bit` + `f32` rescore (top-100 → 10)** | 100k | 1.58 s (63,441) | 11.64 / 403.23 MiB\* | **1.31** / 1.46 ms | **3.67** / 3.80 ms | **11.04** / 11.13 ms |
| **`bit` + `f32` rescore (top-100 → 10)** | 250k | 3.96 s (63,185) | 29.13 / 1,008.14 MiB\* | **2.93** / 3.09 ms | **8.59** / 8.85 ms | **27.51** / 27.63 ms |

*\*Page-size note:* At SQLite's default `page_size=4096`, storing 3,072-byte `float32` blobs in a companion B-tree table wastes ~1 KiB per page (391 MiB vs. 293 MiB raw at 100k). Creating `vectors.sqlite` with `PRAGMA page_size=16384` (or `32768`) eliminates this ~33% B-tree slack; alternatively, rescoring against per-vector max-abs `int8` blobs cuts companion storage ~4×.

- **Key performance insight:** Two-stage `bit[768]` + `float32` rescore is **7.9× faster** than `float32` `vec0` (and keeps the hot scanned index to just **11.6 MiB per 100k vectors / ~116 MiB per 1M vectors**), because Stage 1 scans compact 96-byte bit-vectors using 64-bit `popcount` and Stage 2 rescores only 100 candidate blobs (**~0.2–0.3 ms**). On modest homelab x86/ARM CPUs (typically ~1.5–2.5× slower than Apple M4), this keeps 250k-vector global search well under ~70 ms.

#### D. Quantization `recall@10` vs. Exact `float32` (768d, 10k vectors, 25 queries)

| Dataset Regime (avg top-1 cos sim) | `int8` (per-vec max-abs) | `int8` (`vec_quantize_int8 'unit'`) | `bit→f32` (top-100) | `bit→f32` (top-200) | `bit→f32` (top-500) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Uncorrelated white noise (0.142) | **99.2%** | 83.6% | 45.2% | 58.0% | 72.4% |
| Moderate semantic clusters (0.572) | **99.6%** | 90.8% | **100.0%** | **100.0%** | **100.0%** |
| Strong semantic clusters (0.793) | **98.0%** | 86.0% | **100.0%** | **100.0%** | **100.0%** |

- **Critical `int8` finding:** Do **not** use `vec_quantize_int8(..., 'unit')` for 768d+ unit embeddings—individual coordinates cluster within `[-0.15, +0.15]`, wasting ~3 bits of dynamic range (83–91% recall). Per-vector max-abs scaling to `[-127, 127]` preserves exact cosine direction (`cos(c·a, d·b) = cos(a, b)`) and yields **98–99.6% `recall@10`**.

#### E. Arbitrary Metadata Filtering, Hybrid FTS5 + RRF, and `VACUUM INTO` (100k × 768d)

- **Selective JSON metadata filtering (within `b0`, 10k rows):**

| Strategy | 1% Selectivity (100 rows) | 10% Selectivity (1,000 rows) |
| :--- | ---: | ---: |
| `vec0` native metadata column (`cat = ?`) | 4.06 / 4.33 ms | 4.56 / 4.69 ms |
| `vec0` `chunk_id IN (SELECT ...)` + `bucket_id = 'b0'` | 4.22 / 4.45 ms | 4.84 / 5.17 ms |
| **Indexed `vector_chunks` (`json_extract`) + SQL `vec_distance_cosine()`** | **0.13 / 0.14 ms** | **1.73 / 1.90 ms** |

  Because `vec0` still loads all 10k partition chunk blobs (~4 ms I/O floor), pre-filtering a regular indexed table and scoring candidates with `vec_distance_cosine()` is **2.6×–31× faster** at low selectivity (≤20%) and supports arbitrary JSON predicates without altering `vec0` schema.

- **Hybrid FTS5 BM25 + `vec0` + RRF (100k chunks, 10k/bucket, external-content FTS5 indexing `bucket_id` + `content`):**
  - Insert (`chunks` + `chunks_fts` + `vec_chunks`): **4,530 chunks/s**, total DB **375.5 MiB** (+72.8 MiB over `vec0`-only).
  - Single-bucket top-50 FTS5 (**3.64 ms**) + top-50 `vec0` (**9.14 ms**): **13.03 ms** as one SQL CTE, or **9.30 ms** (p95 9.54 ms) via 2 concurrent WAL reader goroutines + Go RRF merge.
- **`VACUUM INTO` snapshot duration (100k × 768d):** **0.33 s** (`float32`, 913 MiB/s) / **0.09 s** (`int8`, 851 MiB/s).

### 4. Verified `sqlite-vec` (`vec0`) Quirks to Engineer Around

1. **Multi-bucket `PARTITION KEY IN (...)` returns `B × k` unsorted rows:** `WHERE bucket_id IN ('b0', 'b1', 'b2') AND embedding MATCH ? AND k = 10` *does* partition-prune, but SQLite invokes `xFilter` once per `IN` value and returns up to `k` rows *per bucket* without global sorting. Directly appending `ORDER BY distance LIMIT 10` (or wrapping in a plain subquery, which SQLite flattens) fails with `Only LIMIT or 'k =?' can be provided, not both`. **Required pattern:** wrap in `WITH per_b AS MATERIALIZED (...) SELECT chunk_id, distance FROM per_b ORDER BY distance LIMIT 10`, or fan out parallel WAL reader goroutines per bucket and merge in Go (~2× faster for ≥2 buckets).
2. **Typed binary BLOB wrappers required for `int8` and `bit`:** Raw `[]byte` works directly for `float[N]`, but fails for `int8[N]` and `bit[N]` unless wrapped in `vec_int8(?)` / `vec_bit(?)` on both `INSERT` and `MATCH`. `bit[N]` column definitions must also omit `distance_metric=` (Hamming is implicit; specifying `distance_metric=hamming` or `cosine` errors).
3. **Never filter on `+auxiliary` columns:** Predicates on `+meta_json` columns are silently **post-filtered** after top-`k`, returning fewer than `k` rows.
4. **Native `vec0` metadata columns reject `LIKE`:** Only `=`, `!=`, `<`, `<=`, `>`, `>=`, and `IN (...)` are permitted inside KNN queries.
5. **Lifecycle & slot reuse:** `DELETE` + re-`INSERT` works cleanly and reuses cleared slots in existing 1,024-row chunk bitmaps without chunk bloat; bulk `DELETE WHERE bucket_id = ?` reclaims empty chunk rows. `UPDATE` on `embedding` works in-place, while `UPDATE` on a `PARTITION KEY` fails (`UPDATE on partition key columns are not supported yet` → must `DELETE` + `INSERT`).
6. **Explicit PK hides `rowid`:** Declaring `chunk_id INTEGER PRIMARY KEY` on `vec0` hides `rowid`; pre-filter subqueries must use `chunk_id IN (SELECT ...)`.

### 5. Architectural Synthesis for SnowyS3

1. **Dedicated `vectors.sqlite` (not inside `db/snowy.sqlite`, not per-bucket DBs):**
   - Putting multi-hundred-MiB/multi-GiB embeddings inside `db/snowy.sqlite` would contend with S3 `PutObject`/`DeleteObject` on `WriterGate` and bloat `VACUUM INTO` metadata backups (violating the isolation boundary in [SQLite Concurrency and Storage Locking](../adr/2026-12-06-sqlite-concurrency-and-storage-locking.md)).
   - Using **one dedicated `vectors/vectors.sqlite`** (with optional `--vectors-dir` / `SNOWY_SERVER_VECTORS_DIR` split-volume override and `PRAGMA page_size=16384`) gives an independent WAL and writer lock, keeps `db/snowy.sqlite` tiny, avoids per-bucket file sprawl, and natively supports both single-bucket partition-pruned queries and cross-bucket RBAC-scoped semantic search in one database.
   - Because `vec0` fixes `(dimensions, metric)` per virtual table, the single `vectors.sqlite` can hold one shared `vector_chunks` + `vector_chunks_fts` table plus one `vec0` table per distinct embedding **space** (dimension/metric/quantization), each partitioned by `bucket_id`. A single-model homelab uses literally one `vec0` table across all buckets, while model migrations create a second table side-by-side with zero downtime.
2. **Storage-only server; external sidecar for ingestion; optional OpenAI URL in CLI:**
   - Keeping SnowyS3 strictly a vector/text store avoids bundling document parsers (PDF/Office/OCR), chunkers, or ML runtimes inside the static binary.
   - An official Docker Compose sidecar subscribes to SnowyS3's existing `?notification` webhooks (`s3:ObjectCreated:*` / `s3:ObjectRemoved:*`), extracts/chunks/embeds via Ollama/vLLM/OpenAI, and upserts vectors into SnowyS3.
   - Relegating optional OpenAI-compatible `/v1/embeddings` client config (`--embed-url` / profile config) strictly to the **`snowy` CLI** (e.g., `snowy vectors query --text "..."`) delivers one-command semantic search with zero server-side inference coupling.
3. **API surface fork:**
   - **Snowy-native bucket-linked API** (`/snowy/api/v1/vectors/...`) binds chunks directly to `(bucket, key, version_id, chunk_index)`, inherits SnowyS3's existing `bucket_grants` RBAC (zero duplicate ACLs), supports cross-bucket search, and enables automatic async cleanup when objects or buckets are deleted.
   - **AWS `s3vectors` protocol facade** (`POST /CreateVectorBucket`, `POST /PutVectors`, `POST /QueryVectors`, SigV4 service `s3vectors`) can remain an optional future layer backed by the same `vectors.sqlite` engine, without forcing AWS's separate vector-bucket concept onto Snowy-native bucket search.

### 6. Open Design Questions

1. **Primary API surface for v1:** Start with a Snowy-native bucket-linked Control-Plane API (`/snowy/api/v1/...`) + CLI, target AWS `s3vectors` wire compatibility directly, or build the internal `vectors.sqlite` engine to support Snowy-native first with clean seams for `s3vectors` later?
2. **Default storage/quantization mode:** Store canonical `float32` blobs + `bit[N]` index (fast 2-stage rescore at 10k–250k+ vectors, higher disk) vs. direct `float32` `vec0` (simplest, 8.7 ms/10k-bucket) vs. selectable per embedding space (`float32` | `int8` | `bit+float32`)?
3. **Bucket-deletion & object-deletion consistency:** Should `DeleteObject` / `RenameObject` / lifecycle sweeps / `DeleteBucket` enqueue best-effort async cleanup against `vectors.sqlite` (matching SnowyS3's non-blocking notification philosophy), or also expose a periodic reconciliation sweep?
4. **Feature gating & lazy creation:** Should `vectors.sqlite` be created lazily on first vector write (zero disk/RAM overhead when unused) or explicitly opt-in via a server flag?
5. **Backups & encryption:** Should `snowy backup` exclude `vectors.sqlite` by default (treating embeddings as derived/rebuildable) with an opt-in include flag, and should at-rest encryption of vector payloads/chunk text follow `SSE-S3` or rely on filesystem encryption?

## Sources

- SnowyS3 codebase (`v0.8.0`, commit `a1cf9d4`): `go.mod`, `internal/storage/layout/layout.go`, `routes/api.go`, `devlog/adr/2026-12-06-sqlite-concurrency-and-storage-locking.md`, `devlog/adr/2026-12-08-webhooks-ssrf-and-in-memory-delivery.md`
- `modernc.org/sqlite@v1.62.0` (`modernc.org/sqlite/vec`, `vec/patches.go`, `vec/vec_windows.go`, `vec_test.go`): bundled `sqlite-vec` `v0.1.9` pure-Go transpilation
- `sqlite-vec` documentation (partition keys, metadata columns, binary/scalar quantization): https://alexgarcia.xyz/sqlite-vec/
- Amazon S3 Vectors API & Hybrid Search documentation (`PutVectors`, `QueryVectors`, BM25 + RRF, SigV4 `s3vectors`): https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-vectors.html
- `github.com/coder/hnsw` (pure-Go HNSW fallback reference): https://github.com/coder/hnsw
