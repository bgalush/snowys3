# Storage Vectors Specification

## Purpose

Defines SnowyS3's pure-Go (`CGO_ENABLED=0`) per-bucket vector index storage engine backed by `modernc.org/sqlite/vec`, including persistent `vectors/vectors.sqlite` and ephemeral `memory`-bucket storage, strict `float32` validation, AWS-aligned metadata pre-filtering and similarity querying, and object/bucket lifecycle cleanup.

## ADDED Requirements

### Requirement: Per-Bucket Named Vector Indexes on Pure-Go SQLite
The system SHALL support multiple named vector indexes per bucket across `cas`, `filetree`, and `memory` buckets using `modernc.org/sqlite/vec` (`CGO_ENABLED=0`). Index names MUST follow resource slug rules (`2`–`63` chars `[a-z0-9-]`), persist immutable `data_type` (`float32`), `dimension` (`1..4096`), `distance_metric` (`cosine` | `euclidean`), `index_mode` (`standard`), and `non_filterable_metadata_keys`, and store each index in dedicated `idx_<id>_items` and `idx_<id>_vec` tables.

#### Scenario: Creating independent vector indexes on the same bucket and across buckets
- **WHEN** a bucket owner creates index `default` (`768`, `cosine`) and index `images` (`1536`, `euclidean`) on `cas` bucket `media`, and attempts to create a duplicate index named `default`
- **THEN** both distinct indexes succeed with isolated per-index tables and independent dimensions/metrics, while the duplicate creation fails with `409 Conflict`

#### Scenario: Deleting a vector index drops its tables immediately
- **WHEN** an authorized caller deletes vector index `images` on bucket `media`
- **THEN** the system drops `idx_<id>_items` and `idx_<id>_vec` inside a serialized transaction, removes the `vector_indexes` row, and subsequent reads of `images` return `404 Not Found`

### Requirement: Lazy Persistent `vectors/vectors.sqlite` and Ephemeral `:memory:` Isolation
For `cas` and `filetree` buckets, the system SHALL store vector indexes in a dedicated `vectors/vectors.sqlite` database (`PRAGMA page_size=16384`, WAL mode, independent `WriterGate`) initialized lazily on first persistent index creation without adding migrations to `db/snowy.sqlite`. For `memory` buckets, the system SHALL store index definitions and vectors exclusively in an in-RAM `:memory:` SQLite database performing zero disk writes and resetting on restart.

#### Scenario: Unused vector subsystem creates zero files on disk
- **WHEN** `snowy serve` runs against a fresh data directory and clients perform only standard S3 object operations without creating any persistent vector index
- **THEN** `vectors/vectors.sqlite` is not created on disk and S3 hot-path writes incur zero vector database overhead

#### Scenario: Memory bucket vector indexes remain purely in RAM and reset on restart
- **WHEN** a client creates a vector index and upserts vectors on a `memory` bucket and the server restarts
- **THEN** zero files are written under `vectors/` or `db/snowy.sqlite` for that index, and after restart the `memory` bucket has zero vector indexes and zero vectors

### Requirement: Strict Float32 Vector and Metadata Batch Validation
Vector upserts MUST accept up to `500` items per batch and validate every item upfront before mutating storage: rejecting invalid, oversized (`> 1024` B), NUL-containing, or duplicate in-batch `key`s; rejecting `len(vector) != dimension`, `NaN`/`±Inf`, or zero-norm `cosine` vectors; and capping object `metadata` JSON at `40 KiB` while storing optional `object_key`, `version_id`, and `content_hash`. Upserting an existing `key` MUST atomically replace its vector and metadata.

#### Scenario: Invalid item in batch rejects the entire upsert atomically
- **WHEN** a caller submits a 3-item upsert batch where item 1 is valid and item 2 has a mismatched dimension, a `NaN` component, a zero-norm vector on a `cosine` index, a duplicate `key`, or `> 40 KiB` metadata
- **THEN** the server rejects the entire request with `422 Unprocessable Entity` and inserts zero rows from that batch

#### Scenario: Re-upserting an existing key replaces its vector and metadata atomically
- **WHEN** a caller upserts key `doc-1#0` with vector A and metadata `{"rev": 1}` and later upserts `doc-1#0` with vector B and metadata `{"rev": 2}`
- **THEN** the index contains exactly one item for `doc-1#0` returning vector B's distance and `{"rev": 2}` on subsequent gets and queries

### Requirement: Similarity Querying with Optional Max Distance
Vector queries SHALL return up to `top_k` (`1..1000`, default `10`) nearest neighbors ordered by ascending `cosine` (`1 - cos`) or `euclidean` (standard L2 `sqrt`) distance, optionally dropping matches exceeding `max_distance` (`>= 0`; `<= 2` on `cosine`). Responses MUST honor `return_distance` and `return_metadata` toggles (both defaulting to `true`).

#### Scenario: Optional max_distance filters distant results after ranking
- **WHEN** a caller queries a `cosine` index with `top_k = 10` and `max_distance = 0.25` where 3 vectors have distance `<= 0.25` and 7 have distance `> 0.25`
- **THEN** the response returns only the 3 vectors with distance `<= 0.25` in ascending distance order

### Requirement: AWS-Aligned Metadata Pre-Filtering
Vector queries SHALL support structured JSON metadata pre-filtering (`$eq`, `$ne`, `$gt`, `$gte`, `$lt`, `$lte`, `$in`, `$nin`, `$startsWith`, `$and`, `$or`, and implicit equality) evaluated before top-K selection. The filter compiler MUST enforce `non_filterable_metadata_keys`, reject unknown operators or filters exceeding `100` predicates / depth `8` with `422`, bind all JSON paths and values as SQL parameters, and preserve strict JSON type equality.

#### Scenario: Selective metadata filter pre-filters accurately with strict JSON typing
- **WHEN** an index contains 200 vectors where only 5 match `{"$and": [{"category": "tax"}, {"approved": true}, {"path": {"$startsWith": "2026/"}}]}` (alongside a vector with `{"approved": 1}` and a vector with `{"path": "2026_other"}`) and a caller queries with `top_k = 10`
- **THEN** the query returns all 5 matching vectors in ascending distance order, excludes the `approved: 1` integer row and `2026_other` row, and treats `%`/`_` characters in `$startsWith` literally

#### Scenario: Filtering on a non-filterable metadata key is rejected
- **WHEN** an index is created with `non_filterable_metadata_keys: ["raw_text"]` and a caller queries with `filter: {"raw_text": "hello"}`
- **THEN** the server rejects the query with `422 Unprocessable Entity` while still storing and returning `raw_text` when `return_metadata` is enabled

### Requirement: Async Vector Cleanup on Permanent S3 Object Deletion
When an S3 object or version is permanently deleted (unversioned `DeleteObject`, permanent version delete, or lifecycle expiration), SnowyS3 SHALL non-blockingly enqueue a cleanup event to a bounded in-memory worker (`4096` capacity, drained on shutdown) removing vectors matching `(bucket_id, object_key, version_id)` and skipping unindexed buckets in `O(1)`. `PutObject` overwrites, versioned delete markers, and `RenameObject` MUST NOT delete vectors automatically.

#### Scenario: Permanent unversioned and versioned deletes remove linked vectors without blocking S3
- **WHEN** vectors in bucket `docs` carry `object_key: "report.pdf"` (with `version_id: "v1"` on a versioned bucket) and `report.pdf` is overwritten, given a delete marker, and later permanently deleted (via `DeleteObject` or lifecycle expiration)
- **THEN** the overwrite and delete marker leave the linked vectors intact, while the permanent deletion asynchronously removes the matching vectors (skipping unindexed buckets with zero SQLite work)
