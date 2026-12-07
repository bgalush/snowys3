# Object Versioning, Quota Accounting, RenameObject, and Lifecycle Engine Boundaries

Status: Accepted

Related: [S3 Protocol](../../openspec/specs/s3-protocol/spec.md), [Storage Buckets](../../openspec/specs/storage-buckets/spec.md), [Storage CAS](../../openspec/specs/storage-cas/spec.md), [Storage Filetree](../../openspec/specs/storage-filetree/spec.md), [Storage Quotas and Integrity](../../openspec/specs/storage-quotas-and-integrity/spec.md), [Control Plane and Observability](../../openspec/specs/control-plane-and-observability/spec.md), [SQLite Concurrency and Storage Locking](./2026-12-06-sqlite-concurrency-and-storage-locking.md)

## Problem Statement

Extending SnowyS3 from unversioned `v0.1.0` storage to S3 Object Versioning, Tagging, and Bucket Lifecycle creates four architectural tension points across SnowyS3's storage backends and single-writer pure-Go SQLite engine:

1. Whether `filetree` buckets can support multiple versions per key without breaking their plain POSIX `buckets/{bucket}/{key}` guarantee.
2. How noncurrent versions and delete markers should be accounted against `max_bytes` and `max_objects` quotas without enabling quota bypass or marker-spam denial of service.
3. Whether `RenameObject` (`PUT ?renameObject`) remains well-defined once a key can own historical versions and delete markers.
4. How automated lifecycle expiration should execute on single-writer SQLite without stalling concurrent S3 traffic or exposing operators to blind destructive sweeps.

## Context

- SnowyS3 exposes three immutable bucket kinds: `cas` (content-addressable deduplicated blobs), `filetree` (plain POSIX directory trees browsable over SMB/NFS/rsync), and `memory` (in-RAM CAS).
- `cas` and `memory` decouple `(bucket_id, key, version_id)` metadata rows from immutable content-addressed blobs, so multiple versions of one key naturally share deduplicated blobs without filesystem collisions.
- `filetree` maps keys 1:1 to `buckets/{bucket}/{key}` inside an `os.Root` jail with zero per-object sidecar files and supports out-of-band discovery via `bucket scan` and `--watch`.
- All persistent storage metadata shares one pure-Go SQLite database (`modernc.org/sqlite`) behind a metadata-only transaction discipline and in-process writer gate.

## Options Considered

1. **Universal versioning across all backends via `.snowy-versions/` sidecars on `filetree`:** Rejected because sidecar trees violate `filetree`'s core POSIX simplicity promise, leak internal storage structure to SMB/rsync users, and create ambiguous drift semantics when external tools edit or delete files under `--watch` or `bucket scan`.
2. **Exclude noncurrent versions or delete markers from bucket quotas:** Rejected because excluding noncurrent versions allows tenants to store arbitrary bytes under a `max_bytes` cap by overwriting one key repeatedly, and excluding delete markers allows unbounded SQLite row growth under `max_objects`.
3. **Permit `RenameObject` on versioned buckets (moving only latest or moving full history):** Rejected because moving only the latest version silently orphans history under the old key while moving full version history breaks `RenameObject`'s single-object precondition semantics and diverges from S3 directory-bucket expectations.
4. **Full-bucket blocking lifecycle sweep or cron-only execution without dry-run:** Rejected because single-transaction sweeps over large buckets starve concurrent S3 writes on SQLite, and cron-only execution without dry-run makes verifying complex tag/prefix/size lifecycle rules risky for operators.
5. **Backend-scoped versioning (`cas`/`memory` only), strict version/marker quota accounting, `RenameObject` rejection on versioned buckets, and a bounded-batch scheduled + on-demand dry-run lifecycle engine:** Preserves `filetree`'s POSIX invariant, closes quota loopholes, keeps rename semantics atomic and unambiguous, and keeps SQLite write latency bounded.

## Decision

SnowyS3 adopts the following Phase 4 architectural boundaries:

1. **Strict `filetree` Unversioned POSIX Invariant:** Object Versioning (`Unversioned` -> `Enabled` <-> `Suspended`) is supported exclusively on `cas` and `memory` buckets. `PutBucketVersioning` on a `filetree` bucket returns S3 XML `400 InvalidBucketState`, preserving pure `buckets/{bucket}/{key}` storage with zero sidecars. Object Tagging, Bucket Tagging, persisted HTTP headers, and Bucket Lifecycle rules store their state in SQLite metadata rows and work across all three backends (`cas`, `filetree`, `memory`).
2. **Quota Accounting for Noncurrent Versions and Delete Markers:** Noncurrent object versions count toward both `logical_bytes` and `object_count`. Delete markers count as `0` bytes toward `logical_bytes` and `1` toward `object_count`. Non-force `DeleteBucket` requires zero object versions, zero delete markers, and zero active multipart uploads (`409 BucketNotEmpty`), while Control-Plane `DELETE /snowy/api/v1/buckets/{bucket}?force=true` purges all versions, delete markers, tags, and multipart uploads.
3. **`RenameObject` Rejection on Versioned Buckets:** `PUT /{bucket}/{dst}?renameObject` is rejected with `400 InvalidBucketState` whenever a bucket's versioning status is `Enabled` or `Suspended`, keeping `RenameObject` strictly atomic on unversioned buckets. The `snowy s3 mv` client transparently falls back to `CopyObject` + `DeleteObject` upon receiving `400 InvalidBucketState`.
4. **Bounded-Batch Scheduled + On-Demand Dry-Run Lifecycle Engine:** Lifecycle rules execute through one shared bounded-batch evaluator invoked both by a configurable periodic job (`--lifecycle-interval`, default `1h`, `0` disables) and by an owner/`admin`-only Control-Plane endpoint (`POST /snowy/api/v1/buckets/{bucket}/lifecycle/run`, supporting `?dry_run=true`). Demoting a current version stamps `noncurrent_since` directly on the `objects` row so `NoncurrentDays` evaluation is exact without sibling scans. Unsupported storage-class transitions (`Transition`, `NoncurrentVersionTransition`) fail fast with `501 NotImplemented`.

## Consequences

- `filetree` buckets remain clean, human-browsable POSIX directories with zero hidden version sidecars while still gaining tagging, HTTP header persistence, and automated lifecycle expiration.
- Multi-tenant quotas cannot be bypassed via version overwrites or delete-marker flooding, and CAS deduplication continues to preserve physical disk efficiency even when logical quotas count every version.
- Operators can safely validate lifecycle rules via `?dry_run=true` before enabling scheduled sweeps, and bounded batch pagination keeps SQLite write transactions short under concurrent S3 load.
- Clients requiring atomic `RenameObject` must keep the target bucket unversioned, whereas `snowy s3 mv` handles versioned buckets seamlessly via copy+delete fallback.
