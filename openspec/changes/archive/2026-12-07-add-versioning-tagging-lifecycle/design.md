# Design

## Context

See `proposal.md` for motivation. SnowyS3 `v0.1.0` shipped unversioned object storage with forward-compatible schema seams already in `database/migrations/0002_01_01_000000_create_storage_tables.go`: `objects` already carries `version_id` (`DEFAULT 'null'`), `is_latest` (`DEFAULT true`), `UNIQUE(bucket_id, key, version_id)`, and `INDEX(bucket_id, is_latest, key)`. All storage writes run metadata-only SQLite transactions via `db.From(ctx)` behind an in-process writer gate, `cas` uses per-digest locking (`digestLock`) with reference-counted eager unlink, and `filetree` stores plain files at `buckets/{bucket}/{key}` through `os.Root` with zero per-object sidecars.

## Goals / Non-Goals

**Goals:**
- Upgrade `v0.1.0` SQLite databases forward with a single additive migration (`0004`) requiring zero downtime or table rewrites.
- Deliver S3 Object HTTP header persistence, Object/Bucket Tagging, and Bucket Lifecycle rules uniformly across `cas`, `filetree`, and `memory`.
- Deliver full AWS-compatible Object Versioning (including delete markers, `ListObjectVersions`, and version-aware tagging/copy/delete/restore/scrubbing) on `cas` and `memory` without weakening `filetree`'s pure POSIX layout or quota invariants.
- Keep lifecycle execution bounded-batch so background expirations never stall concurrent S3 traffic on single-writer SQLite, while offering an on-demand Control-Plane dry-run trigger for safe operator verification.

**Non-Goals:**
- Object versioning on `filetree` buckets (explicitly rejected with `400 InvalidBucketState` to avoid sidecar directories or hidden version files).
- Storage-class lifecycle transitions (`Transition`, `NoncurrentVersionTransition` — explicitly rejected with `501 NotImplemented`).
- Object Lock / Legal Hold / WORM retention, bucket replication, or cross-bucket inventory exports.

## Decisions

1. **Single Additive Schema Migration (`0004`):**
   - Extend `buckets` (`versioning_status` CHECK `IN ('unversioned','enabled','suspended')` default `'unversioned'`, `tags_json` default `'{}'`, `lifecycle_json` nullable), `objects` (`is_delete_marker` default `false`, `noncurrent_since` nullable timestamp, `tags_json` default `'{}'`, `cache_control`, `content_disposition`, `content_encoding`, `content_language`, `expires_at_http`), and `multipart_uploads` (`tags_json` default `'{}'` plus the five HTTP header columns).
   - Add `INDEX(bucket_id, key, created_at DESC, id DESC)` on `objects` to serve `ListObjectVersions` (newest-first per key) and lifecycle noncurrent scans without sorting full tables.
   - *Alternative rejected:* Separate normalized `object_tags` / `bucket_tags` join tables. Because S3 caps object tags at 10 and bucket tags at 50, JSON columns (`tags_json`) avoid extra join overhead on every `GetObject`/`HeadObject`/lifecycle filter evaluation while staying compact in SQLite and RAM.

2. **Object Versioning Scoped to `cas` and `memory`; `filetree` Explicitly Rejected:**
   - `PutBucketVersioning` returns S3 XML `400 InvalidBucketState` on `filetree` buckets.
   - *Alternative rejected:* Storing historical versions in `.snowy-versions/` sidecar folders inside `buckets/{bucket}/`. Sidecars break `filetree`'s core promise—plain POSIX directories browsable over SMB/NFS/rsync without hidden storage metadata—and complicate `--watch` and `bucket scan` drift reconciliation.
   - Object Tagging, Bucket Tagging, persisted HTTP headers, and Bucket Lifecycle live in SQLite metadata rows and work cleanly across all three backends without writing sidecars to `filetree`.

3. **Opaque URL-Safe Version IDs, Delete Markers, and Exact `noncurrent_since`:**
   - When a bucket is `Enabled`, writes generate unique URL-safe opaque `version_id` tokens (e.g., base64url UUIDv7/random tokens). When `Unversioned` or `Suspended`, writes use literal `"null"`, replacing any existing `"null"` version on `Suspended` buckets per AWS S3.
   - Unversioned `DeleteObject` / `DeleteObjects` on `Enabled`/`Suspended` buckets insert a delete marker row (`is_delete_marker = true`, `size = 0`, zero `object_segments`), demoting any prior `is_latest = true` row and stamping its `noncurrent_since`.
   - Permanent delete (`?versionId=...`) of the latest version or latest delete marker promotes the next newest remaining row (by `created_at DESC, id DESC`) to `is_latest = true` and clears its `noncurrent_since` inside the same metadata transaction.
   - Stamping `noncurrent_since` at transition time guarantees exact `NoncurrentDays` lifecycle evaluation without scanning sibling versions to reconstruct when a version ceased being current.

4. **Version-Aware Quota Accounting & `RenameObject` Boundary:**
   - Noncurrent versions count toward both `logical_bytes` and `object_count`, closing the quota-bypass loophole of repeatedly overwriting a single key on a versioned bucket.
   - Delete markers count as `0` toward `logical_bytes` and `1` toward `object_count`, preventing unbounded delete-marker spam under `max_objects`.
   - Non-force `DeleteBucket` rejects any bucket containing current versions, noncurrent versions, delete markers, or active multipart uploads (`409 BucketNotEmpty`). Control-Plane `DELETE /snowy/api/v1/buckets/{bucket}?force=true` purges all of them atomically.
   - `RenameObject` is rejected with `400 InvalidBucketState` on `Enabled` and `Suspended` buckets because renaming a key with multi-version history and delete markers breaks single-key atomic rename semantics. `snowy s3 mv` transparently falls back to `CopyObject` + `DeleteObject` upon receiving `400 InvalidBucketState`.

5. **Tag Validation, HTTP Headers, and RBAC:**
   - Shared tag parser/validator in `internal/s3/` enforces S3 limits (max 10 object tags, max 50 bucket tags, unique keys `1..128`, values `0..256`, S3 tag charset; `400 InvalidTag`) and fuzz-tests both XML `<Tagging>` payloads and query-encoded `x-amz-tagging` headers.
   - Object tagging maps to existing capabilities (`read` for `GetObjectTagging`, `write` for `Put/DeleteObjectTagging`); bucket tagging and lifecycle configuration restrict access to `admin` and the bucket owner (`403 AccessDenied`).
   - Standard HTTP headers (`Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, `Expires`) persist on `objects` and `multipart_uploads`, flow through `CopyObject` per `MetadataDirective` (`COPY` default vs `REPLACE`), and yield to `response-*` query overrides on `GetObject`.

6. **Bounded-Batch Scheduled & On-Demand Lifecycle Engine (`internal/lifecycle/`):**
   - A single reusable evaluator runs both from the scheduled job (`jobs/evaluate_bucket_lifecycle.go`, wired in `commands/schedule.go` via `--lifecycle-interval`, mapped 1:1 to `SNOWY_SERVER_LIFECYCLE_INTERVAL` per `cli-and-config`, default `1h`, `0` disables) and from `POST /snowy/api/v1/buckets/{bucket}/lifecycle/run` (with `?dry_run=true`, owner/`admin` RBAC, OpenAPI 3.1 parity).
   - Evaluates rules in bounded batches per bucket so each SQLite write transaction stays short and yields to concurrent S3 traffic.
   - Exports bounded-label Prometheus counters (`snowy_lifecycle_runs_total`, `snowy_lifecycle_expired_objects_total`, `snowy_lifecycle_expired_versions_total`, `snowy_lifecycle_aborted_multiparts_total`), pruning bucket-labeled series when a bucket is deleted.

7. **Staged Four-PR Rollout (`4A` -> `4D`):**
   - `PR 4A`: Migration `0004`, S3 Object HTTP header persistence, Object & Bucket Tagging, `?tagging` allowlist, OpenSpec proposal + 4A canonical spec sync + Phase 4 ADR.
   - `PR 4B`: Object Versioning (`cas` & `memory`), delete markers, `ListObjectVersions`, version-aware tagging/quotas/scrubber/sweeper/restore, `RenameObject` rejection.
   - `PR 4C`: Bucket Lifecycle API, `internal/lifecycle/` evaluator, scheduled job, Control-Plane `lifecycle/run` + OpenAPI + Prometheus metrics.
   - `PR 4D`: CLI extensions (`--version`/`-v`, `bucket versioning|lifecycle`, `s3` versioning/tagging/`mv` fallback), Ceph `s3-tests` & Tigris conformance ratchet, Hugo docs & `README.md`, canonical spec sync & OpenSpec archive.

## Risks / Trade-offs

- **Risk:** Large versioned buckets could hold SQLite write locks during lifecycle sweeps → **Mitigation:** Paginate candidate scans and execute deletions in bounded batches (re-checking state per batch) so S3 writes interleave cleanly.
- **Risk:** Deleting a CAS blob during overwrite or lifecycle expiration could race with concurrent uploads or noncurrent versions → **Mitigation:** Reuse `digestLock(sha256)` and reference counts over all `object_segments` (current and noncurrent) plus active multipart part rows.
- **Risk:** `filetree` `bucket scan` or `--watch` re-indexing an existing file could unintentionally wipe SQLite-stored tags or HTTP headers → **Mitigation:** Preserve `tags_json` and HTTP header columns on in-place metadata updates during scan/watch refreshes; clear only when a file is deleted and pruned.
- **Risk:** Conformance test teardown (`nuke_bucket`) fails with `409 BucketNotEmpty` on versioned buckets → **Mitigation:** Update `tests/conformance/snowy_s3tests_plugin.py` in PR 4D to enumerate and permanently delete all versions and delete markers via `list_object_versions` (with `list_objects_v2` fallback for unversioned/`filetree` buckets).

## Migration Plan

1. Deploy `v0.2.0` binary; startup automatically runs additive migration `0004` against existing `v0.1.0` SQLite databases.
2. Existing buckets remain `unversioned` with empty tags and no lifecycle rules, preserving full backward compatibility for existing clients.
3. Rollback: Operators taking the pre-upgrade online SQLite snapshot (`snowy backup create`) can restore cleanly via `snowy restore <snapshot>` if downgrading before enabling versioning.
