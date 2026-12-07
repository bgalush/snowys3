# Proposal

## Why

Following SnowyS3's `v0.1.0` unversioned release, real-world S3 workloads (backup tools, model/artifact registries, Terraform/CI caches, and multi-client workflows) require object version history with delete markers, object and bucket tagging, automated bucket lifecycle expiration, and persisted HTTP response headers (`Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, `Expires`). Delivering these Phase 4 (`v0.2.0`) capabilities closes the major remaining S3 compatibility gaps while preserving SnowyS3's single-binary pure-Go SQLite architecture and `filetree`'s pure POSIX layout invariant.

## What Changes

- **Additive Storage Schema (`0004`):** Add backward-compatible SQLite columns and indexes to `buckets` (`versioning_status`, `tags_json`, `lifecycle_json`), `objects` (`is_delete_marker`, `noncurrent_since`, `tags_json`, `cache_control`, `content_disposition`, `content_encoding`, `content_language`, `expires_at_http`, plus `(bucket_id, key, created_at DESC, id DESC)` index), and `multipart_uploads` (`tags_json` and HTTP header columns).
- **S3 Object HTTP Header Persistence (PR 4A):** Persist `Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, and `Expires` across `PutObject`, `CreateMultipartUpload`/`CompleteMultipartUpload`, `CopyObject` (`MetadataDirective=COPY|REPLACE`), `HeadObject`, and `GetObject` (with `response-*` query overrides taking precedence) across `cas`, `filetree`, and `memory`.
- **Object Tagging & Bucket Tagging (PR 4A):** Implement `?tagging` across `cas`, `filetree`, and `memory` for objects (`Get/Put/DeleteObjectTagging`, version-aware `?versionId=`, `x-amz-tagging` on `PutObject`/`CreateMultipartUpload`/`CopyObject`/`POST`, `x-amz-tagging-directive`, `x-amz-tagging-count` on `Get/HeadObject`, max 10 tags, RBAC `read`/`write`) and buckets (`Get/Put/DeleteBucketTagging`, max 50 tags, `404 NoSuchTagSet`, owner/`admin` RBAC).
- **Object Versioning on `cas` & `memory` (PR 4B):** Implement `Get/PutBucketVersioning` (`Unversioned` -> `Enabled` <-> `Suspended`; `400 InvalidBucketState` on `filetree` to preserve pure POSIX layout without sidecars), opaque URL-safe `version_id` generation, delete markers (`404` without `?versionId=`, `405 MethodNotAllowed` with `?versionId=` and `x-amz-delete-marker: true`), `ListObjectVersions` (`?versions`), versioned `Get`/`Head`/`Copy`/`Delete`/`DeleteObjects`/`Tagging`, quota counting of noncurrent versions (`logical_bytes` + `object_count`) and delete markers (`0` bytes + `1` `object_count`), `RenameObject` rejection (`400 InvalidBucketState`) on `Enabled`/`Suspended` buckets, and maintenance/restore compatibility.
- **Bucket Lifecycle Rules & Execution Engine (PR 4C):** Implement S3 `?lifecycle` (`Get/Put/DeleteBucketLifecycleConfiguration`, up to 1,000 rules, v2 `Filter` + legacy v1 `<Prefix>`, `Expiration`, `NoncurrentVersionExpiration`, `AbortIncompleteMultipartUpload`; `501 NotImplemented` for storage-class `Transition`/`NoncurrentVersionTransition`) across all three backends, a bounded-batch scheduled evaluator (`--lifecycle-interval`, default `1h`, `0` disables), on-demand Control-Plane trigger `POST /snowy/api/v1/buckets/{bucket}/lifecycle/run` (with `?dry_run=true`), and `snowy_lifecycle_*` Prometheus metrics.
- **CLI Extensions & Conformance Ratchet (PR 4D):** Add `snowy --version` / `-v`, `snowy bucket versioning`, `snowy bucket lifecycle`, `snowy s3 ls --versions`, `snowy s3 cp/stat/rm --version-id`, `snowy s3 cp --tags`, `snowy s3 rm --all-versions`, `snowy s3 tag`, automatic `snowy s3 mv` copy+delete fallback on versioned buckets, and ratchet Ceph `s3-tests` exclusions and Tigris passlist upward.

## Capabilities

### New Capabilities

### Modified Capabilities
- `s3-protocol`: Extend closed subresource allowlist (`tagging`, `versions`, `versionId`, `lifecycle`), add S3 Object HTTP header persistence, Object & Bucket Tagging, Object Versioning (`ListObjectVersions`, version-aware operations, delete markers, `RenameObject` rejection on versioned buckets), Bucket Lifecycle XML API, and update conformance verification gates.
- `storage-buckets`: Replace the v1 unversioned-only contract with `cas`/`memory` bucket versioning (`Unversioned` -> `Enabled` <-> `Suspended`) and `filetree` `400 InvalidBucketState` rejection, add additive `0004` schema columns (tags, lifecycle, versioning, HTTP headers), and extend `memory` RAM state for versions, delete markers, tags, and persisted HTTP headers.
- `storage-cas`: Extend CAS/memory object storage for multi-version rows, delete markers, `noncurrent_since` timestamps, version-aware eager unlink, zero-copy versioned `CopyObject`, and persisted tags/HTTP headers.
- `storage-filetree`: Explicitly enforce `filetree`'s unversioned POSIX invariant (rejecting `PutBucketVersioning` with `400 InvalidBucketState`) while supporting Object/Bucket Tagging, persisted HTTP headers, and Bucket Lifecycle evaluation on `filetree` buckets.
- `storage-quotas-and-integrity`: Account for noncurrent object versions (`logical_bytes` + `object_count`) and delete markers (`0` bytes + `1` `object_count`) in bucket quotas, enforce non-empty `DeleteBucket` across all versions/markers, keep CAS scrubber/sweeper and offline `snowy restore` version-aware, and add bounded-batch scheduled Bucket Lifecycle execution.
- `control-plane-and-observability`: Add `POST /snowy/api/v1/buckets/{bucket}/lifecycle/run` (with `?dry_run=true` and OpenAPI 3.1 parity), extend `DELETE /snowy/api/v1/buckets/{bucket}?force=true` to purge all versions/delete markers/tags, and export bounded-label `snowy_lifecycle_*` Prometheus metrics.
- `cli-and-config`: Add `--lifecycle-interval` (`SNOWY_SERVER_LIFECYCLE_INTERVAL`), global `snowy --version` / `-v`, `snowy bucket versioning|lifecycle`, and `snowy s3` versioning/tagging flags and `mv` copy+delete fallback.

## Impact

- `database/migrations/`, `models/`, `internal/storage/` (`types.go`, `backend.go`, `router.go`, `cas/`, `filetree/`, `memory/`, `quota/`)
- `internal/s3/` (`target.go`, `handler.go`, `headers.go`, `xml.go`, `bucket_handlers.go`, `object_handlers.go`, `multipart_handlers.go`, `post_handlers.go`, `auth.go`)
- `internal/lifecycle/`, `internal/maintenance/`, `internal/restore/`, `internal/metrics/`, `jobs/`, `commands/schedule.go`, `bootstrap/`
- `handlers/buckets/`, `routes/api.go`, `internal/openapi/openapi.json`
- `internal/cli/`, `tests/feature/`, `tests/integration/`, `tests/cli/`, `tests/conformance/`, `site/content/docs/`, `README.md`
