# Proposal

## Why

Following SnowyS3's `v0.3.0` release (persisted flexible checksums, completed-object `?partNumber=N`, `GetObjectAttributes`, and `ListBuckets` pagination), immutable backup and ransomware-resilient workflows (such as `restic`, `kopia`, `rclone`, and compliance archives) require S3 Object Lock (WORM — Write Once, Read Many) protection. Delivering Phase 6 (`v0.4.0`) adds full S3 Object Lock bucket configuration (`?object-lock`), per-version `GOVERNANCE`/`COMPLIANCE` retention (`?retention`), independent `LegalHold` (`?legal-hold`), strict backup-safe RBAC, lock-aware Lifecycle sweeps, Control-Plane management, CLI controls, and live conformance verification across `cas` and `memory` buckets while preserving `filetree`'s unversioned POSIX invariant.

## What Changes

- **Complete Server Vertical Slice — OpenSpec, ADR, Migration `0006`, Storage, Lifecycle, Control Plane & S3 API (PR 6A):**
  - Add backward-compatible additive SQLite migration `0006` extending `buckets` (`object_lock_enabled`, `object_lock_default_mode`, `object_lock_default_days`, `object_lock_default_years`), `objects` (`retention_mode`, `retain_until_date`, `legal_hold_status`), and `multipart_uploads` (`retention_mode`, `retain_until_date`, `legal_hold_status`) with SQL `CHECK` constraints, mirrored in RAM for `memory` buckets.
  - Extend the closed S3 subresource allowlist with `object-lock`, `retention`, and `legal-hold`, and implement `GetObjectLockConfiguration`, `PutObjectLockConfiguration`, `GetObjectRetention`, `PutObjectRetention`, `GetObjectLegalHold`, and `PutObjectLegalHold` (plus bounded Prometheus `S3Op*` labels).
  - Support modern AWS S3 dual-path Object Lock enablement exclusively on `cas` and `memory` buckets: at creation via S3 `CreateBucket` (`x-amz-bucket-object-lock-enabled: true`) or Control-Plane `POST /snowy/api/v1/buckets` (`"object_lock_enabled": true`, auto-enabling versioning), and on existing `Enabled` versioned buckets via `PutObjectLockConfiguration` (rejecting unversioned/suspended buckets with `InvalidBucketState`). Reject Object Lock on `filetree` buckets (`400 InvalidBucketState` on S3, `422` on Control Plane) and make versioning irreversibly `Enabled` once Object Lock is active (`PutBucketVersioning(Suspended)` returns `400 InvalidBucketState`).
  - Enforce immutable `COMPLIANCE` retention (cannot be deleted, shortened, or downgraded until `retain_until_date` passes in UTC), bypassable `GOVERNANCE` retention (only with `x-amz-bypass-governance-retention: true` by an authorized principal), independent `LegalHold` (`ON`/`OFF` blocking all permanent deletion until lifted), and unversioned delete-marker insertion (`DeleteObject` without `?versionId=`).
  - Enforce backup-safe RBAC: `Get/PutObjectLockConfiguration`, `PutObjectLegalHold`, and any `x-amz-bypass-governance-retention: true` call (`PutObjectRetention`, `DeleteObject`, `DeleteObjects`) are restricted strictly to `admin` and bucket owner; non-bypass `PutObjectRetention` (setting initial retention, extending forward, or upgrading `GOVERNANCE` → `COMPLIANCE`) requires bucket `write`; `GetObjectRetention`/`GetObjectLegalHold` require authenticated bucket `read` (and anonymous `GetObject`/`HeadObject` omit `x-amz-object-lock-*` headers).
  - Enforce write-time Object Lock headers (`x-amz-object-lock-mode`, `x-amz-object-lock-retain-until-date`, `x-amz-object-lock-legal-hold`), commit-time bucket `<DefaultRetention>` application (`PutObject`, `CopyObject`, `CompleteMultipartUpload`, browser `POST`, with `CopyObject` never implicitly copying source lock state), and AWS S3 `Content-MD5` / `x-amz-checksum-*` integrity header requirements on Object Lock mutations and locked uploads.
  - Make Lifecycle `NoncurrentVersionExpiration` skip actively locked noncurrent versions (`retain_until_date > now` or `legal_hold_status == "ON"`) without aborting bucket sweeps, reporting `SkippedLockedVersions` (`skipped_locked_versions`) on both dry-run and live runs.
  - Extend the Control-Plane REST API and OpenAPI 3.1 spec with `"object_lock_enabled"` / `"versioning_status"` on bucket creation/reads, `"skipped_locked_versions"` on `POST /snowy/api/v1/buckets/{bucket}/lifecycle/run`, and strict boolean `?bypass_governance=true|false` on `DELETE /snowy/api/v1/buckets/{bucket}?force=true` (refusing `409 Conflict` on active `GOVERNANCE` without `bypass_governance=true`, and always refusing `409 Conflict` on active `COMPLIANCE` or `LegalHold: ON`).
- **CLI Controls, Conformance Ratchet, Docs & Release `0.4.0` (PR 6B):**
  - Extend `snowy bucket` (`create --object-lock`, `delete --force --bypass-governance`, `lock get|enable|set-default`) and `snowy s3` (`lock get|set-retention|set-legal-hold`, `cp --lock-mode --lock-retain-until --lock-legal-hold`, `rm --bypass-governance`, `stat` lock fields in `table`/`json`/`yaml`).
  - Update the Ceph `s3-tests` teardown plugin to clear legal holds and pass `BypassGovernanceRetention=True`, un-exclude Object Lock tests on `cas` (auto-excluding on `filetree` alongside versioning), and ratchet the Tigris passlist upward.
  - Update `README.md` and Hugo documentation (`site/`), sync final canonical specs, archive this change, and ship `v0.4.0`.

## Capabilities

### New Capabilities

### Modified Capabilities
- `s3-protocol`: Add `object-lock`, `retention`, and `legal-hold` to the closed subresource allowlist; specify dual-path Object Lock enablement, irreversible versioning lock, bucket `<DefaultRetention>`, `GOVERNANCE`/`COMPLIANCE` retention and `LegalHold` semantics, backup-safe RBAC, write-time headers, `Content-MD5`/checksum header enforcement, lock-aware Lifecycle noncurrent expiration, and updated Ceph/Tigris conformance gates.
- `storage-buckets`: Extend SQLite storage schema with additive migration `0006` (Object Lock columns on `buckets`, `objects`, and `multipart_uploads`), extend `memory` in-RAM state and SQLite `buckets` metadata for Object Lock, and enforce irreversible versioning once Object Lock is enabled.
- `storage-cas`: Persist and enforce Object Lock configuration, commit-time `<DefaultRetention>`, per-version retention/legal-hold mutations, atomic delete/bypass checks, and Lifecycle `SkippedLockedVersions` on `cas` and `memory` buckets.
- `storage-filetree`: Reject Object Lock enablement (`CreateBucket` `x-amz-bucket-object-lock-enabled: true`, Control-Plane `object_lock_enabled: true`, and `PutObjectLockConfiguration`) to preserve `filetree`'s unversioned pure POSIX directory invariant.
- `control-plane-and-observability`: Add `object_lock_enabled` and `versioning_status` to Control-Plane bucket APIs (`422` on `filetree`), add strict boolean `?bypass_governance=true|false` to `DELETE /snowy/api/v1/buckets/{bucket}?force=true`, expose `skipped_locked_versions` on `POST .../lifecycle/run`, and register bounded Object Lock Prometheus `S3Op*` operation labels.
- `cli-and-config`: Add `snowy bucket create --object-lock`, `snowy bucket delete --force --bypass-governance`, `snowy bucket lock get|enable|set-default`, `snowy s3 lock get|set-retention|set-legal-hold`, `snowy s3 cp --lock-mode --lock-retain-until --lock-legal-hold`, `snowy s3 rm --bypass-governance`, and `snowy s3 stat` Object Lock output fields.

## Impact

- `database/migrations/` (`0006_01_01_000000_add_object_lock.go`, `migrations_test.go`), `models/`
- `internal/storage/` (`types.go`, `backend.go`, `errors.go`, `router.go`, `cas/`, `filetree/`, `memory/`), `internal/lifecycle/` (`engine.go`)
- `internal/s3/` (`target.go`, `handler.go`, `headers.go`, `errors.go`, `object_lock_xml.go`, `object_lock_handlers.go`, `bucket_handlers.go`, `object_handlers.go`, `multipart_handlers.go`, `post_handlers.go`, `fuzz_test.go`)
- `internal/metrics/metrics.go`, `handlers/buckets/`, `handlers/bucketlifecycle/`, `services/openapi/`
- `internal/cli/` (`cmd_buckets.go`, `cmd_bucket_lock.go`, `cmd_s3.go`, `cmd_s3_lock.go`, `cmd_s3_transfer.go`, `s3_client.go`)
- `tests/feature/`, `tests/integration/`, `tests/cli/`, `tests/conformance/`, `site/content/docs/`, `README.md`
