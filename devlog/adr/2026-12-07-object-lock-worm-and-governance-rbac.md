# Object Lock (WORM), Filetree Exclusion, Backup-Safe Governance RBAC, and Lock-Aware Lifecycle

Status: Accepted

Related: [S3 Protocol](../../openspec/specs/s3-protocol/spec.md), [Storage Buckets](../../openspec/specs/storage-buckets/spec.md), [Storage CAS](../../openspec/specs/storage-cas/spec.md), [Storage Filetree](../../openspec/specs/storage-filetree/spec.md), [Control Plane and Observability](../../openspec/specs/control-plane-and-observability/spec.md), [Auth Principals and RBAC](../../openspec/specs/auth-principals-and-rbac/spec.md), [Object Versioning, Quota Accounting, RenameObject, and Lifecycle Engine Boundaries](./2026-12-07-object-versioning-and-lifecycle-boundaries.md)

## Problem Statement

Adding S3 Object Lock (WORM — Write Once, Read Many) retention (`GOVERNANCE` and `COMPLIANCE`) and `LegalHold` (`ON`/`OFF`) to SnowyS3 introduces four architectural and security boundaries that must remain coherent across storage backends, delegated backup credentials, Control-Plane administration, and automated Lifecycle sweeps:

1. Whether `filetree` buckets can safely advertise or enforce Object Lock without breaking their unversioned pure POSIX layout or making false immutability promises.
2. Which principals may invoke `x-amz-bypass-governance-retention: true` and `PutObjectLegalHold` without letting a compromised delegated backup key defeat WORM protection.
3. How Control-Plane `DELETE /snowy/api/v1/buckets/{bucket}?force=true` should interact with `GOVERNANCE`, `COMPLIANCE`, and `LegalHold: ON` object versions.
4. How Lifecycle `NoncurrentVersionExpiration` should handle actively locked noncurrent versions inside buckets that mix locked and unlocked history.

## Context

- SnowyS3's primary WORM use case is ransomware-resilient immutable backups (`restic`, `kopia`, `rclone`) and compliance archives hosted on `cas` (or ephemeral `memory`) buckets.
- S3 Object Lock fundamentally requires Object Versioning (`Enabled`) so overwrites and unversioned deletes create new versions or delete markers instead of mutating or destroying locked objects in place.
- `filetree` buckets intentionally remain strictly unversioned (`buckets/{bucket}/{key}` with zero sidecars) and expose plain files directly to local POSIX tools, SMB/NFS shares, `bucket scan`, and `--watch`.
- Delegated S3 keys in SnowyS3 carry coarse bucket-scoped grants (`read`, `write`, `delete`), whereas bucket configuration and ownership operations are guarded by `s3auth.CanManageBucketConfig` (`admin` and bucket owner).
- Lifecycle runs periodically in bounded batches across all buckets and on demand via `POST /snowy/api/v1/buckets/{bucket}/lifecycle/run`.

## Options Considered

1. **Emulate Object Lock on `filetree` via SQLite metadata checks or POSIX `chattr +i`:** Rejected because `filetree` does not support Object Versioning (which S3 Object Lock requires), `chattr +i` is non-portable across OSes/filesystems and requires elevated capabilities, and out-of-band SMB/NFS/local writes followed by `bucket scan` or `--watch` would silently violate any SQLite-only WORM promise.
2. **Allow delegated S3 keys with `write`/`delete` grants to pass `x-amz-bypass-governance-retention: true` or call `PutObjectLegalHold`:** Rejected because backup clients (`restic`, `kopia`) routinely hold `read,write,delete` grants on their backup bucket to prune unlocked snapshots or temporary locks. If a compromised backup host could pass governance bypass or lift `LegalHold: ON`, ransomware with that key could immediately destroy `GOVERNANCE`-locked or legal-hold-protected backups.
3. **Allow Control-Plane `DELETE /snowy/api/v1/buckets/{bucket}?force=true` to bypass all locks silently:** Rejected because conflating routine non-empty bucket cleanup (`?force=true`) with governance bypass invites accidental operator deletion of protected backups, and allowing *any* API path—including an `admin` Control-Plane force delete—to override `COMPLIANCE` retention or `LegalHold: ON` breaks the core WORM immutability contract.
4. **Abort a bucket's Lifecycle sweep on the first locked noncurrent version:** Rejected because a single long-lived locked snapshot or `LegalHold: ON` object would permanently halt garbage collection for every other expired unlocked version in the same bucket, causing unbounded storage growth.
5. **Scope Object Lock to `cas`/`memory`, restrict bypass and legal hold to `admin`/owner, require explicit `?bypass_governance=true` on Control-Plane force delete while keeping `COMPLIANCE`/`LegalHold` inviolable, and skip locked noncurrent versions in Lifecycle sweeps:** Aligns with S3 WORM semantics, preserves `filetree`'s POSIX guarantee, defeats the compromised backup-key threat model, and keeps Lifecycle sweeps resilient and observable.

## Decision

SnowyS3 adopts four Phase 6 (`v0.4.0`) Object Lock boundaries:

1. **`filetree` Strictly Rejects Object Lock:** Object Lock is supported exclusively on `cas` and `memory` buckets (both at bucket creation and post-creation on existing `Enabled` versioned buckets, permanently locking `versioning_status = 'enabled'`). `filetree` rejects S3 `CreateBucket` with `x-amz-bucket-object-lock-enabled: true` and `PutObjectLockConfiguration` with `400 InvalidBucketState`, and rejects Control-Plane `POST /snowy/api/v1/buckets` with `"object_lock_enabled": true` with `422 Unprocessable Entity`.
2. **Backup-Safe RBAC for Governance Bypass and Legal Hold:**
   - `GetObjectLockConfiguration`, `PutObjectLockConfiguration`, `PutObjectLegalHold` (`ON` or `OFF`), and any request specifying `x-amz-bypass-governance-retention: true` (`PutObjectRetention`, `DeleteObject`, `DeleteObjects`) are restricted strictly to `admin` and the bucket owner (`s3auth.CanManageBucketConfig`).
   - Non-bypass `PutObjectRetention` (setting initial retention or extending `RetainUntilDate` forward in the same mode) requires authenticated bucket `write`, allowing backup tools to lock objects they upload without ever gaining authority to shorten locks, change active `GOVERNANCE` mode to `COMPLIANCE`, or lift holds.
   - `GetObjectRetention` and `GetObjectLegalHold` require authenticated bucket `read` (anonymous callers receive `403 AccessDenied`, and anonymous `GetObject`/`HeadObject` omit `x-amz-object-lock-*` headers).
3. **Explicit `?bypass_governance=true` and Inviolable `COMPLIANCE`/`LegalHold` on Control-Plane Force Delete:**
   - `DELETE /snowy/api/v1/buckets/{bucket}?force=true` requires an explicit strict boolean `?bypass_governance=true` (`admin`/owner only; invalid values or setting `bypass_governance` without `force=true` return `422`) before deleting any version under active `GOVERNANCE` retention; plain `?force=true` refuses with `409 Conflict`.
   - Even with `?force=true&bypass_governance=true`, Control-Plane force delete strictly refuses (`409 Conflict`) if any version in the bucket has active `COMPLIANCE` retention or `LegalHold: ON`.
4. **Non-Aborting Lock-Aware Lifecycle Sweeps:**
   - Lifecycle `Expiration` continues inserting delete markers on Object Lock buckets (preserving locked historical versions).
   - Lifecycle `NoncurrentVersionExpiration` skips any noncurrent version where `(retain_until_date != nil && retain_until_date.After(now)) || legal_hold_status == "ON"`, continues expiring eligible unlocked versions in the same bucket, and increments `SkippedLockedVersions` (`skipped_locked_versions` in Control-Plane `POST .../lifecycle/run` dry-run and live responses).

## Consequences

- `filetree` buckets remain simple, honest POSIX directories without hidden sidecars or unenforceable WORM claims, while `cas` and `memory` provide atomic, deduplicated WORM storage backed by SQLite metadata transactions.
- Compromising a host running `restic` or `kopia` with a delegated `read,write,delete` S3 key cannot delete or shorten `GOVERNANCE`-locked versions or clear `LegalHold: ON`, closing the primary ransomware backup-destruction vector without needing full IAM policy evaluation.
- Operators cannot accidentally wipe `GOVERNANCE`-protected buckets with routine `snowy bucket delete --force`, and `COMPLIANCE` retention and `LegalHold: ON` remain unbreakable across both S3 and Control-Plane endpoints until retention expires or the legal hold is explicitly lifted.
- Lifecycle sweeps on mixed locked/unlocked buckets reliably reclaim unlocked noncurrent versions without failing, while `skipped_locked_versions` gives operators clear visibility into locked history retained by WORM policies.
