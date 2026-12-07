# Design

## Context

See `proposal.md` for motivation. SnowyS3 `v0.3.0` already supports S3 Object Versioning (`Unversioned` -> `Enabled` <-> `Suspended`) exclusively on `cas` and `memory` buckets (rejecting `PutBucketVersioning` on `filetree` with `400 InvalidBucketState`), single-writer SQLite metadata (`0001..0005`), bounded-batch Lifecycle evaluation (`internal/lifecycle/engine.go`), bucket-scoped `read`/`write`/`delete` delegated S3 grants alongside `s3auth.CanManageBucketConfig` (`admin` and bucket owner), and end-to-end `Content-MD5` + S3 Additional Checksum verification. Phase 6 (`v0.4.0`) layers S3 Object Lock (WORM) onto this versioned storage architecture across two cohesive PRs (`6A` server vertical slice, `6B` CLI + conformance ratchet + docs + release).

## Goals / Non-Goals

**Goals:**
- Upgrade `v0.3.0` SQLite databases (`0001..0005`) forward via a single additive migration (`0006`) with zero table rewrites or downtime, with full forward-upgrade and down/up round-trip test coverage.
- Support modern AWS S3 dual-path Object Lock enablement exclusively on `cas` and `memory` buckets (at bucket creation or on existing `Enabled` versioned buckets) while preserving `filetree`'s unversioned pure POSIX layout.
- Enforce WORM immutability (`COMPLIANCE`, `GOVERNANCE` + authorized bypass, and independent `LegalHold`) atomically inside storage metadata transactions across S3 data-plane operations, Lifecycle sweeps, and Control-Plane force deletes.
- Protect immutable backup repositories against compromised delegated backup keys (`read,write,delete`) via strict backup-safe RBAC on governance bypass and legal-hold mutations.
- Deliver complete CLI ergonomics, Ceph `s3-tests` teardown and un-exclusion on `cas`, Tigris passlist ratcheting, and documentation in PR `6B`.

**Non-Goals:**
- Object Lock on `filetree` buckets (requires Object Versioning, which conflicts with pure POSIX `buckets/{bucket}/{key}` layout and `--watch`/`bucket scan`).
- Time-source externalization or NTP/hardware clock attestation beyond UTC system time comparison (`retain_until_date.After(now)`).
- AWS IAM fine-grained JSON policy evaluation for `s3:BypassGovernanceRetention` or `s3:PutObjectLegalHold` (SnowyS3's bucket-grant RBAC maps these strictly to `admin` and bucket owner via `s3auth.CanManageBucketConfig`).
- Object Lock Event/Audit streaming or cross-region replication.

## Decisions

1. **Single Additive Schema Migration (`0006_01_01_000000_add_object_lock.go`):**
   - Extend `buckets` with `object_lock_enabled` (`INTEGER/BOOLEAN NOT NULL DEFAULT 0`), nullable `object_lock_default_mode` (`CHECK (object_lock_default_mode IS NULL OR object_lock_default_mode IN ('GOVERNANCE', 'COMPLIANCE'))`), nullable `object_lock_default_days` (`CHECK (object_lock_default_days IS NULL OR object_lock_default_days > 0)`), and nullable `object_lock_default_years` (`CHECK (object_lock_default_years IS NULL OR object_lock_default_years > 0)`).
   - Extend `objects` with nullable `retention_mode` (`CHECK (... IN ('GOVERNANCE', 'COMPLIANCE'))`), nullable `retain_until_date` (`TIMESTAMP`), and nullable `legal_hold_status` (`CHECK (... IN ('ON', 'OFF'))`).
   - Extend `multipart_uploads` with nullable `retention_mode`, `retain_until_date`, and `legal_hold_status` so write-time lock headers supplied at `CreateMultipartUpload` survive until `CompleteMultipartUpload`.
   - Mirror the exact same fields in Go RAM for `memory` buckets while persisting bucket-level `buckets.object_lock_*` columns in SQLite alongside `versioning_status`.
   - *Alternative rejected:* Separate `object_locks` join table. Object Lock fields are scalar, 1:1 with `objects` rows, and must be checked atomically on every `HeadObject`, `GetObject`, `DeleteObject`, `DeleteObjects`, and Lifecycle noncurrent expiration query; keeping them directly on `objects` avoids extra joins on hot paths and enforces constraints via SQL `CHECK`.

2. **Storage Backend Boundary (`cas` & `memory` Only) and Modern Dual-Path Enablement:**
   - Reject Object Lock on `filetree` across every entrypoint: S3 `CreateBucket` (`x-amz-bucket-object-lock-enabled: true`) -> `400 InvalidBucketState`, Control-Plane `POST /snowy/api/v1/buckets` (`"object_lock_enabled": true`) -> `422 Unprocessable Entity`, and S3 `PutObjectLockConfiguration` -> `400 InvalidBucketState` (`"filetree buckets do not support object lock"`).
   - Enable Object Lock on `cas`/`memory` via two paths: (1) creation-time (`CreateBucket` with case-insensitive `x-amz-bucket-object-lock-enabled: true` or Control-Plane `"object_lock_enabled": true`) atomically sets `versioning_status = 'enabled'` and `object_lock_enabled = true`; (2) post-creation `PutObjectLockConfiguration` on an existing `Enabled` versioned bucket sets `object_lock_enabled = true` (and optional `<DefaultRetention>`), rejecting unversioned or `Suspended` buckets with `InvalidBucketState` (`400` or `409`).
   - Once `object_lock_enabled == true`, `SetBucketVersioning(Suspended)` MUST fail atomically with `409 InvalidBucketState` (`"A bucket with Object Lock enabled cannot have versioning suspended"`).
   - *Alternative rejected:* Creation-only Object Lock enablement (legacy pre-2023 AWS behavior). Modern AWS S3, Ceph `s3-tests`, and operators expect `PutObjectLockConfiguration` to work on existing `Enabled` versioned buckets without recreating buckets.

3. **Backup-Safe RBAC Threat Model (`s3auth.CanManageBucketConfig`):**
   - Partition Object Lock permissions explicitly to neutralize compromised backup credentials (e.g., `restic`/`kopia` keys holding `read,write,delete` bucket grants):
     - `GetObjectLockConfiguration`, `PutObjectLockConfiguration`: `admin` and bucket owner ONLY (`CanManageBucketConfig`).
     - `GetObjectRetention`, `GetObjectLegalHold`: authenticated bucket `PermRead` (anonymous callers receive `403 AccessDenied`, and anonymous `GetObject`/`HeadObject` omit `x-amz-object-lock-*` headers).
     - `PutObjectRetention` without `x-amz-bypass-governance-retention: true` (initial set or forward extension in the same mode): authenticated bucket `PermWrite`.
     - `PutObjectRetention` (shortening, clearing, or changing active `GOVERNANCE` mode to `COMPLIANCE`), `DeleteObject`, `DeleteObjects` WITH `x-amz-bypass-governance-retention: true`, plus `PutObjectLegalHold` (`ON` or `OFF`): `admin` and bucket owner ONLY (`CanManageBucketConfig`).
   - *Alternative rejected:* Allowing delegated `delete` or `write` keys to pass `x-amz-bypass-governance-retention: true` or call `PutObjectLegalHold(OFF)`. That would let ransomware holding a backup key trivially defeat `GOVERNANCE` retention and legal holds.

4. **Write-Time Headers, Commit-Time `<DefaultRetention>`, and AWS Integrity Header Enforcement:**
   - Validate write-time headers on `PutObject`, `CopyObject`, `CreateMultipartUpload`, and browser `POST`: `x-amz-object-lock-mode` and `x-amz-object-lock-retain-until-date` must be paired (`400 InvalidArgument` if incomplete, invalid mode, or non-future timestamp; `400 InvalidRequest` if bucket does not have Object Lock enabled).
   - When explicit retention headers are omitted on an Object Lock bucket with `<DefaultRetention>`, compute `retain_until_date` at commit time (`now.UTC().AddDate(0, 0, Days)` or `now.UTC().AddDate(Years, 0, 0)`) inside the storage commit path (`PutObject`, `CopyObject`, `CompleteMultipartUpload`, `POST`).
   - `CopyObject` never implicitly inherits source retention or legal hold; destination applies explicit copy headers or destination bucket `<DefaultRetention>`.
   - Enforce AWS S3's integrity header requirement: require `Content-MD5` OR any S3 Additional Checksum (`x-amz-checksum-algorithm` / `x-amz-checksum-*` / streaming trailer) on (1) `PutObject` with explicit Object Lock headers or targeting a bucket with `<DefaultRetention>`, and (2) `PutObjectLockConfiguration`, `PutObjectRetention`, and `PutObjectLegalHold` XML request bodies (`400 InvalidRequest` if absent; `400 BadDigest`/`InvalidDigest` if mismatched).

5. **Lock-Aware Lifecycle Sweeps & Control-Plane Force-Delete Guardrails:**
   - In `internal/lifecycle/engine.go`, `Expiration` continues inserting delete markers on Object Lock buckets (leaving locked versions intact). `NoncurrentVersionExpiration` checks `(retain_until_date != nil && retain_until_date.After(now)) || legal_hold_status == "ON"` and skips actively locked noncurrent versions without failing the bucket sweep, incrementing `SkippedLockedVersions int64` on `BucketRunResult` (in both dry-run and live runs) and returning `"skipped_locked_versions"` from `POST /snowy/api/v1/buckets/{bucket}/lifecycle/run`.
   - On Control-Plane `DELETE /snowy/api/v1/buckets/{bucket}?force=true`, add strict boolean `?bypass_governance=true|false` (default `false`; `422` on invalid values or if supplied without `force=true`). Plain `?force=true` returns `409 Conflict` if any version has active `GOVERNANCE`, active `COMPLIANCE`, or `LegalHold: ON`; `?force=true&bypass_governance=true` (`admin`/owner only) may delete active `GOVERNANCE` versions (without `LegalHold: ON`) while STILL strictly refusing `409 Conflict` if any version has active `COMPLIANCE` or `LegalHold: ON`.
   - *Alternative rejected:* Allowing Control-Plane `?force=true` to silently override `GOVERNANCE` or `COMPLIANCE` locks. Operators expect `COMPLIANCE` and `LegalHold` to be inviolable across every API surface, and requiring explicit `?bypass_governance=true` prevents accidental governance override during routine bucket cleanup.

6. **Two-PR Vertical Slice Rollout (`6A` -> `6B`):**
   - `PR 6A`: Complete server vertical slice — OpenSpec proposal & PR `6A` canonical spec sync, Phase 6 ADR, Migration `0006`, full `cas`/`memory`/`filetree` storage & Lifecycle enforcement, S3 XML codecs + fuzzers + data-plane handlers + bounded Prometheus `S3Op*` labels, Control-Plane API + OpenAPI 3.1 parity, and full feature + `aws-sdk-go-v2` integration tests.
   - `PR 6B`: CLI Object Lock commands (`bucket create --object-lock`, `bucket delete --force --bypass-governance`, `bucket lock`, `s3 lock`, `s3 cp --lock-*`, `s3 rm --bypass-governance`, `s3 stat` lock fields), Ceph `s3-tests` teardown plugin & exclusions + Tigris passlist ratchet, Hugo docs & `README.md`, final `cli-and-config` canonical spec sync, OpenSpec archive, and `Release-As: 0.4.0`.

## Risks / Trade-offs

- **Risk:** Clock skew or local timezone formatting bugs when comparing `retain_until_date` against `now` or parsing ISO-8601 timestamps → **Mitigation:** Normalize all `retain_until_date` values strictly to UTC (`RFC3339Nano` / AWS ISO-8601 UTC format), compare using `retainUntil.After(now.UTC())`, and cover boundary cases (`now == retainUntil`, past dates, timezone offsets) in unit, fuzz, and `rapid` state-machine tests.
- **Risk:** Partial deletion during Control-Plane `DELETE ?force=true` if a bucket contains both unlocked versions and a `COMPLIANCE`/`LegalHold` version → **Mitigation:** Pre-check lock eligibility inside the storage transaction (before deleting any locked bucket contents or aborting the bucket row) so `409 Conflict` is returned cleanly without partially destroying the bucket.
- **Risk:** Ceph `s3-tests` teardown fails to clean up buckets containing `GOVERNANCE` or `LegalHold: ON` objects after Object Lock tests run → **Mitigation:** Update `tests/conformance/snowy_s3tests_plugin.py` in PR `6B` so `snowy_nuke_bucket` lifts `LegalHold: OFF` and passes `BypassGovernanceRetention=True` during teardown (still respecting `COMPLIANCE` immutability if any test uses short expirations).
- **Risk:** Existing `PutObject` callers on buckets with `<DefaultRetention>` omit `Content-MD5` and checksum headers → **Mitigation:** Match AWS S3's exact `400 InvalidRequest` message (`"Content-MD5 OR x-amz-checksum- HTTP header is required for Put Object requests with Object Lock parameters"`) and ensure `snowy s3 cp` (PR `6B`) and AWS SDK v2 automatically attach checksums/MD5 on locked writes.

## Migration Plan

1. Deploy `v0.4.0` binary; startup runs additive migration `0006_01_01_000000_add_object_lock.go` against existing `v0.3.0` (`0001..0005`) SQLite databases automatically.
2. Pre-existing buckets default to `object_lock_enabled = 0` (`NULL` default retention columns) and pre-existing objects/multipart uploads default to `NULL` retention and legal-hold columns, preserving 100% backward compatibility. Existing `Enabled` `cas`/`memory` buckets can opt in post-upgrade via `PutObjectLockConfiguration`.
3. Rollback: Operators taking an online snapshot (`snowy backup create`) prior to upgrading can restore cleanly via `snowy restore <snapshot>`.
