# Tasks

## 1. PR 4A — Schema Migration 0004, Object HTTP Headers, and Object & Bucket Tagging

- [x] 1.1 Create the `add-versioning-tagging-lifecycle` OpenSpec change (`proposal.md`, `design.md`, `tasks.md`, and 7 capability delta specs) and sync PR 4A additions (`?tagging` allowlist, S3 Object HTTP header persistence, Object & Bucket Tagging) into canonical `openspec/specs/{s3-protocol,storage-buckets,storage-cas,storage-filetree}/spec.md`; verify with `openspec validate --all --strict`.
- [x] 1.2 Record Phase 4 architectural trade-offs (`filetree` unversioned POSIX invariant, noncurrent version and delete-marker quota accounting, `RenameObject` rejection on versioned buckets, and bounded-batch scheduled + on-demand dry-run lifecycle engine) as an Accepted ADR and verify one-way link hygiene.
- [x] 1.3 Add additive migration `0004` in `database/migrations/` extending `buckets`, `objects` (including `(bucket_id, key, created_at DESC, id DESC)` index), and `multipart_uploads`, plus updated `models/` and `internal/storage/types.go`; verify with forward/round-trip migration tests (`go test -race ./database/migrations/...`).
- [x] 1.4 Persist `Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, and `Expires` across `PutObject`, `CreateMultipartUpload`/`CompleteMultipartUpload`, `CopyObject` (`MetadataDirective=COPY|REPLACE`), `HeadObject`, and `GetObject` (`response-*` overrides) across `cas`, `filetree`, and `memory`; verify with unit and `tests/integration/` tests.
- [x] 1.5 Implement S3 Object Tagging (`Get/Put/DeleteObjectTagging`, `x-amz-tagging`, `x-amz-tagging-directive`, `x-amz-tagging-count`, `read`/`write` RBAC, max 10 tags) and Bucket Tagging (`Get/Put/DeleteBucketTagging`, `404 NoSuchTagSet`, owner/`admin` RBAC, max 50 tags) across `cas`, `filetree`, and `memory`, updating the closed subresource allowlist (`?tagging`); verify with unit, `-race`, fuzz (tag header & XML), and `tests/integration/` tests.

## 2. PR 4B — Object Versioning (`cas` & `memory`)

- [ ] 2.1 Implement `GetBucketVersioning` and `PutBucketVersioning` (`Unversioned` -> `Enabled` <-> `Suspended`, owner/`admin` RBAC; `400 InvalidBucketState` on `filetree`) and opaque URL-safe `version_id` generation (`"null"` overwrite semantics on `Suspended` buckets) in `internal/s3/` and `internal/storage/`; verify with unit and integration tests.
- [ ] 2.2 Implement full versioned object operations across `cas` and `memory` (`PutObject`, `CopyObject` with `?versionId=` & `x-amz-copy-source-version-id`, `CompleteMultipartUpload`, browser `POST`, `GetObject`/`HeadObject` with/without `?versionId=`, delete markers returning `404` without `?versionId=` and `405 MethodNotAllowed` + `x-amz-delete-marker: true` with `?versionId=`, `DeleteObject`/`DeleteObjects` promotion of next newest version, version-aware `Get/Put/DeleteObjectTagging`, `ListObjectVersions` newest-first per key, and `ListObjects`/`ListObjectsV2` filtering); verify with `-race`, property (`rapid`), and `tests/integration/` tests.
- [ ] 2.3 Update quota accounting (noncurrent versions count toward `logical_bytes` + `object_count`; delete markers count as `0` bytes + `1` `object_count`), `DeleteBucket` non-empty checks, Control-Plane `DELETE /snowy/api/v1/buckets/{bucket}?force=true` full version/marker purge, `RenameObject` `400 InvalidBucketState` rejection on `Enabled`/`Suspended` buckets, and version-aware CAS orphan sweeper, bit-rot scrubber, and offline `snowy restore`; verify with unit, feature, and integration tests.
- [ ] 2.4 Sync PR 4B Object Versioning requirements into canonical `openspec/specs/` and verify with `openspec validate --all --strict`.

## 3. PR 4C — Bucket Lifecycle Rules & Execution Engine

- [ ] 3.1 Implement S3 `?lifecycle` API (`GetBucketLifecycleConfiguration` with `404 NoSuchLifecycleConfiguration`, `PutBucketLifecycleConfiguration` with v2/v1 XML parsing and up to 1,000 rules, `DeleteBucketLifecycle`, owner/`admin` RBAC, `501 NotImplemented` for `Transition`/`NoncurrentVersionTransition`) across `cas`, `filetree`, and `memory`; verify with unit, fuzz, and `tests/integration/` tests.
- [ ] 3.2 Build bounded-batch `internal/lifecycle/` evaluator supporting `Expiration` (`Days`, `Date`, `ExpiredObjectDeleteMarker`), `NoncurrentVersionExpiration` (`NoncurrentDays` via `noncurrent_since`, `NewerNoncurrentVersions`), `AbortIncompleteMultipartUpload` (`DaysAfterInitiation`), filter matching (`Prefix`, `Tag`/`And`, size bounds), and `DryRun` mode across all three backends; verify with unit and time-travel (`client.Travel`) tests.
- [ ] 3.3 Register scheduled lifecycle job (`--lifecycle-interval` / `SNOWY_SERVER_LIFECYCLE_INTERVAL`, default `1h`, `0` disables) in `internal/cli/config.go`, `jobs/`, `commands/schedule.go`, and `bootstrap/`, add `POST /snowy/api/v1/buckets/{bucket}/lifecycle/run` (`?dry_run=true`, owner/`admin` RBAC, OpenAPI 3.1 parity), and export bounded-label `snowy_lifecycle_*` Prometheus metrics (pruned on bucket delete); verify with `tests/feature/` tests.
- [ ] 3.4 Sync PR 4C Bucket Lifecycle requirements into canonical `openspec/specs/` and verify with `openspec validate --all --strict`.

## 4. PR 4D — CLI Extensions, Conformance Ratchet & Documentation

- [ ] 4.1 Wire root `snowy --version` / `-v`, `snowy bucket versioning get|enable|suspend <bucket>`, `snowy bucket lifecycle get|set|delete|run [--dry-run] <bucket>`, `snowy s3 ls --versions`, `cp --version-id`/`--tags`, `stat --version-id`, `rm --version-id`/`--all-versions` (with non-TTY `-y` guard), `tag get|set|rm`, and `mv` automatic `CopyObject`+`DeleteObject` fallback on `400 InvalidBucketState`; verify with `tests/cli/` `.txtar` tests using isolated `HOME`/`XDG_CONFIG_HOME`.
- [ ] 4.2 Update `tests/conformance/snowy_s3tests_plugin.py` for version-aware `nuke_bucket`, un-exclude newly supported Versioning, Tagging, Lifecycle, and HTTP header tests in `tests/conformance/ceph_s3_tests_exclusions.txt`, run live `s3-tests.yml` across `cas` and `filetree`, and ratchet `tests/conformance/tigris_passlist.txt` upward.
- [ ] 4.3 Update `README.md` and Hugo docs (`site/content/docs/`: `getting-started.md` with `mise` install, `configuration.md`, `storage-backends.md`, `cli-reference.md`, `operations.md`, `s3-compatibility.md`); verify with `mise run docs:build`.
- [ ] 4.4 Sync remaining PR 4D CLI/conformance requirements into canonical `openspec/specs/` and verify full repo checks (`mise run check`).

## Workflow follow-up

- Archive `openspec/changes/add-versioning-tagging-lifecycle/` once PR 4D implementation is complete and verified with `openspec validate --all --strict`.
- Include `Release-As: 0.2.0` on PR 4D and await explicit user sign-off before merging `release-please`'s `chore(main): release 0.2.0` PR.
