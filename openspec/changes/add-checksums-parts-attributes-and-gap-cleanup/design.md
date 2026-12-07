# Design

## Context

See `proposal.md` for motivation. SnowyS3 `v0.2.0` already verifies S3 Additional Checksums (`CRC32`, `CRC32C`, `SHA1`, `SHA256`, `CRC64NVME`) in a single streaming pass during `PutObject` and `UploadPart` via `internal/storage/checksum.go`, but it does not persist checksum metadata on `objects`, `multipart_uploads`, or `multipart_parts`, nor does it track completed multipart part boundaries once `CompleteMultipartUpload` finishes. On `cas`, `object_segments` records physical blob slices—which can span multiple segments per logical part after `UploadPartCopy`—while `filetree` concatenates parts into a single plain POSIX file at `buckets/{bucket}/{key}` with zero per-object sidecars.

## Goals / Non-Goals

**Goals:**
- Upgrade `v0.2.0` SQLite databases forward via a single additive migration (`0005`) with zero table rewrites or downtime.
- Persist all five S3 Additional Checksums (`COMPOSITE` and `FULL_OBJECT`) uniformly across `cas`, `filetree`, and `memory` while keeping `cas` `CompleteMultipartUpload` 100% zero-copy.
- Provide exact completed-object part boundaries for `GET`/`HEAD ?partNumber=N` and `GetObjectAttributes` (`?attributes`) across all three backends without introducing sidecar files on `filetree`.
- Add `ListBuckets` pagination, CLI checksum polish, and close all open CI/packaging/tooling hygiene gaps and S3 conformance edge cases.

**Non-Goals:**
- CAS blob compression (`zstd`) is explicitly deferred from `v0.3.0` so `go.mod` remains lean with zero new compression dependencies.
- Computing or retroactively backfilling checksums for pre-existing objects that were uploaded without checksum headers.
- Supporting `FULL_OBJECT` multipart checksums for cryptographic hashes (`SHA1`, `SHA256`) or `COMPOSITE` checksums for `CRC64NVME` (rejected with `400 InvalidRequest`, matching AWS S3).

## Decisions

1. **Single Additive Schema Migration (`0005_01_01_000000_add_checksums_and_object_parts.go`):**
   - Extend `objects` with nullable `checksum_algorithm`, `checksum_type` (`'FULL_OBJECT'` | `'COMPOSITE'`), and `checksum_value`; extend `multipart_uploads` with nullable `checksum_algorithm` and `checksum_type`; extend `multipart_parts` with nullable `checksum_value`.
   - Create unified `object_parts` table: `id` (PK), `object_id` (`FOREIGN KEY REFERENCES objects(id) ON DELETE CASCADE`), `part_number` (`INTEGER`), `byte_offset` (`BIGINT`), `size` (`BIGINT`), `etag` (`TEXT`), `checksum_value` (`TEXT` nullable), with `UNIQUE(object_id, part_number)` (`object_parts_object_part_unique`) and `CHECK(part_number >= 1 AND part_number <= 10000 AND byte_offset >= 0 AND size >= 0)`.
   - *Alternative rejected:* Deriving part boundaries from `object_segments` on `cas` and writing `.snowy-parts` sidecars on `filetree`. `UploadPartCopy` can produce multiple `object_segments` for a single logical part, breaking any 1:1 segment-to-part assumption, and sidecar files violate `filetree`'s pure POSIX layout invariant. A single `object_parts` table serves `cas`, `filetree`, and `memory` identically (with `memory` mirroring the same struct slice in RAM).

2. **Zero-Copy GF(2) Algebraic CRC-Combine for `FULL_OBJECT` Multipart Checksums:**
   - Implement `CombineCRC32` (IEEE), `CombineCRC32C` (Castagnoli), and `CombineCRC64NVME` (reflected Rocksoft polynomial `0x9a6c9329ac4bc9b5`) in `internal/storage/crc_combine.go` using binary exponentiation of GF(2) zero-shift matrices (`O(log partLen)` per part, O(1) memory, zero blob reads).
   - *Alternative rejected:* Streaming all part blobs back through a hash at `CompleteMultipartUpload` on `cas`. Re-reading multi-gigabyte uploads breaks `cas`'s zero-copy part-manifest guarantee and turns completion into an I/O bottleneck.
   - Verify exact equivalence between algebraic `CombineCRC*` and full-stream hashing across random multi-part payloads (including 0-byte edge cases and odd lengths) via `rapid` property tests.

3. **Strict S3 Checksum Mode, Type Matrix, and `CopyObject` Semantics:**
   - Enforce AWS S3's algorithm/type matrix at `CreateMultipartUpload`: `CRC32` and `CRC32C` default to `COMPOSITE` and accept `FULL_OBJECT`; `SHA1` and `SHA256` default to `COMPOSITE` and reject `FULL_OBJECT` (`400 InvalidRequest`); `CRC64NVME` defaults to `FULL_OBJECT` and rejects `COMPOSITE` (`400 InvalidRequest`).
   - Return `x-amz-checksum-<alg>` and `x-amz-checksum-type` on `GetObject` and `HeadObject` strictly when `x-amz-checksum-mode: ENABLED` is supplied.
   - On `CopyObject`: preserve source checksum when copying unmodified without an explicit target algorithm; compute the requested algorithm when `x-amz-checksum-algorithm` is explicitly supplied. Intra-store `CopyObject` clones `object_parts` zero-copy when preserving multipart structure and leaves `object_parts` empty on single-part copies.

4. **Filetree Out-of-Band Drift Invalidation:**
   - When `filetree` `bucket scan` or `--watch` detects that a file's mtime/size changed out-of-band and re-hashes it, delete any `object_parts` rows for that `object_id` and clear `checksum_algorithm`, `checksum_type`, and `checksum_value` in the same metadata transaction (while still preserving `tags_json` and HTTP headers).
   - *Alternative rejected:* Leaving old `object_parts` rows or checksums attached to a modified POSIX file, which would return corrupted byte slices or mismatched digests on `?partNumber=N` and `GetObjectAttributes`.

5. **Completed-Object `?partNumber=N`, `GetObjectAttributes`, and `ListBuckets` Pagination:**
   - Extend `internal/s3/target.go` closed allowlist with `attributes` and permit `?partNumber` without `uploadId` on `GET`/`HEAD` (while keeping `uploadId` mandatory on `PUT`).
   - Reject simultaneous `Range` and `?partNumber=N` with `400 InvalidRequest`; validate `1..10000` (`400 InvalidArgument`); return `416 InvalidRange` when `partNumber` exceeds the object's part count (`1` for single-part objects, `len(object_parts)` for multipart).
   - Implement `GetObjectAttributes` (`internal/s3/attributes_xml.go`, with Go native fuzz coverage and bounded `metrics.S3OpGetObjectAttributes`), respecting `read` RBAC, `?versionId=` auth requirements, delete-marker `404`/`405`, required `x-amz-object-attributes`, and `x-amz-max-parts` (`1..1000`) / `x-amz-part-number-marker` pagination.
   - Implement `ListBuckets` pagination (`max-buckets` `1..10000`, `prefix`, opaque `continuation-token`) over authorized buckets in ascending ASCII order.

6. **CI, Packaging, and Tooling Hygiene (PR 5A):**
   - Pin explicit `golangci-lint` (matching root `mise.toml`) and `govulncheck` versions in `.github/workflows/ci.yml`.
   - Enable `windows/arm64` in `.goreleaser.yaml`, enforce `0640` on `/etc/snowy/snowy.env`, extend `.github/workflows/release.yml` Sigstore attestations to cover `dist/checksums.txt` and GHCR image digests, and switch `Dockerfile.goreleaser` from `ENV SNOWY_SERVER_DATA_DIR="/data"` to `CMD ["serve", "--data-dir", "/data"]`.
   - Move `hugo-extended` from root `mise.toml` to `site/mise.toml`, align `site/go.mod` to `go 1.27`, and remove tracked `site/.hugo_build.lock`.

7. **Staged Four-PR Rollout (`5A` -> `5D`):**
   - `PR 5A`: OpenSpec proposal + ADR, CI/packaging/tooling hygiene fixes, and the 3 small S3 conformance edge cases (`<MfaDelete>Disabled</MfaDelete>`, bare `x-amz-tagging` keys, non-streaming `aws-chunked` `Content-Encoding` stripping).
   - `PR 5B`: Migration `0005`, GF(2) CRC-combine math, persisted flexible S3 checksums (`COMPOSITE` & `FULL_OBJECT`), `object_parts` persistence, and `filetree` scan/watch stale metadata invalidation.
   - `PR 5C`: Completed-object `GET`/`HEAD ?partNumber=N`, `GetObjectAttributes` (`?attributes`), `ListBuckets` pagination, and `metrics.S3OpGetObjectAttributes`.
   - `PR 5D`: CLI checksum polish (`s3 cp --checksum-algorithm`, `s3 stat`), live Ceph `s3-tests` & Tigris conformance ratchet, Hugo docs & `README.md`, canonical spec sync, OpenSpec archive, and `Release-As: 0.3.0`.

## Risks / Trade-offs

- **Risk:** Subtle bit-reflection or initial/final XOR bug in GF(2) `CombineCRC64NVME` (Rocksoft polynomial vs ECMA) → **Mitigation:** Pair known AWS test vectors with `rapid` property tests comparing `CombineCRC*` across 1..8 random-length parts against streaming `hash/crc32` and `hash/crc64` digests.
- **Risk:** `CopyObject` with an explicit `x-amz-checksum-algorithm` different from the source on `cas` cannot reuse the source checksum zero-copy → **Mitigation:** Stream-hash the source through `BlobStore.OpenRange` only when an explicit target checksum algorithm differs from the source's stored checksum; keep unchanged copies 100% zero-copy.
- **Risk:** Deleting a versioned object or bucket could leave orphaned `object_parts` rows → **Mitigation:** Enforce `FOREIGN KEY(object_id) REFERENCES objects(id) ON DELETE CASCADE` on `object_parts` (and verify foreign keys remain enabled in SQLite tests and migrations).
- **Risk:** Splitting `hugo-extended` into `site/mise.toml` could break `mise run docs:build` if invoked from repo root → **Mitigation:** Update the `docs:build` task to execute inside `site/` so `site/mise.toml` resolves `hugo-extended` transparently while root `mise run check` stays strictly Go-only.

## Migration Plan

1. Deploy `v0.3.0` binary; startup runs additive migration `0005` against existing `v0.2.0` SQLite databases automatically.
2. Pre-existing objects retain `NULL` checksum columns and zero `object_parts` rows, preserving backward compatibility (`?partNumber=1` serves single-part objects cleanly; `GetObjectAttributes` omits `<Checksum>` when unset).
3. Rollback: Operators taking an online snapshot (`snowy backup create`) prior to upgrading can restore cleanly via `snowy restore <snapshot>`.
