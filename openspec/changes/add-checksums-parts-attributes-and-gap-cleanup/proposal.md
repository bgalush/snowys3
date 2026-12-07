# Proposal

## Why

Following SnowyS3's `v0.2.0` release (versioning, tagging, lifecycle, and HTTP headers), modern S3 SDKs (AWS SDK v2, `boto3`, `rclone`, `awscli`, and backup/ML clients) increasingly rely on persisted S3 Additional Checksums (`CRC32`, `CRC32C`, `SHA1`, `SHA256`, `CRC64NVME` in both `COMPOSITE` and `FULL_OBJECT` modes), part-level retrieval (`GET`/`HEAD ?partNumber=N`), `GetObjectAttributes` (`?attributes`), and `ListBuckets` pagination. Delivering Phase 5 (`v0.3.0`) closes these high-value S3 protocol gaps across `cas`, `filetree`, and `memory` without adding compression dependencies or sidecar files, while resolving remaining CI pinning, release packaging/attestation, and Go-only tooling hygiene gaps.

## What Changes

- **CI, Packaging, and Tooling Hygiene & S3 Conformance Edge Cases (PR 5A):**
  - Pin explicit `golangci-lint` (matching root `mise.toml`) and `govulncheck` versions in CI workflows.
  - Enable `windows/arm64` in GoReleaser, set `/etc/snowy/snowy.env` mode `0640`, extend Sigstore/GitHub Artifact Attestations to cover `checksums.txt` and GHCR image digests, and configure container images via `CMD ["serve", "--data-dir", "/data"]` instead of pre-populating `ENV SNOWY_SERVER_DATA_DIR` so `serve --dev` runs cleanly without clearing environment variables.
  - Decouple Hugo tooling (`hugo-extended`) from root `mise.toml` into `site/mise.toml`, align `site/go.mod` to Go `1.27`, and remove tracked `site/.hugo_build.lock`.
  - Fix three S3 conformance edge cases: accept `<MfaDelete>Disabled</MfaDelete>` in `PutBucketVersioning` (still rejecting `Enabled` with `501 NotImplemented`), accept bare keys without `=` in `x-amz-tagging` headers (`foo=bar&bar` -> `bar=""`), and strip `aws-chunked` from persisted `Content-Encoding` even on non-streaming `PutObject` requests.
- **Additive Storage Schema (`0005`), Persisted Flexible S3 Checksums & `object_parts` Metadata (PR 5B):**
  - Add backward-compatible SQLite migration `0005` extending `objects` (`checksum_algorithm`, `checksum_type`, `checksum_value`), `multipart_uploads` (`checksum_algorithm`, `checksum_type`), and `multipart_parts` (`checksum_value`), plus a unified `object_parts` table (`object_id` FK `ON DELETE CASCADE`, `part_number`, `byte_offset`, `size`, `etag`, `checksum_value`, `UNIQUE(object_id, part_number)`).
  - Persist all five S3 Additional Checksum algorithms (`CRC32`, `CRC32C`, `SHA1`, `SHA256`, `CRC64NVME`) across `PutObject`, `CopyObject`, `CreateMultipartUpload`, `UploadPart`, `UploadPartCopy`, `ListParts`, and `CompleteMultipartUpload` on `cas`, `filetree`, and `memory`—supporting both `COMPOSITE` digests and O(1)-per-part GF(2) algebraic CRC-combine `FULL_OBJECT` checksums (`CRC32`, `CRC32C`, `CRC64NVME`) so `cas` `CompleteMultipartUpload` remains 100% zero-copy.
  - Return `x-amz-checksum-<alg>` and `x-amz-checksum-type` on `GetObject`/`HeadObject` strictly when `x-amz-checksum-mode: ENABLED` is supplied.
  - Persist per-part metadata in `object_parts` on `CompleteMultipartUpload` across all three backends (zero on-disk sidecars on `filetree`) and clear stale `object_parts` and `checksum_*` metadata when `filetree` `scan` or `--watch` detects an out-of-band file modification.
- **Completed-Object `?partNumber=N`, `GetObjectAttributes` (`?attributes`), and `ListBuckets` Pagination (PR 5C):**
  - Support `GET`/`HEAD /{bucket}/{key}?partNumber=N` on completed objects across `cas`, `filetree`, and `memory` (`206 Partial Content`, `Content-Range`, `x-amz-mp-parts-count`, part checksums on `x-amz-checksum-mode: ENABLED`, `400 InvalidRequest` when combined with `Range`, `400 InvalidArgument` for out-of-range/non-integer part numbers, `416 InvalidRange` when exceeding part count).
  - Implement `GetObjectAttributes` (`GET /{bucket}/{key}?attributes`, `?versionId=`, `x-amz-object-attributes`, paginated `<ObjectParts>` via `x-amz-max-parts` and `x-amz-part-number-marker`, `Last-Modified`, `x-amz-version-id`, `read` RBAC, delete-marker `404`/`405`) and register bounded `metrics.S3OpGetObjectAttributes`.
  - Implement `ListBuckets` pagination (`GET /?max-buckets=&continuation-token=&prefix=`) emitting `<ContinuationToken>` and `<Prefix>` in `<ListAllMyBucketsResult>`.
- **CLI Checksum Polish, Conformance Ratchet & Documentation (PR 5D):**
  - Add `--checksum-algorithm <CRC32|CRC32C|SHA1|SHA256|CRC64NVME>` to `snowy s3 cp` uploads and extend `snowy s3 stat` to send `x-amz-checksum-mode: ENABLED` and render checksum algorithm/type/value and multipart `parts_count` across `table`/`json`/`yaml`.
  - Un-exclude flexible checksums, completed-object `?partNumber`, `GetObjectAttributes`, `ListBuckets` pagination, and the three conformance edge cases in Ceph `s3-tests`, and ratchet the Tigris passlist upward.

## Capabilities

### New Capabilities

### Modified Capabilities
- `s3-protocol`: Add `attributes` to the closed subresource allowlist, allow `?partNumber=N` on completed-object `GET`/`HEAD`, specify persisted flexible S3 checksums (`COMPOSITE` and `FULL_OBJECT`, `x-amz-checksum-mode: ENABLED`), completed-object `?partNumber=N`, `GetObjectAttributes` (`?attributes`), `ListBuckets` pagination, the three conformance edge cases (`<MfaDelete>Disabled</MfaDelete>`, bare `x-amz-tagging` keys, non-streaming `aws-chunked` `Content-Encoding` stripping), and updated conformance gates.
- `storage-buckets`: Extend SQLite storage schema with additive migration `0005` (`checksum_*` columns on `objects`, `multipart_uploads`, `multipart_parts`, plus `object_parts` table) and extend `memory` in-RAM state to store persisted checksums and `object_parts` metadata.
- `storage-cas`: Persist checksums and `object_parts` rows on `cas` and `memory`, compute `FULL_OBJECT` multipart CRC checksums via zero-copy GF(2) CRC-combine without re-reading part blobs, clone `object_parts` zero-copy on intra-store multipart copies when preserved, and serve byte-accurate completed-object `?partNumber=N` reads through `BlobStore.OpenRange`.
- `storage-filetree`: Store persisted checksums and `object_parts` metadata in SQLite with zero on-disk sidecars on `filetree`, serve completed-object `?partNumber=N` byte slices through `os.Root`, and clear stale `object_parts` and `checksum_*` fields when `bucket scan` or `--watch` re-hashes an out-of-band modified file.
- `cli-and-config`: Add `snowy s3 cp --checksum-algorithm` and `snowy s3 stat` checksum (`x-amz-checksum-mode: ENABLED`) and multipart parts-count output across `table`, `json`, and `yaml`.
- `ci-and-releases`: Require pinned `golangci-lint` and `govulncheck` versions in CI, `0640` permissions on `/etc/snowy/snowy.env`, Sigstore/GitHub Artifact Attestations covering `checksums.txt` and GHCR container digests, `CMD ["serve", "--data-dir", "/data"]` container defaults for clean `--dev` overrides, and Go-only root `mise.toml` with Hugo isolated in `site/mise.toml`.

## Impact

- `database/migrations/` (`0005_01_01_000000_add_checksums_and_object_parts.go`), `models/`, `internal/storage/` (`checksum.go`, `crc_combine.go`, `types.go`, `backend.go`, `router.go`, `cas/`, `filetree/`, `memory/`)
- `internal/s3/` (`target.go`, `handler.go`, `headers.go`, `xml.go`, `versioning_xml.go`, `tagging_xml.go`, `attributes_xml.go`, `bucket_handlers.go`, `object_handlers.go`, `multipart_handlers.go`, `fuzz_test.go`)
- `internal/metrics/metrics.go`, `internal/cli/` (`cmd_s3.go`, `cmd_s3_transfer.go`, `s3_client.go`)
- `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.goreleaser.yaml`, `Dockerfile.goreleaser`, `mise.toml`, `site/mise.toml`, `site/go.mod`
- `tests/integration/`, `tests/cli/`, `tests/conformance/`, `site/content/docs/`, `README.md`
