# Proposal: Dynamic `x-amz-expiration` Response Header

## Why

SnowyS3 already persists and evaluates S3 Bucket Lifecycle rules (`?lifecycle`), but S3 object responses (`PutObject`, `HeadObject`, `GetObject`, `CopyObject`, `CompleteMultipartUpload`, and browser `POST` uploads) did not dynamically emit the AWS S3 `x-amz-expiration` response header. As a result, SDK clients and `snowy s3 stat` could not inspect when a current object is scheduled to expire, and the four Ceph `s3-tests` `test_lifecycle_expiration_header_*` conformance tests remained excluded.

## What Changes

- Add a pure, zero-migration lifecycle expiration header evaluator (`internal/lifecycle/expiration_header.go`) that computes AWS S3 `x-amz-expiration` headers (`expiry-date="Mon, 02 Jan 2006 00:00:00 GMT", rule-id="<url-encoded-id>"`) from stored bucket lifecycle configurations with zero overhead when no lifecycle configuration is set and lazy, read-only tag lookups only when needed.
- Emit `x-amz-expiration` across `PutObject`, `HeadObject`, `GetObject`, `CopyObject`, `CompleteMultipartUpload`, and browser `POST` uploads in `internal/s3/` for matching current non-delete-marker object versions across `cas`, `filetree`, and `memory` buckets while preserving zero SQLite writes on `GET`/`HEAD`.
- Surface `Expiration` (`expiration` in JSON/YAML) in `snowy s3 stat` when present.
- Un-exclude `test_lifecycle_expiration_header_` in `tests/conformance/ceph_s3_tests_exclusions.txt`, add sentinel checks in `tests/conformance/run_ceph_s3tests.sh`, add unit/integration/CLI tests, and update Hugo documentation and canonical OpenSpec specs.

## Capabilities

### Modified Capabilities
- `s3-protocol`: Dynamically compute and emit `x-amz-expiration` on matching current objects across object read/write operations without SQLite writes on `GET`/`HEAD`.
- `cli-and-config`: Display `Expiration` / `expiration` in `snowy s3 stat` table, JSON, and YAML output when present.

## Impact

- **Database / Migrations:** None (zero migrations; reads existing `buckets.lifecycle_json`).
- **Performance:** Fast-path zero parsing and zero extra queries when `buckets.lifecycle_json` is empty; read-only tag lookup only when `obj.TagCount > 0` and an enabled current-object `<Expiration>` rule with tag filters passes prefix/size checks and can beat any already-matched expiry date.
- **Compatibility:** Un-excludes four upstream Ceph `s3-tests` conformance cases (`test_lifecycle_expiration_header_put`, `test_lifecycle_expiration_header_head`, `test_lifecycle_expiration_header_tags_head`, `test_lifecycle_expiration_header_and_tags_head`) across both `cas` and `filetree`.
