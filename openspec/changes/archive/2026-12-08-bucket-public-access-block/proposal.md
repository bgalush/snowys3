# Proposal: Bucket Public Access Block (`?publicAccessBlock`) & Policy Status (`?policyStatus`)

## Why

Self-hosted S3 deployments and modern S3 tooling expect S3 Bucket Public Access Block (`?publicAccessBlock`) and Bucket Policy Status (`?policyStatus`) as defense-in-depth guardrails against accidental anonymous bucket exposure. Prior to this change, SnowyS3 returned `501 NotImplemented` for both subresources, had no opt-in secure-by-default bucket posture, and excluded all bucket Public Access Block tests in Ceph `s3-tests`.

## What Changes

- Add additive SQLite Migration `0008` (`database/migrations/0008_01_01_000000_add_public_access_block.go`) adding `buckets.public_access_block_config TEXT NOT NULL DEFAULT ''`, plus `storage.PublicAccessBlock` and uniform `Get`/`Put`/`DeletePublicAccessBlock` methods across `cas`, `filetree`, and `memory`.
- Implement S3 subresources `?publicAccessBlock` (`GetPublicAccessBlock`, `PutPublicAccessBlock`, `DeletePublicAccessBlock`) and `?policyStatus` (`GetBucketPolicyStatus`) with strict XML parsing, `admin`/bucket-owner RBAC, `control` audit classification (including `strict` mode), and bounded Prometheus `S3Op*` metrics.
- Enforce `BlockPublicPolicy` across S3 `PutBucketPolicy`, Control-Plane `POST/PATCH /snowy/api/v1/buckets`, and storage backend write transactions, and enforce `RestrictPublicBuckets` centrally in `s3auth.AuthorizeAnonymous` to block all anonymous operations while keeping authenticated principals unaffected.
- Add Control-Plane REST endpoints `GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/public-access-block` with OpenAPI 3.1 parity (`admin`/owner mutate, `auditor` read-only `GET`).
- Wire `snowy serve --default-block-public-access` (`SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS`, default `false`) and add `snowy bucket public-access-block get|set|delete <bucket>`.
- Un-exclude five bucket Public Access Block tests in `tests/conformance/ceph_s3_tests_exclusions.txt` (ratcheting `cas` and `filetree` minimum executed floors), add unit/feature/integration/CLI tests, and update Hugo documentation and canonical specs.

## Capabilities

### Modified Capabilities
- `s3-protocol`: Add `?publicAccessBlock` and `?policyStatus` subresources, strict XML validation, `BlockPublicPolicy` / `RestrictPublicBuckets` enforcement, and Ceph `s3-tests` ratchet.
- `storage-buckets`: Add Migration `0008` (`buckets.public_access_block_config`) and uniform `cas`/`filetree`/`memory` persistence and atomic `BlockPublicPolicy` enforcement.
- `control-plane-and-observability`: Add `GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/public-access-block`, OpenAPI 3.1 schemas, `control` audit classification, and bounded Prometheus `S3Op*` labels.
- `cli-and-config`: Wire `--default-block-public-access` (`SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS`) on `snowy serve` and add `snowy bucket public-access-block get|set|delete`.

## Impact

- **Database / Migrations:** Additive Migration `0008` (`ALTER TABLE buckets ADD COLUMN public_access_block_config TEXT NOT NULL DEFAULT ''`); pre-existing buckets default to `''` (unset) without data loss.
- **Security:** Defense-in-depth enforcement across S3, Control Plane, and storage transactions; zero bypass via Control Plane `PATCH` or concurrent updates.
- **Compatibility:** Unset by default for full backwards compatibility; opt-in secure-by-default posture via `--default-block-public-access`; un-excludes 5 upstream Ceph `s3-tests` cases across both `cas` and `filetree`.
