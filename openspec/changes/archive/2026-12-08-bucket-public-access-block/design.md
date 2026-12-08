# Design: Bucket Public Access Block (`?publicAccessBlock`) & Policy Status (`?policyStatus`)

## Architecture & Data Model

- **Schema (`0008_01_01_000000_add_public_access_block.go`):** Adds `public_access_block_config TEXT NOT NULL DEFAULT ''` to `buckets`. Empty string `""` denotes unset (`nil` `*storage.PublicAccessBlock` -> `404 NoSuchPublicAccessBlockConfiguration` on S3 and `404` on Control Plane). Non-empty values store compact JSON `{"block_public_acls":bool,"ignore_public_acls":bool,"block_public_policy":bool,"restrict_public_buckets":bool}`.
- **Uniform Backend Support:** `cas`, `filetree`, and `memory` all persist `public_access_block_config` in SQLite (with `memory` hydrating and cloning into RAM) and enforce `BlockPublicPolicy` atomically inside `CreateBucket` and `UpdateBucket` write transactions (`storage.ErrPublicPolicyBlocked`).

## Protocol & Security Boundaries

- **S3 Subresources:**
  - `GET/PUT/DELETE /{bucket}?publicAccessBlock`: Restricted to `admin` and bucket owner (`s3auth.CanManageBucketConfig`). `PutPublicAccessBlock` strictly decodes `<PublicAccessBlockConfiguration>` (bounded to 64 KiB, rejecting unknown/duplicate elements, non-whitespace chardata, or non-`"true"`/`"false"` values with `400 MalformedXML`; omitted boolean elements default to `false` per AWS S3). `DeletePublicAccessBlock` clears idempotently with `204 No Content`.
  - `GET /{bucket}?policyStatus`: Restricted to `admin` and bucket owner. Returns `404 NoSuchBucketPolicy` when `anonymous_access == private`, and `200 OK` `<PolicyStatus xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsPublic>true</IsPublic></PolicyStatus>` when `anonymous_access` is `download` or `public` (evaluating the policy itself per AWS S3, even when `RestrictPublicBuckets=true`).
- **Enforcement:**
  - `BlockPublicPolicy`: Blocks S3 `PutBucketPolicy` (`403 AccessDenied`) and Control-Plane `POST/PATCH /snowy/api/v1/buckets` setting `anonymous_access` to `download`/`public` (`403 Forbidden`), backed by atomic storage checks.
  - `RestrictPublicBuckets`: Enforced centrally in `s3auth.AuthorizeAnonymous`, blocking all anonymous S3 reads, lists, `HeadBucket`, `GetBucketLocation`, and `GetObjectAttributes` with `403 AccessDenied` while leaving authenticated `admin`, owner, and granted collaborator requests completely unaffected.
  - `--default-block-public-access` (`SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS`, default `false`): Auto-persists all four flags as `true` on every bucket created via S3 `CreateBucket` or Control Plane `POST /snowy/api/v1/buckets`.

## Control Plane, Observability & CLI

- **Control Plane REST:** `GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/public-access-block` (`admin`/owner mutate, `auditor` read-only `GET`, non-owner collaborators denied `403`), documented in `internal/openapi/openapi.json` with bidirectional parity tests.
- **Audit & Metrics:** All 4 S3 operations and 3 Control-Plane routes emit `control` audit events (failing closed with `503` in `strict` mode) and bounded Prometheus `snowy_s3_operations_total` labels (`GetPublicAccessBlock`, `PutPublicAccessBlock`, `DeletePublicAccessBlock`, `GetBucketPolicyStatus`).
- **CLI:** `snowy bucket public-access-block get|set|delete <bucket>` (`--all`, `--block-public-acls`, `--ignore-public-acls`, `--block-public-policy`, `--restrict-public-buckets`, `-y/--yes`, `-o/--output`) calling the Control Plane REST API.
