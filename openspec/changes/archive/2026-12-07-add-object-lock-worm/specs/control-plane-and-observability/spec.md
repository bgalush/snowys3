# Spec Delta

## MODIFIED Requirements

### Requirement: Protected Prometheus Metrics at /snowy/metrics
`GET /snowy/metrics` SHALL export `snowy_*` HTTP, S3 (including bounded Object Lock `S3Op*` labels), bucket gauge, auth, scrubber, and lifecycle metrics using bounded enum/bucket labels (NEVER keys, user IDs, or IPs), pruning deleted bucket series. Unless `--metrics-public` is set, it MUST return `401` unauthenticated, `403` for `member`, and `200` for `auditor`/`admin`.

#### Scenario: Unauthenticated metrics scrape rejected by default
- **WHEN** `--metrics-public` is false and an unauthenticated caller requests `GET /snowy/metrics`
- **THEN** the server responds with `401 Unauthorized`, whereas a request carrying an `auditor` Bearer token receives `200 OK` Prometheus exposition output

#### Scenario: Member metrics scrape returns 403 Forbidden
- **WHEN** `--metrics-public` is false and a `member` Bearer token requests `GET /snowy/metrics`
- **THEN** the server responds with `403 Forbidden`

#### Scenario: Lifecycle execution increments bounded metrics and prunes on bucket delete
- **WHEN** a lifecycle run expires objects, noncurrent versions, and incomplete multipart uploads on a bucket, and the bucket is later deleted
- **THEN** `snowy_lifecycle_runs_total`, `snowy_lifecycle_expired_objects_total`, `snowy_lifecycle_expired_versions_total`, and `snowy_lifecycle_aborted_multiparts_total` increment with bounded labels and bucket-labeled series are pruned upon bucket deletion

#### Scenario: Object Lock S3 operations export bounded operation labels
- **WHEN** clients execute `GetObjectLockConfiguration`, `PutObjectLockConfiguration`, `GetObjectRetention`, `PutObjectRetention`, `GetObjectLegalHold`, and `PutObjectLegalHold`
- **THEN** `/snowy/metrics` records each call under its bounded `operation` label without emitting object key, version ID, or caller IP labels

### Requirement: Control-Plane REST Resource Endpoints and Error Envelope
`/snowy/api/v1/*` SHALL expose OpenAPI 3.1 endpoints for `bootstrap`, `login`, `logout`, `whoami`, `status`, `auth/tokens`, `users`, `keys`, `buckets` (including `object_lock_enabled`, `versioning_status`, `scan`, `grants`, `POST /buckets/{bucket}/lifecycle/run` with `?dry_run=true` and `skipped_locked_versions`, and `DELETE ?force=true` with strict `?bypass_governance=true|false`), and `backups`, with uniform JSON errors and bidirectional OpenAPI parity.

#### Scenario: Bidirectional OpenAPI coverage matches all registered Control-Plane routes
- **WHEN** automated feature tests compare registered `/snowy/api/v1/*` routes against `/snowy/api/v1/openapi.json`
- **THEN** every registered route and HTTP method has a matching OpenAPI operation and schema with zero phantom paths

#### Scenario: Control-Plane bucket creation with object_lock_enabled auto-enables versioning and rejects filetree
- **WHEN** an authenticated caller sends `POST /snowy/api/v1/buckets` with `"object_lock_enabled": true` for a `cas` or `memory` bucket versus a `filetree` bucket
- **THEN** the `cas`/`memory` request succeeds with `"object_lock_enabled": true` and `"versioning_status": "enabled"` (reflected on `GET /snowy/api/v1/buckets*`), while the `filetree` request fails with `422 Unprocessable Entity`

#### Scenario: Force-deleting a non-empty bucket via Control Plane
- **WHEN** an `admin` or bucket owner sends `DELETE /snowy/api/v1/buckets/{bucket}?force=true` on a bucket containing unlocked object versions, delete markers, tags, and active multipart uploads
- **THEN** the server aborts active multipart uploads, removes all versions, delete markers, and tags, deletes the bucket returning `204 No Content`, and prunes bucket Prometheus metrics (while non-force `DELETE` returns `409 Conflict`)

#### Scenario: Control-Plane force delete enforces bypass_governance and never bypasses COMPLIANCE or LegalHold
- **WHEN** an `admin` or bucket owner calls `DELETE /snowy/api/v1/buckets/{bucket}?force=true` without `bypass_governance=true` on a bucket with active `GOVERNANCE` versions, calls with `?force=true&bypass_governance=true` on active `GOVERNANCE` versus active `COMPLIANCE` or `LegalHold: ON` versions, or sends `?bypass_governance=true` without `force=true` or with an invalid boolean
- **THEN** plain `?force=true` returns `409 Conflict` on active `GOVERNANCE`, `?force=true&bypass_governance=true` deletes active `GOVERNANCE` versions (without `LegalHold: ON`) while still strictly returning `409 Conflict` if any version has active `COMPLIANCE` or `LegalHold: ON`, and invalid `bypass_governance` query usage returns `422 Unprocessable Entity`

#### Scenario: On-demand lifecycle run honors dry_run, owner/admin RBAC, and reports skipped_locked_versions
- **WHEN** a bucket owner or `admin` calls `POST /snowy/api/v1/buckets/{bucket}/lifecycle/run?dry_run=true` (or live) on an Object Lock-enabled bucket with locked noncurrent versions versus a non-owner `member`
- **THEN** the owner/`admin` receives `200 OK` with a JSON breakdown including `"skipped_locked_versions"` (mutating no data under `dry_run=true`), while the non-owner `member` receives `403 Forbidden`
