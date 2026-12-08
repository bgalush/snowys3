# Delta for control-plane-and-observability

## MODIFIED Requirements

### Requirement: Protected Prometheus Metrics at /snowy/metrics
`GET /snowy/metrics` SHALL export `snowy_*` HTTP, S3 (Object Lock, encryption, and Public Access Block/PolicyStatus `S3Op*`), bucket, auth, scrubber, lifecycle, and audit (`snowy_audit_events_total{category,outcome}`, `snowy_audit_dropped_total`, `snowy_audit_sink_errors_total{sink}`) metrics with bounded labels (NEVER keys, key MD5s, user IDs, IPs, or paths), pruning deleted buckets. Unless `--metrics-public`, it MUST return `401` unauth, `403` for `member`, `200` for `auditor`/`admin`.

#### Scenario: Public Access Block and Policy Status S3 operations export bounded operation labels
- **WHEN** clients execute `GetPublicAccessBlock`, `PutPublicAccessBlock`, `DeletePublicAccessBlock`, and `GetBucketPolicyStatus`
- **THEN** `/snowy/metrics` records each call under its bounded `operation` label without emitting bucket names, object keys, user IDs, or caller IP labels

### Requirement: Control-Plane REST Resource Endpoints and Error Envelope
`/snowy/api/v1/*` SHALL expose OpenAPI 3.1 endpoints for `bootstrap`, `login`, `logout`, `whoami`, `status` (with `audit` config/health), `auth/tokens`, `users`, `keys`, `buckets` (`object_lock_enabled`, `versioning_status`, `scan`, `grants`, `public-access-block`, `POST /buckets/{bucket}/lifecycle/run`, `DELETE ?force=true` with `bypass_governance`), `backups`, and `admin`-only `POST /encryption/rotate`, with uniform JSON errors and bidirectional OpenAPI parity.

#### Scenario: Control-Plane public-access-block CRUD enforces RBAC, BlockPublicPolicy, and strict audit
- **WHEN** an `admin`, bucket owner, `auditor`, or non-owner collaborator calls `GET`, `PUT`, and `DELETE /snowy/api/v1/buckets/{bucket}/public-access-block`, or attempts `POST`/`PATCH /snowy/api/v1/buckets` setting `anonymous_access` to `download`/`public` while `BlockPublicPolicy=true` or `--default-block-public-access=true`
- **THEN** `admin` and owner can read/write/delete (`404` when unset on `GET`, `204` on idempotent `DELETE`), `auditor` holds read-only `GET` (`403` on `PUT`/`DELETE`), non-owner collaborators receive `403`, public `anonymous_access` mutations fail with `403 Forbidden`, and all calls emit `control` audit events (failing closed with `503` in `strict` mode)
