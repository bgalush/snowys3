# Proposal

## Why

Before locking the `v1.0.0` Control-Plane HTTP contract, SnowyS3's REST API needs to close remaining CRUD gaps (single-token lookup plus Control-Plane endpoints for bucket versioning, lifecycle, Object Lock, and encryption so Phase 6 `snowy bucket` commands can use a single Bearer-auth plane), paginate all collection endpoints, normalize HTTP status codes/validation envelopes/schemas, and eliminate OpenAPI 3.1 drift.

## What Changes

- **New Control-Plane REST endpoints & audit actions:**
  - Add `GET /snowy/api/v1/auth/tokens/{token}` (admin or owning principal, optional `?user=`, never returning secrets/hashes).
  - Add `GET|PUT /snowy/api/v1/buckets/{bucket}/versioning` (manages `unversioned`/`enabled`/`suspended`, respecting Object Lock and `filetree` invariants).
  - Add `GET|PUT|DELETE /snowy/api/v1/buckets/{bucket}/lifecycle` (clean JSON lifecycle rules validated via `internal/lifecycle`).
  - Add `GET|PUT /snowy/api/v1/buckets/{bucket}/lock` (inspects Object Lock status + default retention, enables Object Lock, and sets/clears default retention respecting versioning & `filetree` invariants).
  - Add `GET|PUT|DELETE /snowy/api/v1/buckets/{bucket}/encryption` (manages SSE-S3 bucket default encryption respecting master-key and `filetree` invariants).
  - Emit structured Control-Plane audit actions for all new routes.
- **BREAKING — Paginated collection envelopes:**
  - Wrap all 8 collection `GET` endpoints (`/users`, `/buckets`, `/keys`, `/auth/tokens`, `/backups`, `/webhooks`, `/buckets/{bucket}/grants`, `/webhooks/{webhook}/deliveries`) in `{"items": [...], "next_cursor": "..."}` (`items` always `[]` when empty; `next_cursor` omitted on final page) with bounded `?limit=` (default `100`, max `1000`, `422` on invalid values) and opaque base64url `?cursor=` (`422` on malformed or cross-resource cursors).
  - Update `internal/cli/` Control-Plane list decoders to paginate through `{"items", "next_cursor"}` transparently.
- **BREAKING — HTTP semantics, validation, and schema normalization:**
  - Uniformly return `409 Conflict` for duplicate resource creation/rename collisions across `POST /users`, `POST/PATCH /keys`, `POST/PATCH /auth/tokens`, and `POST /login` (matching `POST /buckets` and `POST /webhooks`).
  - Standardize unconfigured bucket subresource `GET` semantics: optional discrete config documents with `DELETE` (`public-access-block`, `website`, `lifecycle`, `encryption`) return `404 Not Found` when unset; always-present bucket state & rule collections (`versioning`, `lock`, `notifications`) always return `200 OK` with default/empty state.
  - Standardize `dry_run` transport to JSON body `{"dry_run": bool}` on both `POST /buckets/{bucket}/scan` and `POST /buckets/{bucket}/lifecycle/run` (updating `internal/cli/`).
  - Share a strict JSON request decoder (`64 KiB` cap for config payloads, `512 KiB` for lifecycle rules, `DisallowUnknownFields()`, trailing-token rejection) returning `400` on malformed JSON / unknown fields, `413` on oversized bodies, and `422` with `{"message": "...", "errors": {...}}` on field-level validation errors across bucket config and run endpoints.
  - Serialize `Bucket.cors_rules` as a typed JSON array of `storage.CORSRule` objects (never `null` or JSON-encoded string) across `GET/POST/PATCH /buckets` (updating `internal/cli/` bucket commands).
  - Normalize webhook path parameter from `{name}` to `{webhook}` in `routes/api.go`, handlers, and `openapi.json`.
  - Refactor `actions.UpdateWebhook` cognitive complexity to `<= 35`.
- **OpenAPI 3.1 strict parity:**
  - Inject `info.version` dynamically from `build.Version` (removing hardcoded `"0.1.0"`).
  - Split `NotificationRuleInput` vs `NotificationRule` (and `LifecycleRuleInput` vs `LifecycleRule`) so `id` is optional on `PUT` requests and required on responses.
  - Document `HEAD` on `/snowy/healthz`, `/snowy/readyz`, `/snowy/metrics`, optional anonymous security on `/snowy/metrics`, `503` on strict-audit & backup routes, and complete `400`/`403`/`409`/`413` responses.
  - Strengthen `tests/feature/openapi_test.go` to validate route/method/param/status/schema parity against live responses.

## Capabilities

### New Capabilities

### Modified Capabilities
- `control-plane-and-observability`: Add token GET and bucket versioning/lifecycle/lock/encryption REST endpoints, paginated `{items, next_cursor}` collections, uniform `409`/`400`/`413`/`422` HTTP semantics, JSON-body `dry_run` on lifecycle runs, `{webhook}` path param, structured `cors_rules`, and dynamic OpenAPI 3.1 parity.
- `auth-principals-and-rbac`: Add `GET /snowy/api/v1/auth/tokens/{token}` policy, `409 Conflict` duplicate user/token/login semantics, bucket versioning/lifecycle/lock/encryption RBAC policies, and `{webhook}` path parameter naming.
- `auth-s3-credentials`: Normalize duplicate S3 key name creation/update collisions to `409 Conflict` and align `Bucket.cors_rules` with structured `storage.CORSRule` arrays.
- `storage-buckets`: Move canonical `CORSRule` type/validation into `internal/storage` and document Control-Plane bucket versioning, lifecycle, Object Lock, and encryption configuration parity.

## Impact

- `internal/storage/` (`cors.go`), `internal/s3/` (`cors.go` alias), `internal/apireq/` (strict JSON decode helper), `internal/openapi/` (`openapi.go`, `openapi.json`).
- `models/` (`policies.go`, `policies_buckets.go`), `actions/` (`pagination.go`, `auth.go`, `tokens.go`, `users.go`, `keys.go`, `buckets.go`, `grants.go`, `backups.go`, `webhooks.go`, `lifecycle.go`, `versioning.go`, `lock.go`, `bucket_encryption.go`).
- `handlers/` (existing handlers + new `bucketversioning`, `bucketlock`, `bucketencryption`), `routes/api.go`, `middleware/audit.go`.
- `internal/cli/` (paginated list helper, `cors_rules` array, `lifecycle/run` JSON body).
- `tests/feature/`, `tests/integration/`, `tests/cli/`.
