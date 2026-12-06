# Proposal

## Why

The initial repository assessment identified cross-spec contradictions and missing HTTP/API/authorization contracts across SnowyS3's authentication, RBAC, S3 protocol, and Control-Plane specifications. Freezing these contracts before implementing handlers, SigV4 verification, and routing prevents security regressions and conformance rework.

## What Changes

- Resolve the `auditor` vs `bucket_grants` contradiction, atomic `409 Conflict` last-human-admin guarantees, `login`/`logout`/token-update semantics, and `POST /bootstrap` response/re-entry behavior.
- Freeze the S3 operation-to-capability matrix (`RenameObject`, `CopyObject`, `DeleteObjects`, `ListBuckets`, `ListObjectsV2` prefix boundaries), deterministic `ExpiredToken` vs `InvalidAccessKeyId` errors, `BucketOwnerEnforced` ACL/OwnershipControls behavior, `PutBucketPolicy` strict subset validation, and unauthenticated CORS `OPTIONS` preflight handling.
- Specify raw uncleaned S3 path routing (eliminating `http.ServeMux` `301` path cleaning), `PUT /snowy` `400 InvalidBucketName` XML responses, the canonical closed subresource allowlist (`?x-id`, ListObjects v1, `response-*`), virtual-hosted port/dotted-bucket rules, `RenameObject` preconditions/self-rename, and streaming `POST /{bucket}` bounds.
- Disambiguate browser `GET /` redirect (`Accept: text/html`) vs unsigned S3 `403 AccessDenied`, define `/snowy/metrics` `403` and label-cardinality rules, and require paired `--tls-cert`/`--tls-key` validation with shared proxy/base-URL resolution across both planes.

## Capabilities

### New Capabilities

### Modified Capabilities
- `auth-principals-and-rbac`: Clarify `auditor` S3 eligibility, `last-human-admin` `409 Conflict` atomicity, `member` quota-lowering, `manage` grant scope, Bearer token format/lifecycle, and `bootstrap`/`login` contracts.
- `auth-s3-credentials`: Clarify `ExpiredToken` vs `InvalidAccessKeyId`, presigned/POST `X-Amz-Security-Token`, full S3 operation-to-capability matrix, `BucketOwnerEnforced` ACL endpoints, `PutBucketPolicy` rejection, and CORS preflight.
- `s3-protocol`: Freeze closed subresource/query allowlist, raw path preservation, `/snowy` S3 error handling, virtual-hosted port/dotted/root dispatch, `RenameObject` preconditions, and streaming `POST` bounds.
- `control-plane-and-observability`: Clarify `Accept: text/html` browser `GET /` detection, `/snowy/api/v1/*` route/error contracts, `/snowy/metrics` `403` & label bounds, TLS pair validation, and dual-plane proxy resolution.

## Impact

- `internal/server/`, `bootstrap/app.go`, `routes/api.go`, `routes/web.go`, `internal/openapi/openapi.json`
- Upcoming auth, RBAC, SigV4, S3 protocol, and metrics packages plus `tests/feature/`, `tests/integration/`, and fuzz targets.
