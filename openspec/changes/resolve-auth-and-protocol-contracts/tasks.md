# Tasks

## 1. Top-Level HTTP Boundary, Proxy Security & TLS

- [x] 1.1 Replace top-level `http.ServeMux` in `internal/server/server.go` with a raw `http.Handler` preserving uncleaned S3 paths (`//`, `.`, `..`), redirecting `GET /` to `/snowy` only for unauthenticated `Accept: text/html` requests, and returning `400 InvalidBucketName` XML for S3 requests targeting `/snowy`; verify with unit tests in `internal/server/server_test.go`.
- [x] 1.2 Wire `--trusted-proxies` (`127.0.0.1/8,::1/128`), `--public-url`, explicit `TrustHosts`, and paired `--tls-cert`/`--tls-key` validation (`tls.VersionTLS12` min) across `bootstrap/app.go` and `internal/server/server.go`; verify with `X-Forwarded-*` spoofing, `Host` rejection, and mismatched-TLS startup failure tests.

## 2. Principals, RBAC, Bootstrap & Bearer Authentication

- [ ] 2.1 Add migrations and models for `users` (`human`/`service`), `user_identities`, `api_tokens` (`snowy_tok_<id>_<secret>` SHA-256), `server_bootstrap`, and `bucket_grants`, enforcing `admin`/`member`/`auditor` policies and atomic `BEGIN IMMEDIATE` `last-human-admin` `409 Conflict` checks; verify with `tests/feature/` RBAC and `-race` concurrency tests.
- [ ] 2.2 Implement `auth.Via` Bearer guard (with debounced `last_used_at`), `POST /snowy/api/v1/bootstrap` (`409` on re-entry), dual-key throttled constant-time `POST /snowy/api/v1/login` (`401`/`429`), `POST /snowy/api/v1/logout`, and `/snowy/api/v1/auth/tokens` CRUD (`PATCH`); verify with `tests/feature/` auth & timing/rate-limit tests.

## 3. S3 Credentials, SigV4, Capability Matrix & Protocol Routing

- [ ] 3.1 Implement `s3_credentials` (`plain:<secret>` + `DecodeSecret` `encv1:` seam, `expires_at`, `session_token`), SigV4 header/presigned/`aws-chunked`+trailers verification, and streaming `POST /{bucket}` policy validation; verify with unit tests, `FuzzParseSigV4*`/`FuzzAwsChunkedReader`/`FuzzParsePostPolicy` targets, and `tests/integration/` (`aws-sdk-go-v2`).
- [ ] 3.2 Implement `owner_s3_access ∩ credential_grants` evaluation (`RenameObject`, `CopyObject`, `DeleteObjects`, `ListBuckets`, `ListObjectsV2` prefix boundaries), closed subresource allowlist (`?x-id`, ListObjects v1, `response-*`, `501`), virtual-hosted `--s3-domain` routing, `anonymous_access` + `PutBucketPolicy` (`400 MalformedPolicy`) + `BucketOwnerEnforced` + S3 `OPTIONS` CORS; verify with `tests/integration/` and Tigris S3 compatibility tests.

## 4. Control-Plane OpenAPI Lockstep & Metrics

- [ ] 4.1 Complete all `/snowy/api/v1/*` endpoints, update `internal/openapi/openapi.json` schemas, and implement `/snowy/metrics` (`401`/`403` for `member`, `200` for `auditor`/`admin`, `--metrics-public`, bounded labels, deleted-bucket cleanup); verify bidirectional OpenAPI coverage and metrics RBAC in `tests/feature/`.
