# Tasks: v1-control-plane-api

## 1. Shared Primitives (Pagination, Strict JSON Decoding, Canonical CORSRule)
- [x] 1.1 Move canonical `CORSRule` type, validation, and JSON codecs to `internal/storage/cors.go` and alias `s3.CORSRule = storage.CORSRule` in `internal/s3/cors.go`.
- [x] 1.2 Add `internal/apireq/json.go` shared strict JSON body decoder (`DisallowUnknownFields`, trailing-token check, configurable byte cap returning `413`, malformed/unknown JSON returning `400`).
- [x] 1.3 Add `actions/pagination.go` implementing `Page[T]`, opaque base64url keyset cursor encoding/decoding (resource-scoped), and strict `?limit=` / `?cursor=` validation (`422` with `errors` map).

## 2. New Control-Plane REST Endpoints & Audit Coverage
- [x] 2.1 Add `models.ViewToken`, `actions.GetToken`, and `GET /snowy/api/v1/auth/tokens/{token}` (`handlers/tokens.Show`).
- [x] 2.2 Add bucket versioning policies, `actions/versioning.go`, and `GET|PUT /snowy/api/v1/buckets/{bucket}/versioning` (`handlers/bucketversioning`).
- [x] 2.3 Add bucket lifecycle policies, `Get/Put/DeleteBucketLifecycle` in `actions/lifecycle.go`, and `GET|PUT|DELETE /snowy/api/v1/buckets/{bucket}/lifecycle` (`handlers/bucketlifecycle`).
- [x] 2.4 Add bucket lock policies, `actions/lock.go`, and `GET|PUT /snowy/api/v1/buckets/{bucket}/lock` (`handlers/bucketlock`).
- [x] 2.5 Add bucket encryption policies, `actions/bucket_encryption.go`, and `GET|PUT|DELETE /snowy/api/v1/buckets/{bucket}/encryption` (`handlers/bucketencryption`).
- [x] 2.6 Update `routes/api.go` and `middleware/audit.go` to wire all new endpoints and emit canonical `ControlPlane.*` audit actions + `PayloadTooLarge` error code.

## 3. Paginated Collection Envelopes & HTTP Normalization
- [x] 3.1 Wrap all 8 collection `GET` endpoints (`/users`, `/buckets`, `/keys`, `/auth/tokens`, `/backups`, `/webhooks`, `/buckets/{bucket}/grants`, `/webhooks/{webhook}/deliveries`) in `Page[T]` with deterministic keyset pagination.
- [x] 3.2 Update duplicate creation/rename collisions to return `409 Conflict` uniformly across `actions/users.go`, `actions/keys.go`, `actions/tokens.go`, and `actions/auth.go`.
- [x] 3.3 Update `POST /buckets/{bucket}/lifecycle/run` to accept JSON body `{"dry_run": bool}` (default `false` on empty body) via `apireq.DecodeStrictJSON`.
- [x] 3.4 Migrate `PUT /public-access-block`, `PUT /website`, `PUT /notifications`, and `POST /scan` to `apireq.DecodeStrictJSON` (`400`/`413`/`422` envelope consistency).
- [x] 3.5 Serialize `Bucket.cors_rules` as `[]storage.CORSRule` (never `null` or JSON string) across `actions/buckets.go` and `handlers/buckets/buckets.go`.
- [x] 3.6 Rename webhook route parameter `{name}` to `{webhook}` in `routes/api.go`, `handlers/webhooks`, `handlers/webhooktests`, `handlers/webhookdeliveries`, and refactor `actions.UpdateWebhook` (`gocognit <= 35`).

## 4. OpenAPI 3.1 Strict Parity & CLI Compatibility
- [x] 4.1 Implement dynamic `info.version` injection in `internal/openapi/openapi.go` and wire `routes/api.go` to inject `services.From(r).Version` / `build.Version`.
- [x] 4.2 Update `internal/openapi/openapi.json` for all new endpoints, paginated collection schemas, `CORSRule` array, `NotificationRuleInput`/`LifecycleRuleInput` split, `{webhook}` param, `HEAD` on probes/metrics, optional anonymous security on `/snowy/metrics`, `503` on audited & backup routes, and `400`/`403`/`409`/`413` responses.
- [x] 4.3 Update `internal/cli/` Control-Plane list commands (paginated fetch helper), `cmd_buckets.go` (`[]storage.CORSRule`), and `cmd_bucket_versioning_lifecycle.go` (JSON body `{"dry_run": ...}`).

## 5. Tests, Spec Sync, Archive & Verification
- [x] 5.1 Add comprehensive feature tests for new endpoints, pagination, `409` collisions, strict JSON (`400`/`413`/`422`), structured `cors_rules`, `dry_run` JSON body, and strict OpenAPI schema/live-response parity in `tests/feature/`.
- [x] 5.2 Update existing feature, integration, and CLI tests for intentional v1 breaking changes.
- [x] 5.3 Sync delta specs into canonical `openspec/specs/` and archive `v1-control-plane-api` cleanly.
- [x] 5.4 Run memory-capped formatting, vet, lint, complexity lint, OpenSpec validation, targeted `-race` tests, full non-race tests, and build.
