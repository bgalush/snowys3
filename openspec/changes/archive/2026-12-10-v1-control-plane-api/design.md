# Design: Control-Plane REST API v1 Normalization, Pagination & OpenAPI Parity

## Architecture & Key Decisions

### 1. Paginated Collection Envelopes (`actions/pagination.go`)
- Every collection `GET` endpoint returns `actions.Page[T]`:
  ```go
  type Page[T any] struct {
      Items      []T    `json:"items"`
      NextCursor string `json:"next_cursor,omitempty"`
  }
  ```
- `NewPage[T](items []T, nextCursor string)` guarantees `Items` is always a non-nil slice (`[]T{}` when empty) so JSON always encodes `"items": []` (never `null`). `next_cursor` is omitted when no additional pages exist.
- Query parameters:
  - `?limit=<int>`: default `100`, maximum `1000`. Rejected with `422 Unprocessable Entity` (`{"message": "...", "errors": {"limit": [...]}}`) when repeated, non-integer, `<= 0`, or `> 1000`.
  - `?cursor=<opaque>`: raw base64url-encoded compact JSON `{"v":1,"r":"<resource>","k":"<key>","i":<id>,"t":<unix_nano>}`. Rejected with `422 Unprocessable Entity` (`{"message": "...", "errors": {"cursor": [...]}}`) on malformed base64url, invalid JSON, unknown version, mismatched resource tag, or missing required keyset fields.
- Authorization & resource-existence checks (`401`/`403`/`404`) execute **before** query parameter validation so unauthorized callers cannot probe pagination validation.
- Deterministic keyset ordering per collection:
  - `/users`: `username ASC` (`k = username`, SQL keyset `WHERE username > ? ORDER BY username ASC LIMIT limit+1`).
  - `/buckets`: `name ASC` (`k = name`, filtered after visibility resolution).
  - `/keys`: `id ASC` (`i = id`, SQL keyset `WHERE id > ? ORDER BY id ASC LIMIT limit+1`).
  - `/auth/tokens`: `id ASC` (`i = id`, SQL keyset `WHERE user_id = ? AND id > ? ORDER BY id ASC LIMIT limit+1`).
  - `/backups`: newest-first `(CreatedAt DESC, seq DESC, Name DESC)` (`k = name, t = created_at_unix_nano`).
  - `/webhooks`: `name ASC` (`k = name`, SQL keyset `WHERE name > ? ORDER BY name ASC LIMIT limit+1`).
  - `/buckets/{bucket}/grants`: `(username ASC, user_id ASC)` (`k = username, i = user_id`).
  - `/webhooks/{webhook}/deliveries`: newest-first ring order (`k = delivery_id, t = created_at_unix_nano`).

### 2. Shared Strict JSON Decoder (`internal/apireq/json.go`)
- `DecodeStrictJSON[T any](r *web.Request, maxBytes int64, allowEmpty bool) (T, error)`:
  - Caps reads at `maxBytes` (`64 KiB` for config/action payloads; `512 KiB` for lifecycle rules matching `lifecycle.MaxLifecycleJSONBytes`), returning `413 Request Entity Too Large` when exceeded.
  - Uses `json.NewDecoder` with `DisallowUnknownFields()` and verifies no trailing tokens remain after the root value, returning `400 Bad Request` on malformed JSON, empty body (when `!allowEmpty`), unknown fields, or trailing tokens.
  - All handlers authorize first (`401`/`403`/`404`) before calling `DecodeStrictJSON`, then actions return `*web.InputError` (`422` with `{"message": "...", "errors": {...}}`) for field-level semantic validation failures.

### 3. Bucket Subresource Endpoints & Unconfigured `GET` Rule
- **Optional discrete configuration documents (`PUT`/`DELETE`, `GET` returns `404` when unset, `DELETE` returns `204` idempotently):**
  - `/buckets/{bucket}/public-access-block`
  - `/buckets/{bucket}/website`
  - `/buckets/{bucket}/lifecycle`
  - `/buckets/{bucket}/encryption`
- **Always-present bucket state & rule collections (`GET` always returns `200 OK`):**
  - `/buckets/{bucket}/versioning` (`{"bucket": "...", "status": "unversioned"|"enabled"|"suspended"}`)
  - `/buckets/{bucket}/lock` (`{"bucket": "...", "enabled": false}` or `{"bucket": "...", "enabled": true, "default_retention": {...}}`)
  - `/buckets/{bucket}/notifications` (`{"bucket": "...", "rules": [...]}`)
- **RBAC:** `admin`, `auditor`, and bucket `owner` may `GET`; `admin` and bucket `owner` may `PUT`/`DELETE` (`403` for `auditor` and non-owner collaborators).
- **Storage state errors:** `storage.ErrInvalidBucketState` (e.g., `filetree` unsupported, suspending versioning on Object Lock bucket, enabling Object Lock without versioning enabled) maps to `409 Conflict`. `storage.ErrSSENotConfigured` (enabling SSE-S3 without configured master key) maps to `422 Unprocessable Entity`.

### 4. Structured `Bucket.cors_rules`
- Move canonical `CORSRule`, `ValidateCORSRules`, `ParseCORSRulesJSON`, and `MarshalCORSRulesJSON` into `internal/storage/cors.go` and alias `s3.CORSRule = storage.CORSRule` in `internal/s3/cors.go`.
- `actions.Bucket.CORSRules` is `[]storage.CORSRule` (always `[]`, never `null` or JSON-encoded string).
- `POST /buckets` and `PATCH /buckets/{bucket}` accept `cors_rules` as a typed JSON array of `storage.CORSRule` objects (`[]` or `null` clears CORS rules on `PATCH`).

### 5. Duplicate Creation -> `409 Conflict` & Webhook Normalization
- `POST /users`, `POST/PATCH /keys`, `POST/PATCH /auth/tokens`, and `POST /login` (duplicate `token_name`) return `409 Conflict` uniformly.
- Rename webhook route parameter `{name}` -> `{webhook}` across `routes/api.go`, handlers, and `openapi.json`.
- Extract validation, encryption, and update-map helpers in `actions/webhooks.go` so `UpdateWebhook` cognitive complexity is `<= 35`.

### 6. Dynamic OpenAPI 3.1 Parity (`internal/openapi/`)
- `openapi.Render(version string)` dynamically injects `info.version` from `services.From(r).Version` / `build.Version` (never hardcoded `"0.1.0"`).
- Split `NotificationRuleInput` / `NotificationRule` and `LifecycleRuleInput` / `LifecycleRule` schemas (`id` optional on `PUT` requests, required on responses).
- Document `HEAD` on `/snowy/healthz`, `/snowy/readyz`, `/snowy/metrics`; optional anonymous security `[{}, {"bearerAuth": []}]` on `/snowy/metrics`; `503` across all audited `/snowy/api/v1/*` and `/backups*` routes; and complete `400`/`403`/`409`/`413` responses.
