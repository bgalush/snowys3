## MODIFIED Requirements

### Requirement: Bearer Token Lifecycle and Constant-Time Login Throttling
Bearer tokens SHALL use `snowy_tok_<id>_<secret>` with debounced `last_used_at` updates. `POST /login` MUST enforce constant-time checks (`401`) with dual-key `429` throttling and `409` on duplicate `token_name`; `POST /logout` revokes the presenting token; `GET /auth/tokens/{token}` SHALL allow `admin` or owner without exposing secrets/hashes; and `POST`/`PATCH /auth/tokens*` MUST authorize before validating (`403` before `422`) and return `409` on duplicate names.

#### Scenario: Logout revokes only the presenting Bearer token
- **WHEN** a user holding two active Bearer tokens calls `POST /snowy/api/v1/logout` using token A
- **THEN** token A immediately fails authentication with `401 Unauthorized` while token B remains valid

#### Scenario: Unprivileged callers receive 403 before 422 on token mutations
- **WHEN** an `auditor` or a `member` targeting another user's token sends an invalid payload to `POST /snowy/api/v1/auth/tokens` or `PATCH /snowy/api/v1/auth/tokens/{token}`
- **THEN** the Control Plane rejects the request with `403 Forbidden` before returning any `422 Unprocessable Entity` validation error

#### Scenario: Single-token GET allows admin or owner and denies other principals
- **WHEN** an `admin`, owning `member`, owning `auditor`, or non-owning `member`/`auditor` calls `GET /snowy/api/v1/auth/tokens/{token}` (by `token_id` or `name`)
- **THEN** the `admin` and owning principal receive `200 OK` with token metadata omitting raw secret and hash, while non-owning non-admin callers receive `403 Forbidden`

### Requirement: Webhook Target RBAC and Non-Admin Catalog Redaction
Mutating or testing webhook targets (`POST/PATCH/DELETE /snowy/api/v1/webhooks*`, `POST /snowy/api/v1/webhooks/{webhook}/test`) SHALL be `admin`-only (`403` for `member`/`auditor`). `GET /snowy/api/v1/webhooks` and `GET /snowy/api/v1/webhooks/{webhook}` SHALL return full non-secret metadata to `admin` and a redacted catalog (`name`, `arn`, `enabled`, timestamps; omitting `url`, `has_secret`, `has_auth_token`) to non-admins; raw secrets MUST NEVER be returned.

#### Scenario: Member and auditor receive redacted webhook catalog and cannot mutate or probe targets
- **WHEN** an authenticated `member` or `auditor` calls `GET /snowy/api/v1/webhooks`, `GET /snowy/api/v1/webhooks/{webhook}`, and mutating/test webhook endpoints
- **THEN** `GET` endpoints return `200 OK` containing only `{name, arn, enabled, created_at, updated_at}` without `url`, `has_secret`, `has_auth_token`, or raw secrets, while `POST`, `PATCH`, `DELETE`, and `/test` return `403 Forbidden`

### Requirement: Bucket Event Notification and Webhook Delivery History RBAC
`GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/notifications` and S3 `GET/PUT /{bucket}?notification` SHALL allow `admin` and bucket owner (`owner_id`) to read and mutate rules binding to existing `enabled` admin-managed webhook targets, allow `auditor` read-only Control-Plane `GET`, and deny non-owner collaborators (`403`). `GET /snowy/api/v1/webhooks/{webhook}/deliveries` SHALL allow `admin` and `auditor` and deny `member` (`403`).

#### Scenario: Bucket owner configures notifications against admin targets while collaborators and members respect RBAC boundaries
- **WHEN** a bucket owner, `admin`, `auditor`, and collaborator with `manage` grant call bucket notification and webhook delivery endpoints
- **THEN** owner and `admin` can read/put/delete bucket notification rules referencing enabled targets, `auditor` can read notifications and webhook deliveries (`403` on mutations), collaborators receive `403` on bucket notifications, and `member` callers receive `403` on `/webhooks/{webhook}/deliveries`
