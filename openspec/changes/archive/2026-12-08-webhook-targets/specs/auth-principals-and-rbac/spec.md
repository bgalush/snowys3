# Delta Specification: Auth Principals and RBAC

## ADDED Requirements

### Requirement: Webhook Target RBAC and Non-Admin Catalog Redaction
Mutating or testing webhook targets (`POST/PATCH/DELETE /snowy/api/v1/webhooks*`, `POST /snowy/api/v1/webhooks/{name}/test`) SHALL be `admin`-only (`403` for `member`/`auditor`). `GET /snowy/api/v1/webhooks` and `GET /snowy/api/v1/webhooks/{name}` SHALL return full non-secret metadata to `admin` and a redacted catalog (`name`, `arn`, `enabled`, timestamps; omitting `url`, `has_secret`, `has_auth_token`) to non-admins; raw secrets MUST NEVER be returned.

#### Scenario: Member and auditor receive redacted webhook catalog and cannot mutate or probe targets
- **WHEN** an authenticated `member` or `auditor` calls `GET /snowy/api/v1/webhooks`, `GET /snowy/api/v1/webhooks/{name}`, and mutating/test webhook endpoints
- **THEN** `GET` endpoints return `200 OK` containing only `{name, arn, enabled, created_at, updated_at}` without `url`, `has_secret`, `has_auth_token`, or raw secrets, while `POST`, `PATCH`, `DELETE`, and `/test` return `403 Forbidden`
