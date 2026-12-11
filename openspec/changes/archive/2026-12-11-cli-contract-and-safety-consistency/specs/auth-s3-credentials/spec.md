## MODIFIED Requirements

### Requirement: User-Owned S3 Credentials with STS and Encryption Seams
Every S3 credential SHALL belong to a `users` principal (`user_id`), enforce per-user unique key names (`409 Conflict`), expose owning `username` on Control-Plane responses, default `GET /snowy/api/v1/keys` to caller keys unless `?user=` or `?all=true` (admin/auditor) is passed, resolve `/keys/{key}` by `access_key_id` then per-user `name` (`?user=`), store secrets via `encv1:` or `plain:`, and verify `X-Amz-Security-Token` in constant time.

#### Scenario: Expired S3 credential rejected
- **WHEN** an S3 request authenticates via SigV4 or presigned URL using a credential whose `expires_at` is in the past
- **THEN** the system rejects the request with `403 AccessDenied` (`ExpiredToken` while row exists, `InvalidAccessKeyId` after reaping) and background cleanup reaps expired rows

#### Scenario: Temporary session credential verifies X-Amz-Security-Token
- **WHEN** a credential row has a non-null `session_token` (stored as `encv1:` when keyed, or `plain:` / legacy unprefixed plaintext) and an S3 client signs a header or presigned URL request
- **THEN** SigV4 verification decodes `session_token`, succeeds only when `X-Amz-Security-Token` matches in constant time, zeroes transient plaintext bytes, and fails closed if an `encv1:` token lacks a persistent key

#### Scenario: Duplicate S3 key name rejected with 409 Conflict
- **WHEN** an authorized caller calls `POST /snowy/api/v1/keys` or `PATCH /snowy/api/v1/keys/{key}` with a key `name` already owned by the same user
- **THEN** the Control Plane rejects the request with `409 Conflict`

#### Scenario: Control-Plane key listing defaults to caller keys and supports lookup by name or access key ID
- **WHEN** an `admin` creates S3 keys for both `admin` and `alice`, then calls `GET /snowy/api/v1/keys`, `GET /snowy/api/v1/keys?all=true`, `GET /snowy/api/v1/keys?user=alice`, and `GET /snowy/api/v1/keys/alice-key?user=alice`
- **THEN** bare `GET /keys` returns only `admin`'s own keys, `?all=true` returns keys across all users with each item's `username`, `?user=alice` returns only `alice`'s keys, and `GET /keys/alice-key?user=alice` resolves `alice`'s key by name while still supporting lookup by `access_key_id`
