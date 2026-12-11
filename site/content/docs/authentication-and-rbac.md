---
title: Authentication, Users & RBAC
weight: 3
---

SnowyS3 uses a unified principal model for both the Control-Plane REST API (`/snowy/api/v1/*`) and the S3 Data Plane (`/`).

## Principals & Naming

Every account in SnowyS3 is stored in `users` with a `kind` discriminator:

- **`human`**: Interactive operator or user account with a password (`snowy login` supported).
- **`service`**: Non-interactive account for CI pipelines, backup jobs, or agents (`password = NULL`; interactive password and browser login are always rejected).

### Resource Slug Naming

Usernames, S3 key names, API token names, and CLI profile names are addressed by natural keys (no synthetic resource GUIDs) and must match:

```text
^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$
```

Invalid names are rejected with `422 Unprocessable Entity`.

### Disabling Principals & Lockout Protection

- Disabling a principal (`snowy user update <user> --disabled=true`) immediately invalidates all of their Control-Plane Bearer tokens, ephemeral browser sessions, and S3 SigV4 credentials.
- **Last-human-admin protection:** Once initialized, SnowyS3 enforces atomically that at least one enabled `human` `admin` remains active—even if `service` admins exist. Attempts to demote, disable, or delete the last enabled `human` `admin` fail with `409 Conflict`.

---

## Control-Plane Roles

Every principal holds one of three fixed Control-Plane roles:

| Role | Control Plane (`/snowy/api/v1/*`) | `/snowy/metrics` | S3 Data Plane (`/`) |
| :--- | :--- | :--- | :--- |
| **`admin`** | Full control over users, buckets, quotas, grants, keys, tokens, scans, backups, and master key rotation (`POST /snowy/api/v1/encryption/rotate`). | Allowed | Implicit full S3 access on all buckets. |
| **`member`** | Manages own tokens, S3 keys, owned buckets (creating buckets when `--allow-member-bucket-create=true`), and grants on owned buckets. | `403 Forbidden` | Full access on owned buckets + granted permissions via `bucket_grants`. |
| **`auditor`** | Read-only visibility into users, buckets, and quotas with all secret material omitted. | Allowed | No implicit S3 object access (only explicit `bucket_grants`). |

### Member Quota Bounds

When `--allow-member-bucket-create` is enabled (default `true`), `member` principals can create buckets and become their `owner_id`, inheriting `--default-bucket-max-bytes` and `--default-bucket-max-objects`. A `member` owner may **lower** a non-zero quota on their own bucket, but only an `admin` may raise a quota or set it to `0` (unlimited) (`403 Forbidden` otherwise).

---

## Control-Plane Bearer Tokens

Control-Plane endpoints authenticate via `Authorization: Bearer snowy_tok_<id>_<secret>`:

- Raw token secrets are returned **once** on creation (`snowy login`, `snowy init`, `snowy token create`) and stored exclusively as SHA-256 hashes in SQLite.
- Tokens support optional expiration (`--expires 30d` or RFC 3339) and constant-time verification.
- `POST /snowy/api/v1/login` enforces constant-time password verification (returning `401` identically for unknown, disabled, or `service` accounts) with dual-key `(username+ip, username, ip)` rate limiting (`429 Too Many Requests`).
- `snowy logout` (`POST /snowy/api/v1/logout`) revokes only the presenting Bearer token.

```sh
# Mint a 30-day Control-Plane token for a service account (admin)
snowy token create ci-deploy --user ci-bot --expires 30d
```

---

## Ephemeral Browser Sessions & CLI Device Login

SnowyS3 remains headless in v1—there is **no browser Admin UI or SPA dashboard**. Instead, the Control Plane serves minimal, server-rendered HTML pages solely for interactive CLI device-code authorization (`/snowy/login`, `/snowy/logout`, and `/snowy/login/device`), allowing operators to use browser password managers and 1-click returning-user approvals without opening a localhost callback port. Virtual-hosted S3 domains (`<bucket>.<s3-domain>`) and Static Website Hosting hosts (`--website-domain`, `--website-custom-domains`) never expose `/snowy*` routes.

### Ephemeral Human-Only Browser Sessions

- **Memory-backed & Ephemeral:** Browser sessions live strictly in RAM using the embedded framework's `memory` session driver with its default `120m` idle timeout (no SQLite `sessions` table and no persistent "Remember me" cookies). Restarting `snowy serve` drops active browser sessions.
- **Strict `/snowy` Cookie Isolation:** Sign-in sets the `snowy_session` cookie scoped strictly to `Path=/snowy` with `HttpOnly`, `SameSite=Lax`, and `Secure` over HTTPS (`SecureAuto`), ensuring browsers never attach session cookies to `/` S3 Data-Plane requests on the same host.
- **Human-Only & Shared Login Hardening:** Only enabled `human` principals may sign in via `/snowy/login`; `service` principals are rejected with `401 Unauthorized` without establishing a session. Browser sign-in shares the exact constant-time bcrypt verification, transparent password rehashing, and dual-key `(username+ip, username, ip)` rate limiting used by `POST /snowy/api/v1/login`.
- **Immediate Invalidation & Fixation Protection:** Session IDs regenerate automatically on sign-in (preventing session fixation). Active browser sessions invalidate immediately upon `POST /snowy/logout` (including "Switch account"), principal disablement, password change (via password-hash session fingerprinting), or server restart.
- **Strict Security Headers & CSRF:** All `/snowy/login`, `/snowy/logout`, and `/snowy/login/device` routes enforce CSRF tokens (`419` on mismatch), restrict `?next=` redirect targets strictly to relative `/snowy` paths (blocking external URLs, schemes, or `//` open redirects), and emit `Cache-Control: no-store`, `Pragma: no-cache`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`.

### CLI Device-Code Authorization Flow

1. **Start Challenge (`POST /snowy/api/v1/auth/device`):** Rate-limited per IP (`20/min`) and backed by a bounded, TTL-swept in-memory store (`1024` active challenges max, returning `429 Too Many Requests` when full; `5m` default TTL, `2s` default poll interval; raw `device_code` stored exclusively as a SHA-256 hash). Accepts optional `token_name`, `expires_at`, and `client_label`, returning `201 Created` with `{device_code, user_code, verification_uri, verification_uri_complete, expires_in, interval}`. `user_code` is an unambiguous 8-character uppercase code (`XXXX-XXXX`, normalized by uppercasing and stripping spaces/hyphens on lookup).
2. **Browser Sign-In & Approval (`/snowy/login/device`):** Guests redirect to `/snowy/login?next=...` to sign in; returning users with an active `snowy_session` skip password entry and land directly on a 1-click **Approve / Deny** page (with a **Switch account** button posting to `/snowy/logout`). Code lookups are per-IP rate-limited (`30/min`), and approval always requires an explicit CSRF-protected `POST` displaying the matching `user_code`, `client_label`, and requested token options—never auto-approving on `GET`. If a requested `token_name` collides with an existing token for that principal, approval returns `409 Conflict` without minting a duplicate.
3. **Single-Use Token Pickup (`POST /snowy/api/v1/auth/device/token`):** The CLI polls with `{device_code}`:
   - `202 Accepted` (`{"status": "pending", "interval": ...}`) while awaiting browser approval.
   - `429 Too Many Requests` (`Retry-After`, `{"status": "slow_down", "interval": ...}`) when polling faster than allowed or exceeding per-IP limits.
   - `200 OK` (`{user, token, token_info}`) once approved, returning a newly minted `snowy_tok_<id>_<secret>` Bearer token **once** and immediately deleting the challenge from memory (subsequent polls return `410 Gone`).
   - `403 Forbidden` (`{"status": "denied", ...}`) when explicitly denied in the browser (single-use).
   - `410 Gone` (`{"status": "expired", ...}`) when expired, already picked up, or given an unknown `device_code`.

Device login mints only a Control-Plane Bearer token and never creates or rotates S3 SigV4 keys.

---

## S3 SigV4 Credentials

Every S3 access key belongs to a principal (`user_id`):

- **Secret encryption at rest & rotation:** When `--master-key` (`SNOWY_SERVER_MASTER_KEY` / `*_FILE`) is set, S3 `secret_access_key` values are encrypted with AES-256-GCM (`encv1:`) using a domain-separated HKDF-SHA256 subkey (`"snowy-s3-credential-v1"`, strictly separate from `"snowy-sse-s3-kek-v1"` used for `SSE-S3` blob DEKs) and row-bound AAD `(user_id, access_key_id)`. Pass `--previous-master-keys` (`SNOWY_SERVER_PREVIOUS_MASTER_KEYS` / `*_FILE`) for zero-downtime decryption during master key rotation, and re-wrap rows onto the current key via `POST /snowy/api/v1/encryption/rotate` (`admin` only) or offline `snowy encryption rotate --offline`. Without a persistent `--master-key` (or in `--dev` mode), credential secrets are stored with a `plain:` prefix; decoding `encv1:` without the matching persistent key fails closed.
- **Expiration:** Keys support optional `expires_at`; expired keys return `403 ExpiredToken` and are reaped in the background.
- **Session tokens:** Temporary credentials with `session_token` verify `X-Amz-Security-Token` in constant time; long-term keys reject unexpected `X-Amz-Security-Token` headers.
- **Default bucket type:** Keys can optionally override `default_bucket_type` (`cas`, `filetree`, or `memory`) for S3 `CreateBucket`.

---

## Bucket Collaboration (`bucket_grants`) & Key Scoping

### Cross-Principal Bucket Grants

Bucket owners (`owner_id`) and `admin` principals can grant other `human` or `service` principals access to a bucket using a subset of five capabilities: `read`, `write`, `delete`, `list`, `manage`.

```sh
# Allow service account ci-runner to read, write, and list objects in artifacts
snowy bucket grant set artifacts ci-runner --permissions read,write,list
```

- Only `admin` and `owner_id` may add, update, or revoke `bucket_grants` or delete the bucket.
- Collaborators holding `manage` can perform S3 bucket-level management (`PutBucketPolicy`, `PutBucketCors`, `ListBucketMultipartUploads`, `AbortMultipartUpload`) without delegating new `bucket_grants`.

### Capability-Scoped S3 Keys

An S3 key either inherits its owner's S3 permissions (`--grants inherit`, the default) or restricts access to specific buckets, optional key prefixes, and actions. Effective access is always the intersection:

```text
effective_s3_access = owner_s3_access ∩ credential_grants
```

A key can **never** widen its owner's permissions.

#### Example: Append-Only Restic Backup Key

Allow uploading/reading anywhere in `backups`, but restrict `delete` to `locks/`:

```sh
snowy key create restic-laptop \
  --grants '[{"bucket":"backups","key_prefix":"","actions":["read","write","list"]},{"bucket":"backups","key_prefix":"locks/","actions":["delete"]}]'
```

You can also use the shorthand syntax for single-rule keys:

```sh
snowy key create team-a-ro --grants 'shared/team-a/:read,list'
```

### Operation-to-Capability Matrix

| S3 Operation | Required Capability |
| :--- | :--- |
| `GetObject`, `HeadObject`, `GetObjectAttributes`, `GetObjectTagging` | `read` on key (`?versionId=` on `GetObjectAttributes` requires authentication; anonymous `GetObject`/`HeadObject` omit `x-amz-object-lock-*` headers) |
| `GetObjectRetention`, `GetObjectLegalHold` | Authenticated `read` on key (`403 AccessDenied` for anonymous callers even on `download`/`public` buckets) |
| `PutObject`, `PutObjectTagging`, `DeleteObjectTagging`, `CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload`, `POST` upload | `write` on key (allows create, overwrite, and write-time `x-amz-object-lock-*` headers without `delete`) |
| `PutObjectRetention` *(without `x-amz-bypass-governance-retention: true`)* | Authenticated `write` on key (initial set or forward `RetainUntilDate` extension in the same mode) |
| `DeleteObject`, `DeleteObjects` *(without `x-amz-bypass-governance-retention: true`)* | `delete` per key (`DeleteObjects` returns partial-failure XML) |
| `PutObjectRetention` *(shortening, clearing, or `GOVERNANCE` → `COMPLIANCE` mode change)*, `DeleteObject`, `DeleteObjects` *(with SigV4-signed `x-amz-bypass-governance-retention: true`)* | `admin` or bucket owner (`owner_id`) **only** (`403 AccessDenied` for delegated collaborators, scoped backup keys, or unsigned bypass headers) |
| `PutObjectLegalHold` (`ON` or `OFF`) | `admin` or bucket owner (`owner_id`) **only** (`403 AccessDenied` for delegated collaborators) |
| `CopyObject`, `UploadPartCopy` | `read` on source key **and** `write` on destination key |
| `RenameObject` | `delete` on source key **and** `write` on destination key |
| `ListObjects`, `ListObjectsV2`, `ListObjectVersions`, `HeadBucket`, `GetBucketLocation` | `list` matching requested `prefix` |
| `ListBuckets` (`GET /`) | Returns `200 OK` filtered to buckets where the key has any effective action |
| `PutBucketPolicy`, `PutBucketCors`, `ListBucketMultipartUploads`, `AbortMultipartUpload` | `manage` on bucket |
| `Get/PutBucketVersioning`, `Get/PutObjectLockConfiguration`, `Get/Put/DeleteBucketEncryption`, `Get/Put/DeletePublicAccessBlock`, `GetBucketPolicyStatus`, `Get/Put/DeleteBucketWebsite`, `Get/PutBucketNotificationConfiguration`, `Get/Put/DeleteBucketTagging`, `Get/Put/DeleteBucketLifecycleConfiguration` | `admin` or bucket owner (`owner_id`) **only** (`403 AccessDenied` for collaborators) |

### Encryption & Key Rotation RBAC

- **Bucket Default Encryption (`?encryption`):** `GetBucketEncryption`, `PutBucketEncryption`, and `DeleteBucketEncryption` are restricted strictly to `admin` and the bucket's `owner_id` (`403 AccessDenied` for delegated collaborators, even with `manage`).
- **Online Master Key Rotation (`POST /snowy/api/v1/encryption/rotate`):** Strictly **`admin` only** (`401 Unauthorized` when unauthenticated, `403 Forbidden` for `member` and `auditor`, and `422 Unprocessable Entity` if the server is running without a persistent `--master-key` or cannot decrypt stored rows with the configured current and previous keys).

### Webhook Target RBAC

- **Target Management & Live Ping (`POST/PATCH/DELETE /snowy/api/v1/webhooks*`, `POST /snowy/api/v1/webhooks/{name}/test`):** Strictly **`admin` only** (`401 Unauthorized` when unauthenticated, `403 Forbidden` for `member` and `auditor`). Non-admins can never register arbitrary outbound URLs or trigger outbound HTTP probes.
- **Role-Scoped Target Discovery (`GET /snowy/api/v1/webhooks`, `GET /snowy/api/v1/webhooks/{name}`):**
  - `admin` receives `{name, arn, url, enabled, has_secret, has_auth_token, created_at, updated_at}`.
  - Authenticated `member` and `auditor` receive a safe non-secret catalog `{name, arn, enabled, created_at, updated_at}` that omits `url`, `has_secret`, and `has_auth_token`.
  - Raw `secret` and `auth_token` values are encrypted at rest and **never** returned by any endpoint to any role.
- **Recent Delivery Inspection (`GET /snowy/api/v1/webhooks/{name}/deliveries`):** Restricted to `admin` and `auditor` (`403 Forbidden` for `member`, `404 Not Found` for nonexistent targets).
- **Bucket Event Notification Rules (`GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/notifications` and S3 `?notification`):** `admin` and bucket owner (`owner_id`) may read, create/replace, and delete rules; `auditor` has read-only `GET` access on the Control Plane; non-owner collaborators (even with `manage` grants) are denied with `403`. Non-admin bucket owners can only bind to existing, `enabled` admin-managed targets—they can never register arbitrary URLs.

### Backup-Safe Object Lock RBAC

SnowyS3 intentionally separates **locking** from **unlocking** so backup tools (`restic`, `kopia`, `borg`) can write immutable backups without holding credentials capable of defeating them:

- **Locking (`write` grant):** Any authenticated backup key with bucket `write` permission can upload objects with `x-amz-object-lock-*` headers and call `PutObjectRetention` without bypass to set initial retention or extend `RetainUntilDate` forward in the same mode.
- **Bypassing & Legal Holds (`admin` or bucket owner only):** Passing `x-amz-bypass-governance-retention: true` (which MUST also be cryptographically signed in SigV4 `SignedHeaders` on `PutObjectRetention`, `DeleteObject`, or `DeleteObjects` — including shortening, clearing, or upgrading active `GOVERNANCE` objects to `COMPLIANCE`), calling `PutObjectLegalHold` (`ON` or `OFF`), or modifying `Get/PutObjectLockConfiguration` is strictly restricted to `admin` and the bucket's `owner_id`. Even if a delegated backup key with `read,write,delete` grants is compromised, it can **never** shorten governance retention, irreversibly lock `GOVERNANCE` objects into `COMPLIANCE`, delete locked versions, or lift a legal hold.
- **Anonymous Read Privacy:** Anonymous callers on `download` or `public` Object Lock buckets receive `403 AccessDenied` from `GetObjectRetention` and `GetObjectLegalHold`, and `GetObject`/`HeadObject` omit `x-amz-object-lock-mode`, `x-amz-object-lock-retain-until-date`, and `x-amz-object-lock-legal-hold` response headers.

---

## Anonymous Bucket Access, CORS & Presigned URLs

### Anonymous Access Modes

Each bucket has an `anonymous_access` setting configured via `snowy bucket create|update --access <mode>` or the S3 `BucketPolicy` adapter:

- **`private`** *(default)*: All unsigned requests receive `403 AccessDenied` (`404 NoSuchBucket` for missing buckets).
- **`download`**: Allows unsigned `GetObject` and `HeadObject`.
- **`public`**: Allows `download` plus unsigned `ListObjects`, `ListObjectsV2`, `HeadBucket`, and `GetBucketLocation`.

{{< callout type="info" >}}
Malformed or invalid SigV4 signatures **never** fall back to anonymous access—they always fail with `403 SignatureDoesNotMatch` or `403 InvalidAccessKeyId`, even on `public` buckets.
{{< /callout >}}

### BucketPolicy Adapter, Public Access Block & `BucketOwnerEnforced`

- `PutBucketPolicy` accepts only `Principal: "*"` read/list policies that map cleanly to `download` (`s3:GetObject`) or `public` (`s3:GetObject` + `s3:ListBucket` + optional `s3:GetBucketLocation`). Unsupported statements (`PutObject`, `Deny`, `Condition`, specific ARNs, or key prefixes) are rejected with `400 MalformedPolicy` without silent downgrades.
- **Bucket Public Access Block (`?publicAccessBlock` / `/snowy/api/v1/buckets/{bucket}/public-access-block`):**
  - `BlockPublicAcls` and `IgnorePublicAcls` are persisted and returned faithfully across S3 and Control Plane (`BucketOwnerEnforced` already rejects non-`private` ACLs).
  - `BlockPublicPolicy: true` rejects `PutBucketPolicy` (`403 AccessDenied`) and Control-Plane bucket creation/updates setting `anonymous_access` to `download` or `public` (`403 Forbidden`).
  - `RestrictPublicBuckets: true` immediately blocks all anonymous S3 reads, listings, `HeadBucket`, `GetBucketLocation`, `GetObjectAttributes`, and live Static Website Hosting requests with `403 AccessDenied` / `403 Forbidden` even when `anonymous_access` is `download` or `public`, leaving authenticated owners, `admin`s, and explicitly granted collaborators unaffected.
  - `GetBucketPolicyStatus` (`?policyStatus`) returns `404 NoSuchBucketPolicy` when `anonymous_access == private`, or `<PolicyStatus><IsPublic>true</IsPublic></PolicyStatus>` when `download`/`public` (reflecting the policy itself per AWS S3).
  - Manageable only by `admin` and bucket owner (`auditor` holds read-only Control-Plane `GET`). Enabled by default on all newly created buckets via `snowy serve --default-block-public-access=true` (`SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS=true`); set `--default-block-public-access=false` or delete PAB per bucket to opt out.
- **Static Website Hosting (`?website` / `/snowy/api/v1/buckets/{bucket}/website`):** Configuration CRUD is restricted to `admin` and bucket owner (`auditor` holds read-only Control-Plane `GET`). Live static-site serving via `--website-domain` or `--website-custom-domains` is strictly unauthenticated (`GET`/`HEAD` only), never exposes `/snowy*` Control-Plane endpoints, and requires `anonymous_access` `download` or `public` with `RestrictPublicBuckets=false`.
- **Bucket Ownership Controls (`?ownershipControls`):** New buckets default to `BucketOwnerEnforced`. `PutBucketOwnershipControls` (`BucketOwnerEnforced` only; `501 NotImplemented` for `BucketOwnerPreferred`/`ObjectWriter`) and idempotent `DeleteBucketOwnershipControls` (making `GetBucketOwnershipControls` return `404 OwnershipControlsNotFoundError`) are restricted to `admin` and bucket owner (`403 AccessDenied`). `PutBucketAcl` and `PutObjectAcl` always reject non-`private` ACLs with `400 AccessControlListNotSupported`.

### CORS Preflight

Unauthenticated `OPTIONS` preflight requests carrying `Origin` and `Access-Control-Request-Method` are evaluated directly against the target bucket's CORS rules without requiring SigV4 authentication (returning `403 Forbidden` if missing, unconfigured, or disallowed).

### Presigned URLs

Any principal with an S3 key can generate SigV4 presigned `GET` or `PUT` URLs using standard S3 SDKs or `snowy s3 presign`:

```sh
snowy s3 presign s3://artifacts/release.tar.gz --ttl 1h --method GET
```
