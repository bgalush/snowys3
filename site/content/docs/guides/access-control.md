---
title: Access Control
weight: 2
aliases:
  - /docs/authentication-and-rbac/
---

SnowyS3 uses one unified principal model across the Control-Plane REST API at `/snowy/api/v1/*` and the S3 Data Plane at `/`.

## Principals and roles

Every account is either a human principal—allowed interactive password and browser login—or a service principal, where password and browser login are always rejected. Each principal has one of three fixed Control-Plane roles:

| Role | Control Plane | Metrics | S3 Data Plane |
| :--- | :--- | :--- | :--- |
| **admin** | Full access to users, buckets, quotas, grants, keys, tokens, webhooks, backups, and key rotation | Allowed | Full access to all buckets |
| **member** | Manages own tokens, S3 keys, owned buckets, and grants on owned buckets | Denied, 403 | Full access on owned buckets plus explicit bucket grants |
| **auditor** | Read-only visibility into users, buckets, quotas, and webhook deliveries, secrets omitted | Allowed | Only explicit bucket grants |

### Naming and account safety

- Usernames, S3 key names, API token names, and CLI profile names must be lowercase slugs matching `^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$`.
- Disabling a principal immediately invalidates all of their Bearer tokens, ephemeral browser sessions, and S3 keys:

```sh
snowy user update <user> --disabled
```

- SnowyS3 always protects the last enabled human admin account: attempts to demote, disable, or delete it fail with 409 Conflict, even if service admins exist.
- When `--allow-member-bucket-create` is enabled—the default—members can create buckets and become their owner, inheriting `--default-bucket-max-bytes` and `--default-bucket-max-objects`. Owners may lower a non-zero quota on their own bucket, but only an admin can raise a quota or remove it by setting it to 0.

### Inspecting caller capabilities

Clients can call `GET /snowy/api/v1/whoami` (or run `snowy whoami`) to inspect the authenticated principal, active Bearer token metadata without secrets, global Control-Plane capabilities computed from the caller's role and server flags (including `--allow-member-bucket-create` and `--metrics-public`), and non-secret server defaults such as default bucket type, quota defaults, `--default-block-public-access`, and whether a persistent `--master-key` is configured.

---

## Bearer tokens and S3 keys

### Control-Plane Bearer tokens

The management API and Control-Plane CLI commands authenticate with `Authorization: Bearer snowy_tok_<id>_<secret>`. Raw token secrets are shown once on creation and stored as SHA-256 hashes.

```sh
# Mint a 30-day API token for a CI service account
snowy user create ci-bot --kind service --role member
snowy token create ci-deploy --user ci-bot --expires 30d
```

Login requests use constant-time password verification and per-username and per-IP rate limiting, returning 429 Too Many Requests when exceeded. Running `snowy logout` revokes only the active token.

### Browser device login

SnowyS3 has no Admin SPA UI, but serves minimal server-rendered pages at `/snowy/login`, `/snowy/login/device`, and `/snowy/logout` for interactive CLI device-code login. Operators can use browser password managers and one-click approvals without opening a localhost callback port. Virtual-hosted S3 and static website hosts never expose `/snowy*` routes.

- **Ephemeral human-only sessions:** Browser sessions live only in RAM with a 120-minute idle timeout and no SQLite table. The `snowy_session` cookie is scoped strictly to `Path=/snowy` with `HttpOnly`, `SameSite=Lax`, and `Secure` over HTTPS. Sessions invalidate immediately on logout, account disablement, password change, or server restart.
- **Device authorization flow:** `snowy login` starts a 5-minute in-memory challenge with an 8-character user code, capped at 1,024 active challenges, opens your browser to `/snowy/login/device` for CSRF-protected approval, and picks up a newly minted Control-Plane Bearer token once. Device login never creates or rotates S3 keys.

### S3 SigV4 keys

S3 access keys belong to a principal and support optional expiration via `--expires` and a per-key `--default-bucket-type` override for S3 bucket creation. Expired keys fail with 403 ExpiredToken and are reaped automatically.

When `--master-key` is configured, S3 secret keys and session tokens are encrypted at rest in SQLite with AES-256-GCM. Without a persistent master key, or in dev mode, secrets are stored unencrypted; restarting without the matching master key fails closed rather than silently falling back.

---

## Bucket grants and scoped keys

### Sharing buckets between principals

Admins and bucket owners can grant other principals a combination of five capabilities: read, write, delete, list, and manage.

```sh
snowy bucket grant set artifacts ci-bot --permissions read,write,list
```

Only admins and the bucket owner can modify grants or delete the bucket. Collaborators with manage permission can configure bucket policies, CORS, multipart uploads, and vector indexes without being able to grant access to others.

Every bucket returned by `GET /snowy/api/v1/buckets` and `GET /snowy/api/v1/buckets/{bucket}` (and shown by `snowy bucket get`) includes a `caller_access` summary reporting the caller's effective relationship to that bucket, their effective data permissions, and which bucket-level actions they are allowed to perform. This lets collaborators and auditors inspect their own access directly without relaxing grant-list restrictions or exposing other principals' grants.

### Prefix-scoped S3 keys

By default, an S3 key inherits its owner's S3 permissions. To narrow a key's blast radius, restrict it to specific buckets, key prefixes, and actions. Effective access is always the intersection of the owner's permissions and the key's grants—a key can never exceed its owner's access.

For example, an append-only backup key that can read, write, and list anywhere in the `backups` bucket, but only delete lock files under `locks/`:

```sh
snowy key create restic-laptop \
  --grants '[{"bucket":"backups","key_prefix":"","actions":["read","write","list"]},{"bucket":"backups","key_prefix":"locks/","actions":["delete"]}]'
```

For single-rule keys, use the shorthand form:

```sh
snowy key create team-a-ro --grants 'shared/team-a/:read,list'
```

### Operation permissions

| S3 Operation | Required access |
| :--- | :--- |
| `GetObject`, `HeadObject`, `GetObjectAttributes` | `read` (`?versionId=` requires authentication on all three) |
| `GetObjectTagging`, `GetObjectRetention`, `GetObjectLegalHold` | Authenticated `read`; never allowed anonymously |
| `PutObject`, tagging writes, multipart uploads, browser `POST` | `write`, including write-time Object Lock headers |
| `PutObjectRetention` | Authenticated `write` for initial set or extending retention |
| `DeleteObject`, `DeleteObjects` | `delete` per key |
| Governance bypass, `PutObjectLegalHold` | Admin or bucket owner only; bypass header must be SigV4-signed |
| `CopyObject`, `UploadPartCopy` | `read` on source and `write` on destination |
| `RenameObject` | `delete` on source and `write` on destination |
| `ListObjects*` | `list` matching requested prefix |
| `ListObjectVersions` | Authenticated `list` matching requested prefix; never allowed anonymously |
| `HeadBucket`, `GetBucketLocation` | Any effective bucket access when authenticated; `public` access when anonymous |
| `ListBuckets` | Filtered automatically to buckets where the key has any access |
| `PutBucketPolicy`, `PutBucketCors`, multipart listing and abort | `manage` |
| Versioning, Object Lock, encryption, Public Access Block, website, notifications, bucket tags, lifecycle, ownership controls | Admin or bucket owner only |

For security-sensitive Control-Plane endpoints:

- **Online master key rotation** and **webhook target management** are restricted strictly to admins.
- **Webhook target discovery** shows URLs and credential presence to admins, and a safe non-secret catalog of target names, ARNs, and enabled status to members and auditors. Raw secrets are never returned.
- **Webhook delivery logs** are visible to admins and auditors.

---

## Anonymous access and Public Access Block

### Anonymous access modes

Each bucket has an anonymous access level configured with `--access` on bucket creation or updates, or via S3 `PutBucketPolicy`:

- **Private** *(default)*: Rejects all unsigned requests with 403 AccessDenied.
- **Download**: Allows unsigned `GetObject`, `HeadObject`, and `GetObjectAttributes` reads without `?versionId=`.
- **Public**: Allows download access plus unsigned bucket listings, `HeadBucket`, and `GetBucketLocation`.

{{< callout type="info" >}}
Invalid or malformed SigV4 signatures never fall back to anonymous access—they always return 403, even on public buckets.
{{< /callout >}}

### Public Access Block

By default, every newly created bucket enables all four S3 Public Access Block flags:

- `BlockPublicAcls` and `IgnorePublicAcls` are persisted for S3 compatibility; SnowyS3 already enforces `BucketOwnerEnforced` and rejects non-private ACLs.
- `BlockPublicPolicy` prevents setting download or public access via S3 `PutBucketPolicy` or the Control Plane.
- `RestrictPublicBuckets` immediately blocks all anonymous reads, listings, and live static website requests—even if the bucket is set to download or public—without affecting authenticated owners, admins, or collaborators.

To allow public access on a specific bucket for downloads or static website hosting, update or remove its Public Access Block first:

```sh
snowy bucket public-access-block delete my-site -y
snowy bucket update my-site --access download
```

To disable the default block server-wide, start the server with `--default-block-public-access=false`.

### Bucket policies, CORS, and presigned URLs

- **BucketPolicy adapter:** `PutBucketPolicy` accepts `Principal: "*"` read and list policies that map directly to download (`s3:GetObject`) or public (`s3:GetObject`, `s3:ListBucket`, and optional `s3:GetBucketLocation`). Unsupported statements such as `PutObject`, `Deny`, `Condition`, specific ARNs, or key prefixes fail cleanly with 400 MalformedPolicy.
- **Policy status:** `GetBucketPolicyStatus` returns 404 NoSuchBucketPolicy on private buckets and `IsPublic: true` on download or public buckets.
- **CORS preflight:** Unauthenticated `OPTIONS` requests carrying `Origin` and `Access-Control-Request-Method` are evaluated against the bucket's CORS rules without SigV4 authentication.
- **Presigned URLs:** Any principal with an S3 key can generate SigV4 presigned `GET` or `PUT` URLs with standard SDKs or the CLI:

```sh
snowy s3 presign s3://artifacts/release.tar.gz --ttl 1h
```
