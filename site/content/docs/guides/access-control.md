---
title: Access Control
weight: 2
aliases:
  - /docs/authentication-and-rbac/
---

SnowyS3 uses one unified principal model across the Control-Plane REST API (`/snowy/api/v1/*`) and the S3 Data Plane (`/`).

## Principals and roles

Every account has a kind—`human` (interactive, password and browser login allowed) or `service` (non-interactive, password and browser login always rejected)—and one of three fixed Control-Plane roles:

| Role | Control Plane | Metrics (`/snowy/metrics`) | S3 Data Plane |
| :--- | :--- | :--- | :--- |
| **admin** | Full access to users, buckets, quotas, grants, keys, tokens, webhooks, backups, and key rotation | Allowed | Full access to all buckets |
| **member** | Manages own tokens, S3 keys, owned buckets, and grants on owned buckets | Denied (`403`) | Full access on owned buckets plus explicit bucket grants |
| **auditor** | Read-only visibility into users, buckets, quotas, and webhook deliveries (secrets omitted) | Allowed | Only explicit bucket grants |

### Naming and account safety

- Usernames, S3 key names, API token names, and CLI profile names must be lowercase slugs matching `^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$`.
- Disabling a principal (`snowy user update <user> --disabled`) immediately invalidates all of their Bearer tokens, ephemeral browser sessions, and S3 keys.
- SnowyS3 always protects the last enabled `human` `admin` account: attempts to demote, disable, or delete it fail with `409 Conflict`, even if `service` admins exist.
- When `--allow-member-bucket-create` is enabled (the default), members can create buckets and become their owner, inheriting `--default-bucket-max-bytes` and `--default-bucket-max-objects`. Owners may lower a non-zero quota on their own bucket, but only an admin can raise a quota or remove it (`0`).

### Inspecting caller capabilities

Clients can call `GET /snowy/api/v1/whoami` (or run `snowy whoami`) to inspect the authenticated principal, active Bearer token metadata without secrets, global Control-Plane capabilities computed from the caller's role and server flags (including `--allow-member-bucket-create` and `--metrics-public`), and non-secret server defaults such as default bucket type, quota defaults, `--default-block-public-access`, and whether a persistent `--master-key` is configured.

---

## Bearer tokens and S3 keys

### Control-Plane Bearer tokens

The management API and `snowy` Control-Plane commands authenticate with `Authorization: Bearer snowy_tok_<id>_<secret>`. Raw token secrets are shown once on creation and stored as SHA-256 hashes.

```sh
# Mint a 30-day API token for a CI service account
snowy user create ci-bot --kind service --role member
snowy token create ci-deploy --user ci-bot --expires 30d
```

Login requests use constant-time password verification and per-username/IP rate limiting (`429 Too Many Requests`). Running `snowy logout` revokes only the active token.

### Browser device login

SnowyS3 has no Admin SPA UI, but serves minimal server-rendered pages (`/snowy/login`, `/snowy/login/device`, and `/snowy/logout`) for interactive CLI device-code login so operators can use browser password managers and 1-click approvals without opening a localhost callback port. Virtual-hosted S3 and static website hosts never expose `/snowy*` routes.

- **Ephemeral human-only sessions:** Browser sessions live only in RAM (120-minute idle timeout, no SQLite table) with `snowy_session` cookies scoped strictly to `Path=/snowy` (`HttpOnly`, `SameSite=Lax`, `Secure` over HTTPS). Sessions invalidate immediately on logout, account disablement, password change, or server restart.
- **Device authorization flow:** `snowy login` starts a 5-minute in-memory challenge (`XXXX-XXXX` user code, capped at 1,024 active challenges), opens your browser to `/snowy/login/device` for explicit CSRF-protected approval, and picks up a newly minted Control-Plane Bearer token once (device login never creates or rotates S3 keys).

### S3 SigV4 keys

S3 access keys belong to a principal and support optional expiration (`--expires`) and a per-key `--default-bucket-type` override for S3 `CreateBucket`. Expired keys return `403 ExpiredToken` and are reaped automatically.

When `--master-key` is configured, S3 secret keys and session tokens are encrypted at rest in SQLite with AES-256-GCM. Without a persistent master key (or in `--dev`), secrets are stored unencrypted; restarting without the matching master key fails closed rather than silently falling back.

---

## Bucket grants and scoped keys

### Sharing buckets between principals

Admins and bucket owners can grant other principals a combination of five capabilities: `read`, `write`, `delete`, `list`, and `manage`.

```sh
snowy bucket grant set artifacts ci-bot --permissions read,write,list
```

Only admins and the bucket owner can modify grants or delete the bucket. Collaborators with `manage` can configure bucket policies, CORS, multipart uploads, and vector indexes without being able to grant access to others.

Every bucket returned by `GET /snowy/api/v1/buckets` and `GET /snowy/api/v1/buckets/{bucket}` (and shown by `snowy bucket get`) includes a `caller_access` summary reporting the caller's effective relationship to that bucket, their effective data permissions, and which bucket-level actions they are allowed to perform. This lets collaborators and auditors inspect their own access directly without relaxing grant-list restrictions or exposing other principals' grants.

### Prefix-scoped S3 keys

By default, an S3 key inherits its owner's S3 permissions (`--grants inherit`). To narrow a key's blast radius, restrict it to specific buckets, key prefixes, and actions. Effective access is always the intersection of the owner's permissions and the key's grants—a key can never exceed its owner's access.

For example, an append-only backup key that can read, write, and list anywhere in `backups`, but only delete lock files under `locks/`:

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
| `GetObject`, `HeadObject`, `GetObjectAttributes`, `GetObjectTagging` | `read` (`?versionId=` on `GetObjectAttributes` requires authentication) |
| `GetObjectRetention`, `GetObjectLegalHold` | Authenticated `read` (always `403` for anonymous callers) |
| `PutObject`, tagging writes, multipart uploads, browser `POST` | `write` (includes write-time Object Lock headers without `delete`) |
| `PutObjectRetention` (initial set or extending retention in the same mode) | Authenticated `write` |
| `DeleteObject`, `DeleteObjects` (without governance bypass) | `delete` per key |
| Governance bypass (`x-amz-bypass-governance-retention: true`), `PutObjectLegalHold` | Admin or bucket owner only (bypass header must be SigV4-signed) |
| `CopyObject`, `UploadPartCopy` | `read` on source and `write` on destination |
| `RenameObject` | `delete` on source and `write` on destination |
| `ListObjects*`, `ListObjectVersions`, `HeadBucket`, `GetBucketLocation` | `list` matching requested prefix |
| `ListBuckets` | Filtered automatically to buckets where the key has any access |
| `PutBucketPolicy`, `PutBucketCors`, multipart listing/abort | `manage` |
| Versioning, Object Lock config, encryption, Public Access Block, website, notifications, bucket tags, lifecycle, ownership controls | Admin or bucket owner only |

For security-sensitive Control-Plane endpoints:

- **Online master key rotation** (`snowy encryption rotate`) and **webhook target management** (`snowy webhook create|update|delete|test`) are restricted strictly to `admin`.
- **Webhook target discovery** (`snowy webhook list|get`) shows URLs and credential presence to admins, and a safe non-secret catalog (`name`, `arn`, `enabled`) to members and auditors. Raw secrets are never returned.
- **Webhook delivery logs** (`snowy webhook deliveries`) are visible to admins and auditors.

---

## Anonymous access and Public Access Block

### Anonymous access modes

Each bucket has an anonymous access level configured via `snowy bucket create|update --access <mode>` or S3 `PutBucketPolicy`:

- **`private`** *(default)*: Rejects all unsigned requests (`403 AccessDenied`).
- **`download`**: Allows unsigned object reads (`GetObject`, `HeadObject`).
- **`public`**: Allows `download` plus unsigned bucket listings, `HeadBucket`, and `GetBucketLocation`.

{{< callout type="info" >}}
Invalid or malformed SigV4 signatures never fall back to anonymous access—they always return `403`, even on `public` buckets.
{{< /callout >}}

### Public Access Block

By default (`--default-block-public-access=true`), every newly created bucket enables all four S3 Public Access Block flags:

- `BlockPublicAcls` and `IgnorePublicAcls` are persisted for S3 compatibility (SnowyS3 already enforces `BucketOwnerEnforced` and rejects non-`private` ACLs).
- `BlockPublicPolicy` prevents setting `download` or `public` access via S3 `PutBucketPolicy` or the Control Plane.
- `RestrictPublicBuckets` immediately blocks all anonymous reads, listings, and live static website requests—even if the bucket is set to `download` or `public`—without affecting authenticated owners, admins, or collaborators.

To allow public access on a specific bucket (for downloads or static website hosting), update or remove its Public Access Block first:

```sh
snowy bucket public-access-block delete my-site -y
snowy bucket update my-site --access download
```

To disable the default block server-wide, start the server with `--default-block-public-access=false`.

### Bucket policies, CORS, and presigned URLs

- **BucketPolicy adapter:** `PutBucketPolicy` accepts `Principal: "*"` read/list policies that map directly to `download` (`s3:GetObject`) or `public` (`s3:GetObject` + `s3:ListBucket` + optional `s3:GetBucketLocation`). Unsupported statements (`PutObject`, `Deny`, `Condition`, specific ARNs, or key prefixes) fail cleanly with `400 MalformedPolicy`.
- **Policy status:** `GetBucketPolicyStatus` (`?policyStatus`) returns `404 NoSuchBucketPolicy` on `private` buckets and `IsPublic: true` on `download` or `public` buckets.
- **CORS preflight:** Unauthenticated `OPTIONS` requests carrying `Origin` and `Access-Control-Request-Method` are evaluated against the bucket's CORS rules without SigV4 authentication.
- **Presigned URLs:** Any principal with an S3 key can generate SigV4 presigned `GET` or `PUT` URLs with standard SDKs or `snowy s3 presign s3://artifacts/release.tar.gz --ttl 1h`.
