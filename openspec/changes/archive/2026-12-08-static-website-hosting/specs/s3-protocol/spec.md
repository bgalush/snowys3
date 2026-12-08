# Delta Specification: S3 Protocol

## ADDED Requirements

### Requirement: Static Website Hosting Configuration and Per-Object Redirect Headers
Across `cas`, `filetree`, and `memory`, S3 SHALL implement `?website` (`GetBucketWebsite`, `PutBucketWebsite`, `DeleteBucketWebsite`, `admin`/owner RBAC, strict 64 KiB XML) and per-object `x-amz-website-redirect-location` across `PutObject`, multipart uploads, `CopyObject`, and browser `POST`, echoed on REST `GetObject`/`HeadObject`.

#### Scenario: Owner manages bucket website configuration and per-object redirect headers
- **WHEN** a bucket owner configures `?website` and writes objects with `x-amz-website-redirect-location` across `cas`, `filetree`, and `memory`
- **THEN** configurations and redirect headers validate, persist, and round-trip cleanly while collaborators receive `403 AccessDenied` on `?website`

### Requirement: Single-Port Live Static Website HTTP Serving and Isolation
Single-port HTTP routing SHALL enforce strict 4-tier host precedence isolating website hosts from `/snowy*`, serving unauthenticated `GET`/`HEAD` requests with `anonymous_access` and `RestrictPublicBuckets` gating, redirects, routing rules, `IndexDocument`, `ErrorDocument`, `SSE-S3` transparent decrypt (`400` on `SSE-C`), and zero SQLite writes.

#### Scenario: Website hosts serve static content and block private or PAB-restricted buckets
- **WHEN** an anonymous client requests content or `/snowy/*` on `<bucket>.<website-domain>` or an exact-FQDN custom domain
- **THEN** public non-restricted buckets serve static website responses with zero SQLite writes, private or `RestrictPublicBuckets=true` buckets return `403 Forbidden` HTML with zero leaks, and `/snowy/*` never reaches the Control Plane
