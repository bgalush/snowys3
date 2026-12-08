# Design: Static Website Hosting (`?website`), Per-Object Redirects & Single-Port Serving

## Architecture Overview

1. **Additive Schema & Uniform Storage (`database/migrations/`, `internal/storage/`):**
   - Migration `0009` adds `buckets.website_config`, `objects.website_redirect_location`, and `multipart_uploads.website_redirect_location` (all `TEXT NOT NULL DEFAULT ''`).
   - `internal/storage/website.go` defines `WebsiteConfig`, `WebsiteIndexDocument`, `WebsiteErrorDocument`, `WebsiteRedirectAll`, `WebsiteRoutingRule`, `WebsiteRoutingRuleCondition`, and `WebsiteRoutingRuleRedirect` (`ReplaceKeyPrefixWith` and `ReplaceKeyWith` use `*string` to preserve empty-string prefix stripping), plus `ValidateWebsiteConfig` and `ValidateWebsiteRedirectLocation`.
   - `cas`, `filetree`, and `memory` implement `GetBucketWebsite`, `PutBucketWebsite`, and `DeleteBucketWebsite`, and persist `WebsiteRedirectLocation` across `PutObject`, multipart uploads, and `CopyObject` (`COPY` preserves unless overridden; `REPLACE` clears unless supplied; self-copy with explicit header updates in place).

2. **S3 Protocol & Live Serving (`internal/s3/`):**
   - `internal/s3/target.go` allowlists `website` (`subWebsite`).
   - `internal/s3/website_xml.go` enforces strict 64 KiB XML decoding and canonical AWS S3 marshaling.
   - `internal/s3/website_handlers.go` implements `GetBucketWebsite`, `PutBucketWebsite`, and `DeleteBucketWebsite` (`admin`/owner RBAC via `s3auth.CanManageBucketConfig`, `control` audit, `strict` fail-closed `503`, bounded metrics).
   - `internal/s3/website_serve.go` implements `WebsiteHandler.ServeBucket` for unauthenticated `GET`/`HEAD` requests (`405 Method Not Allowed` with `Allow: GET, HEAD` otherwise):
     1. Load bucket & verify `WebsiteConfig` (`404 NoSuchWebsiteConfiguration` HTML when unset).
     2. Enforce `s3auth.AuthorizeAnonymous(&bkt, storage.AccessDownload)` *before* any redirects, rules, reads, or error documents (`403 Forbidden` HTML when private or `RestrictPublicBuckets=true`).
     3. Evaluate `RedirectAllRequestsTo` (`301`), pre-fetch `RoutingRules` (`KeyPrefixEquals`), key resolution (`IndexDocument` + trailing-slash `302` preserving query), object `x-amz-website-redirect-location` (`301`), conditional `If-None-Match` (`304`) / `Range` (`206`) / persisted HTTP headers / dynamic `x-amz-expiration` / `SSE-S3` transparent decrypt (`400` HTML on `SSE-C`), error-code `RoutingRules`, and `ErrorDocument` (original `404` status).
     4. Emit `WebsiteServe` `data_read` (`AuthTypeAnonymous`) audit events and bounded `S3OpWebsiteServe` metrics with zero SQLite writes.

3. **Single-Port 4-Tier Host Precedence (`internal/server/server.go`):**
   - Tier 1: `<bucket>.<s3-domain>` -> S3 REST virtual-hosted API.
   - Tier 2: Primary `--public-url` host, bare `--s3-domain`, non-wildcard `--listen` host, loopback/bare IP -> Control Plane (`/snowy*`) + path-style S3 REST API.
   - Tier 3: `<bucket>.<website-domain>` -> Website Handler for `<bucket>` (never `/snowy*`).
   - Tier 4: Exact-FQDN host in `--website-custom-domains` (always Website Handler) or `--allowed-hosts` (Website Handler when bucket `<host>` exists with `?website`, never `/snowy*`).
   - `ValidateWebsiteRoutingConfig` rejects collisions between `--website-domain` and `--s3-domain` or `--public-url` host at startup.

4. **Control Plane, OpenAPI 3.1 & CLI (`actions/`, `handlers/bucketwebsite/`, `routes/`, `internal/openapi/`, `internal/cli/`):**
   - `GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/website` with `ViewBucketWebsite` (`admin`/owner/`auditor`) and `ManageBucketWebsite` (`admin`/owner) policies, `control` audit middleware, and full OpenAPI 3.1 parity.
   - CLI adds `--website-domain` / `--website-custom-domains`, `snowy bucket website get|set|delete`, `snowy s3 cp --website-redirect`, and `WebsiteRedirectLocation` in `snowy s3 stat`.
