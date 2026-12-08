# Static Website Hosting (`?website`) & Single-Port Serving Boundaries

Status: Accepted

Related: [S3 Protocol](../../openspec/specs/s3-protocol/spec.md), [Storage Buckets](../../openspec/specs/storage-buckets/spec.md), [Control Plane and Observability](../../openspec/specs/control-plane-and-observability/spec.md), [CLI and Config](../../openspec/specs/cli-and-config/spec.md), [Static Website Hosting Archive](../../openspec/changes/archive/2026-12-08-static-website-hosting/proposal.md)

## Problem Statement

Static site generators, documentation portals, single-page applications, and S3 conformance suites expect S3 Static Website Hosting (`?website`), per-object `x-amz-website-redirect-location`, and direct HTTP static-site serving (`IndexDocument`, `ErrorDocument`, `RedirectAllRequestsTo`, and `RoutingRules`). Supporting static website hosting inside SnowyS3's single-port HTTP architecture introduces five security and operational boundaries that must be enforced without weakening existing S3 or Control-Plane guarantees:

1. **Single-Port Host Isolation (`/snowy*` Control-Plane Protection):** SnowyS3 intentionally serves its Control Plane (`/snowy*`) and S3 Data Plane on a single listener. Routing arbitrary public website hosts (`<bucket>.<website-domain>` or exact-FQDN custom domains like `docs.example.com`) into the same listener must never expose `/snowy`, `/snowy/healthz`, `/snowy/readyz`, `/snowy/metrics`, or `/snowy/api/v1/*` on any website host, nor allow a website host to shadow S3 virtual-hosted requests (`<bucket>.<s3-domain>`) or primary Control-Plane hosts.
2. **Public Access & `PublicAccessBlock` Enforcement Without Information Leaks:** Static website serving is strictly unauthenticated. Serving a bucket whose `anonymous_access` is `private`, or whose `PublicAccessBlock.RestrictPublicBuckets` is `true`, must immediately return `403 Forbidden` HTML before evaluating `RedirectAllRequestsTo`, `RoutingRules`, object reads, or `ErrorDocument`, so neither private objects nor private error documents can leak.
3. **At-Rest Encryption (`SSE-S3` vs. `SSE-C`) & Storage Backend Parity:** Static website hosting must work uniformly across `cas`, `filetree`, and `memory` buckets—including transparently decrypting `SSE-S3`-encrypted objects on `cas`/`memory`—while rejecting `SSE-C` objects with `400 Bad Request` HTML because anonymous browsers cannot supply customer encryption keys.
4. **Header-Injection & Strict XML Validation:** Bucket website configurations (`HostName`, `ReplaceKeyPrefixWith`, `ReplaceKeyWith`, `IndexDocument.Suffix`, `ErrorDocument.Key`) and per-object `x-amz-website-redirect-location` directly drive HTTP `Location` headers. Accepting CR/LF or ASCII control characters, malformed redirect prefixes, or unbounded rule lists would open HTTP response-splitting and DoS vectors.
5. **Read-Path Zero-Write Performance & Bounded Observability:** High-volume anonymous website reads must perform zero SQLite writes (preserving single-node WAL throughput) and emit bounded Prometheus operation labels (`WebsiteServe`, `GetBucketWebsite`, `PutBucketWebsite`, `DeleteBucketWebsite`) alongside structured `data_read` (`AuthTypeAnonymous`) and `control` audit events.

## Context

- SnowyS3's raw `http.Handler` boundary (`internal/server/server.go`) dispatches every request before any mux normalization so S3 object keys remain verbatim and host-based routing is explicit and deterministic.
- `s3auth.AuthorizeAnonymous(&bucket, storage.AccessDownload)` already serves as the single chokepoint enforcing both `buckets.anonymous_access` (`download` | `public`) and `PublicAccessBlock.RestrictPublicBuckets`.
- Bucket metadata (`buckets.website_config`) and object/multipart redirect headers (`objects.website_redirect_location`, `multipart_uploads.website_redirect_location`) live in SQLite and are replicated consistently across `cas`, `filetree`, and `memory` storage backends (keeping `filetree` buckets plain POSIX with zero sidecar files).
- Static website hosting endpoints in AWS S3 are strictly unauthenticated HTTP `GET`/`HEAD` endpoints; authenticated S3 REST operations remain on path-style or `<bucket>.<s3-domain>` endpoints.

## Options Considered

1. **Serve static websites on a second dedicated HTTP port (e.g. `:8080`):** Rejected because SnowyS3's core single-binary operational model is single-port behind a single reverse proxy or TLS terminator; a second listener complicates firewalling, TLS certificate wiring, and container deployments while host-based routing on one port cleanly separates planes.
2. **Fall through from website hosts to `/snowy*` Control-Plane routes:** Rejected as a severe security risk—exposing Control-Plane APIs, login endpoints, or `/snowy/metrics` on public documentation/marketing domains violates least privilege and expands attack surface.
3. **Allow authenticated SigV4 or Bearer requests on website hosts to read private buckets:** Rejected because AWS S3 website endpoints never authenticate requests; keeping website serving strictly unauthenticated (`GET`/`HEAD` only) eliminates credential-forwarding confusion and keeps the authorization check identical to anonymous S3 reads.
4. **Check `PublicAccessBlock` only on object reads (allowing `RedirectAllRequestsTo` or `ErrorDocument` on private buckets):** Rejected because leaking custom `ErrorDocument` contents or private bucket redirect targets violates `RestrictPublicBuckets` and privacy expectations.
5. **Strict 4-tier single-port host-routing precedence with `/snowy*` isolation, pre-evaluation `AuthorizeAnonymous` gating, strict XML/CRLF validation, and zero-write streaming serving:** Preserves single-port simplicity while giving deterministic, auditable boundaries across all storage backends.

## Decision

SnowyS3 adopts the following Static Website Hosting architecture:

1. **Additive Persistence Across All Storage Backends (`cas`, `filetree`, `memory`):**
   - Migration `0009` adds `buckets.website_config`, `objects.website_redirect_location`, and `multipart_uploads.website_redirect_location` (all `TEXT NOT NULL DEFAULT ''`).
   - Empty `buckets.website_config` represents unset (`nil` in Go; `404 NoSuchWebsiteConfiguration` on S3; `404` on Control Plane). Non-empty rows store canonical JSON preserving empty-string `ReplaceKeyPrefixWith` pointers (`*string`) for prefix-stripping rules.
   - `x-amz-website-redirect-location` is validated (must begin with `/`, `http://`, or `https://`; max 2 KiB; zero CR/LF/ASCII control chars) across `PutObject`, `CreateMultipartUpload` -> `CompleteMultipartUpload`, `CopyObject` (preserving source value on `COPY` unless overridden, clearing on `REPLACE` unless explicitly supplied, and permitting self-copy updates), and browser `POST`, and echoed on REST `GetObject`/`HeadObject`.
2. **Strict 4-Tier Single-Port Host-Routing Precedence (`internal/server/`):**
   - **Tier 1:** `<bucket>.<s3-domain>` -> S3 REST virtual-hosted API (never Website).
   - **Tier 2:** Primary `--public-url` host, bare `--s3-domain`, non-wildcard `--listen` host, loopback/bare IP literals -> Control Plane (`/snowy*`) + path-style S3 REST API (never Website).
   - **Tier 3:** `<bucket>.<website-domain>` (`--website-domain` / `SNOWY_SERVER_WEBSITE_DOMAIN`) -> Website Handler for `<bucket>` (never serves `/snowy*`).
   - **Tier 4:** Exact-FQDN host authorized by `--website-custom-domains` (`SNOWY_SERVER_WEBSITE_CUSTOM_DOMAINS`) or `--allowed-hosts` where a bucket named `<host>` exists and has `?website` configured -> Website Handler for `<host>` (never serves `/snowy*`). Hosts explicitly listed in `--website-custom-domains` (and not in `--allowed-hosts`) always route to the Website Handler (returning `404` HTML when unconfigured) so they can never fall through to Control Plane.
   - Startup validation rejects collisions between `--website-domain` and `--s3-domain` or `--public-url` host.
3. **Unauthenticated Serving Semantics & Security Chokepoint (`internal/s3/website_serve.go`):**
   - Accepts only `GET` and `HEAD` (`405 Method Not Allowed` with `Allow: GET, HEAD` otherwise); ignores `Authorization` headers.
   - Enforces `s3auth.AuthorizeAnonymous(&bucket, storage.AccessDownload)` *before* `RedirectAllRequestsTo`, `RoutingRules`, `IndexDocument`, object reads, or `ErrorDocument`, returning `403 Forbidden` HTML immediately for private or `RestrictPublicBuckets`-blocked buckets.
   - Evaluates in AWS S3 order: `RedirectAllRequestsTo` (`301`) -> pre-fetch `RoutingRules` (`KeyPrefixEquals`, first-match) -> key resolution (`/` -> `<suffix>`, `/dir/` -> `dir/<suffix>`, `/dir` -> `302 Found` to `/dir/` preserving query string when `dir/<suffix>` exists) -> object `x-amz-website-redirect-location` (`301`) -> conditional `If-None-Match` (`304`) / `Range` (`206`) / persisted HTTP headers / dynamic `x-amz-expiration` / `SSE-S3` transparent decrypt (`400 Bad Request` HTML on `SSE-C`) -> error-code `RoutingRules` (`HttpErrorCodeReturnedEquals`) -> `ErrorDocument` (served with original `404` status).
   - Performs zero SQLite writes on website `GET`/`HEAD` requests.
4. **RBAC, Control Plane, OpenAPI, Audit, Metrics & CLI Parity:**
   - S3 `?website` CRUD (`GetBucketWebsite`, `PutBucketWebsite`, `DeleteBucketWebsite`) requires `admin` or bucket owner (`s3auth.CanManageBucketConfig`), with strict 64 KiB XML validation (max 50 rules, no `/` in `IndexDocument.Suffix`, mutual exclusion between `RedirectAllRequestsTo` and `IndexDocument`/`ErrorDocument`/`RoutingRules`, zero CR/LF/control chars).
   - Control-Plane `GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/website` grants `admin`/owner full CRUD and `auditor` read-only `GET`, documented in OpenAPI 3.1, with `control` audit classification (fail-closed `503` in `strict` mode) and `data_read` (`AuthTypeAnonymous`) for `WebsiteServe`, plus bounded Prometheus `S3Op*` labels.
   - CLI adds `snowy serve --website-domain` / `--website-custom-domains`, `snowy bucket website get|set|delete`, `snowy s3 cp --website-redirect`, and `WebsiteRedirectLocation` in `snowy s3 stat`.

## Consequences

- **Strong Single-Port Security Isolation:** Public static websites and custom domains can share SnowyS3's single HTTP/TLS listener with zero risk of exposing `/snowy*` Control-Plane endpoints or leaking private/PAB-restricted bucket contents.
- **Full Backend & Conformance Compatibility:** Static websites work identically on `cas`, `filetree`, and `memory`, transparently serve `SSE-S3` objects, and unblock Ceph `s3-tests` website conformance tests across both `cas` and `filetree`.
- **Clean Extensibility:** Per-request dynamic headers (`x-amz-expiration`, `ETag`, `Cache-Control`) and audit/metrics pipelines reuse existing S3 primitives with zero SQLite write overhead on anonymous traffic.
