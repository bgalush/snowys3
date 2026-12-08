# Proposal: Static Website Hosting (`?website`), Per-Object Redirects & Single-Port Serving

## Why

Static site generators, documentation sites, and S3 tooling expect S3 Static Website Hosting (`?website`), per-object `x-amz-website-redirect-location`, and live HTTP static-site serving (`IndexDocument`, `ErrorDocument`, `RedirectAllRequestsTo`, and `RoutingRules`). Prior to this change, SnowyS3 returned `501 NotImplemented` for `?website`, ignored `x-amz-website-redirect-location`, and lacked an isolated single-port HTTP website serving plane.

## What Changes

- Add additive SQLite Migration `0009` (`database/migrations/0009_01_01_000000_add_static_website_hosting.go`) adding `buckets.website_config`, `objects.website_redirect_location`, and `multipart_uploads.website_redirect_location` (all `TEXT NOT NULL DEFAULT ''`), plus uniform `WebsiteConfig` and `WebsiteRedirectLocation` persistence across `cas`, `filetree`, and `memory`.
- Implement S3 subresource `?website` (`GetBucketWebsite`, `PutBucketWebsite`, `DeleteBucketWebsite`) with strict 64 KiB XML validation, CRLF/control-character rejection, and `admin`/bucket-owner RBAC, plus per-object `x-amz-website-redirect-location` validation and persistence across `PutObject`, `CreateMultipartUpload` -> `CompleteMultipartUpload`, `CopyObject`, and browser `POST`, echoed on REST `GetObject`/`HeadObject`.
- Implement single-port live HTTP static-site serving via `--website-domain` (`SNOWY_SERVER_WEBSITE_DOMAIN`) and `--website-custom-domains` (`SNOWY_SERVER_WEBSITE_CUSTOM_DOMAINS`) with strict 4-tier host-routing precedence, complete `/snowy*` Control-Plane isolation on website hosts, unauthenticated `GET`/`HEAD`-only access, pre-evaluation `anonymous_access` and `PublicAccessBlock.RestrictPublicBuckets` enforcement, redirects/routing rules/index/error document serving, conditional `ETag`/`Range`/`x-amz-expiration`, transparent `SSE-S3` decrypt (`400` on `SSE-C`), and zero SQLite writes on reads.
- Add Control-Plane REST endpoints `GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/website` with OpenAPI 3.1 parity (`admin`/owner mutate, `auditor` read-only `GET`), `control` / `data_read` (`anonymous`) audit classification (including fail-closed `strict` mode `503`), and bounded Prometheus `S3Op*` metrics (`GetBucketWebsite`, `PutBucketWebsite`, `DeleteBucketWebsite`, `WebsiteServe`).
- Add CLI controls: `snowy serve --website-domain` & `--website-custom-domains`, `snowy bucket website get|set|delete <bucket>`, `snowy s3 cp --website-redirect <location>`, and `WebsiteRedirectLocation` in `snowy s3 stat`.
- Un-exclude `website` in `tests/conformance/ceph_s3_tests_exclusions.txt`, add unit/feature/integration/CLI tests, and update Hugo documentation, `README.md`, and canonical specs.

## Capabilities

### Modified Capabilities
- `s3-protocol`: Add `?website` CRUD, per-object `x-amz-website-redirect-location`, single-port live static-site serving and host precedence, and un-exclude `website` in Ceph `s3-tests`.
- `storage-buckets`: Add Migration `0009` (`buckets.website_config`, `objects.website_redirect_location`, `multipart_uploads.website_redirect_location`) and uniform `cas`/`filetree`/`memory` persistence.
- `control-plane-and-observability`: Add `GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/website`, OpenAPI 3.1 schemas, `control` + `data_read` audit classification, and bounded Prometheus `S3Op*` metrics.
- `cli-and-config`: Wire `--website-domain` / `--website-custom-domains` on `snowy serve`, add `snowy bucket website get|set|delete`, and add `snowy s3 cp --website-redirect` & `snowy s3 stat` redirect display.

## Impact

- **Database / Migrations:** Additive Migration `0009`; pre-existing buckets, objects, and multipart uploads default to `''` without data loss.
- **Security:** Website hosts never expose `/snowy*` Control-Plane routes; private and `RestrictPublicBuckets=true` buckets fail closed with `403 Forbidden` HTML before redirects or error documents; CR/LF/control characters are rejected on all redirect inputs.
- **Compatibility:** Full parity across `cas`, `filetree`, and `memory` with zero on-disk sidecars on `filetree` and zero SQLite writes on website reads.
