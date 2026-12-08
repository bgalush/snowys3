# Tasks: Static Website Hosting (`?website`), Per-Object Redirects & Single-Port Serving

- [x] Add SQLite Migration `0009` (`buckets.website_config`, `objects.website_redirect_location`, `multipart_uploads.website_redirect_location`) and upgrade/round-trip migration tests.
- [x] Implement `storage.WebsiteConfig` validation and uniform persistence across `cas`, `filetree`, and `memory` (including `CopyObject` and multipart semantics).
- [x] Implement S3 `?website` XML CRUD (`GetBucketWebsite`, `PutBucketWebsite`, `DeleteBucketWebsite`) and per-object `x-amz-website-redirect-location` across `PutObject`, multipart, `CopyObject`, browser `POST`, `GetObject`, and `HeadObject`.
- [x] Implement single-port 4-tier host routing (`--website-domain`, `--website-custom-domains`, `/snowy*` isolation) and `WebsiteHandler` live serving with `PublicAccessBlock` enforcement, `SSE-S3`/`SSE-C` handling, zero SQLite writes, `data_read` audit, and bounded Prometheus metrics.
- [x] Implement Control-Plane `GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/website`, OpenAPI 3.1 schemas, RBAC policies, and strict audit middleware.
- [x] Implement CLI flags and commands (`snowy serve --website-domain`/`--website-custom-domains`, `snowy bucket website get|set|delete`, `snowy s3 cp --website-redirect`, `snowy s3 stat`).
- [x] Add comprehensive unit, feature, integration, and isolated CLI tests; un-exclude `website` in Ceph `s3-tests` and verify both `cas` and `filetree`.
- [x] Update Hugo documentation, `README.md`, canonical `openspec/specs/`, and archive OpenSpec change.
