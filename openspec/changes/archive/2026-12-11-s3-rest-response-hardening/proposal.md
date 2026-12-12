# Proposal

## Why

SnowyS3 serves both the `/snowy*` Control Plane (which already uses `snowy_session` browser cookies for CLI device login and will eventually host a Management UI) and path-style S3 object reads (`/{bucket}/{key}`) on the same single-port listener and origin. Although `snowy_session` is `HttpOnly`, `SameSite=Lax`, and scoped to `Path=/snowy`, browsers enforce the Same-Origin Policy per origin (scheme, host, port), not per path. Today, S3 REST responses omit `X-Content-Type-Options` and `Content-Security-Policy`, so an untrusted HTML or SVG object opened directly on the primary control host (via a `download`/`public` bucket or presigned URL) executes script in the same origin as `/snowy` and can make credentialed requests to `/snowy/*`.

Applying uniform browser sandboxing headers across the S3 REST plane closes this same-origin XSS class now while leaving Static Website Hosting (`--website-domain` and `--website-custom-domains`, which already run on isolated origins) and future Web UI `fetch()`-based previews (such as `pdf.js` and media previews) completely unaffected.

## What Changes

- Emit `X-Content-Type-Options: nosniff` uniformly on every S3 REST API response (path-style and virtual-hosted `<bucket>.<s3-domain>`, including object reads, metadata/listings, `OPTIONS` preflight, `304`, and XML error responses).
- Emit `Content-Security-Policy: sandbox` uniformly on every S3 REST `GetObject` and `HeadObject` response (path-style and virtual-hosted `<bucket>.<s3-domain>`, authenticated and anonymous, `200` and `206` including `Range`, `?partNumber`, `?versionId`, and `response-content-type` overrides) without mutating persisted `Content-Type` or `Content-Disposition` headers.
- Keep Static Website Hosting (`WebsiteHandler` on `--website-domain` and `--website-custom-domains`) completely untouched so static websites continue rendering interactive HTML, JavaScript, and native browser PDFs on isolated origins.
- Add unit and integration tests verifying header presence on S3 REST reads/errors across addressing modes and confirming `WebsiteServe` omits `Content-Security-Policy: sandbox`, plus concise documentation in the static-websites and S3 compatibility docs.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `s3-protocol`: Require uniform `X-Content-Type-Options: nosniff` on S3 REST responses and `Content-Security-Policy: sandbox` on S3 REST `GetObject`/`HeadObject` responses while keeping Static Website Hosting unsandboxed on isolated origins.

## Impact

- **Backend**: `internal/s3/handler.go`, `internal/s3/object_read_handlers.go`.
- **Tests**: `internal/s3/handler_test.go`, `tests/integration/headers_tagging_test.go`, `tests/integration/website_test.go` (plus verifying S3 conformance compatibility).
- **Docs**: `site/content/docs/guides/static-websites.md`, `site/content/docs/reference/s3-compatibility.md`.
