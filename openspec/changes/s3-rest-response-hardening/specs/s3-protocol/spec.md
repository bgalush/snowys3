# Spec Delta

## ADDED Requirements

### Requirement: S3 REST Browser Security Headers and Website Isolation
Every S3 REST response (path-style and virtual-hosted `<bucket>.<s3-domain>`, including reads, listings, `OPTIONS`, `304`, and XML errors) MUST emit `X-Content-Type-Options: nosniff`. Every S3 REST `GetObject` and `HeadObject` response (`200` and `206`) MUST also emit `Content-Security-Policy: sandbox` without altering `Content-Type` or `Content-Disposition`. Static Website Hosting MUST NOT emit `Content-Security-Policy: sandbox`.

#### Scenario: Path-style and virtual-hosted S3 REST object reads emit nosniff and sandbox CSP
- **WHEN** authenticated and anonymous clients send `GetObject` and `HeadObject` (including `Range`, `?partNumber=1`, `?versionId=`, and `response-content-type=text/html` overrides) targeting HTML, SVG, PDF, and plain-text objects over both path-style and virtual-hosted `<bucket>.<s3-domain>` endpoints
- **THEN** every `200 OK` and `206 Partial Content` response includes `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox`, preserves stored `Content-Type` and `Content-Disposition` (honoring `response-*` overrides), and omits `Cross-Origin-Resource-Policy: same-origin` so cross-origin media embeds remain unaffected

#### Scenario: Non-object S3 REST responses emit nosniff and Static Website Hosting stays unsandboxed
- **WHEN** clients send S3 REST `ListObjectsV2`, `OPTIONS` preflight, conditional `304 Not Modified`, and error-producing requests (such as `403 AccessDenied` or `404 NoSuchKey`), and an anonymous browser requests an HTML or PDF object via Static Website Hosting (`<bucket>.<website-domain>` or a custom website domain)
- **THEN** every S3 REST response emits `X-Content-Type-Options: nosniff`, while the Static Website Hosting response omits `Content-Security-Policy: sandbox` so interactive static sites and browser-native PDF rendering continue working on their isolated origins
