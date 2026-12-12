# Tasks

## 1. S3 REST Browser Security Headers & Tests

- [x] 1.1 Emit `X-Content-Type-Options: nosniff` at the entry of `(*handler).ServeHTTP` in `internal/s3/handler.go` and emit `Content-Security-Policy: sandbox` inside `writeObjectHeaders` in `internal/s3/object_read_handlers.go` (preserving persisted `Content-Type`, `Content-Disposition`, and `response-*` overrides, and omitting `Cross-Origin-Resource-Policy: same-origin`); add unit tests in `internal/s3/handler_test.go` covering `GetObject`, `HeadObject` (`200`, `206`, `Range`, `?partNumber`, `?versionId`, `response-content-type`), `ListObjectsV2`, `OPTIONS`, `304 Not Modified`, and XML error responses, verifying with `go test -race ./internal/s3`.
- [x] 1.2 Add end-to-end integration tests in `tests/integration/headers_tagging_test.go` and `tests/integration/website_test.go` confirming both path-style and virtual-hosted `<bucket>.<s3-domain>` S3 REST object reads (HTML, SVG, PDF, plain text; authenticated and anonymous) emit `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox` while Static Website Hosting (`--website-domain` and custom domains) omits `Content-Security-Policy: sandbox`; verify with `go test -race ./tests/integration -run 'Test.*(Header|Website)'`.
- [x] 1.3 Document the S3 REST sandboxing boundary (versus Static Website Hosting for interactive HTML/JS and direct native browser PDF rendering) in `site/content/docs/guides/static-websites.md` and `site/content/docs/reference/s3-compatibility.md`; verify docs build cleanly with `mise run docs:build`.

## 2. Integration Verification

- [x] 2.1 Run full repository verification (`mise run check`) to confirm formatting, `go vet`, `golangci-lint`, strict OpenSpec validation, race tests across all packages, and static binary build all pass.
