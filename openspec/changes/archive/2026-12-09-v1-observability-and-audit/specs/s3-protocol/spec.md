## ADDED Requirements

### Requirement: S3 Boundary Tracing, Request ID Correlation, and Full-Scope Audit
The S3 and Static Website HTTP boundary SHALL propagate `x-amz-request-id` into `r.Context()` for structured `slog` correlation, emit OpenTelemetry spans carrying operation, bucket, HTTP status, and `request_id` when tracing is enabled, and audit `OPTIONS` preflight requests as well as malformed/unrouted S3 requests when `--audit-level=all`.

#### Scenario: S3 OPTIONS preflight and malformed requests audited at --audit-level=all
- **WHEN** `--audit-level=all` is enabled and clients send an S3 CORS `OPTIONS` preflight or a malformed/unrouted S3 request (e.g., unsupported method or invalid subresource)
- **THEN** the server emits a `data_read` audit record carrying the matching `request_id`, status code, and error code (when applicable), while omitting those records at `--audit-level=mutations`

#### Scenario: S3 boundary propagates request_id and OTel trace context into logs and notifications
- **WHEN** an S3 request executes with tracing enabled or triggers an internal error or outbound bucket notification
- **THEN** diagnostic `slog` records carry the request's `x-amz-request-id` as `request_id` (plus `trace_id`/`span_id` when a span is active), and enqueued bucket notification deliveries propagate the originating `request_id`

## MODIFIED Requirements

### Requirement: SigV4 Browser POST Object Uploads
The S3 data plane SHALL support `POST /{bucket}` multipart/form-data uploads authenticated with SigV4 POST policies (`X-Amz-Algorithm=AWS4-HMAC-SHA256`, `policy`, `X-Amz-Signature`), enforcing policy expiration, content-length-range, and field conditions. In `--audit-mode=strict`, `POST /{bucket}` MUST authenticate and parse the target key before emitting `StageIntent` and MUST emit an `S3Authenticate` (`control`) failure audit event if POST policy authentication fails.

#### Scenario: Presigned POST form upload succeeds within policy bounds
- **WHEN** an HTTP client submits a `multipart/form-data` `POST /{bucket}` matching a valid, non-expired SigV4 POST policy and `content-length-range`
- **THEN** the server streams and commits the uploaded object and returns the configured success status (`204`, `201`, or redirect)

#### Scenario: Browser POST upload audits auth failure and emits strict-mode intent with resolved actor and key
- **WHEN** a client submits a `POST /{bucket}` upload with an invalid signature versus a valid signed policy under `--audit-mode=strict`
- **THEN** the invalid upload emits an `S3Authenticate` (`control`) failure audit record, while the valid upload emits pre-commit `stage="intent"` carrying the authenticated actor and parsed object `key` before committing the object (failing closed with `503 ServiceUnavailable` if all strict audit sinks fail)
