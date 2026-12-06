# S3 Protocol Specification

## Purpose

Defines SnowyS3's S3 HTTP protocol surface, strict subresource routing safety, path-style and virtual-hosted addressing modes, extended operations (`RenameObject`, SigV4 `POST` uploads), and automated compatibility test gates.

## Requirements

### Requirement: Closed Subresource Routing Allowlist
S3 dispatchers MUST allowlist only implemented subresources (`list-type`, `uploads`, `location`, `versioning`, `policy`, `cors`, `delete`, `ownershipControls`, `acl`, `uploadId`, `partNumber`, `renameObject`), listing params (`prefix`, `delimiter`, `marker`, `continuation-token`, `start-after`, `fetch-owner`, `*-marker`, `max-*`, `encoding-type`), `response-*`, `X-Amz-*`, and `x-id`, returning `501 NotImplemented` for unrecognized subresources.

#### Scenario: Unsupported bucket subresource delete does not delete bucket
- **WHEN** an S3 client sends `DELETE /{bucket}?encryption` or `DELETE /{bucket}?lifecycle`
- **THEN** the server responds with `501 NotImplemented` and leaves `{bucket}` and its objects completely intact

#### Scenario: Unsupported bucket subresource GET does not return ListBucketResult
- **WHEN** an S3 client sends `GET /{bucket}?accelerate` or `GET /{bucket}?requestPayment`
- **THEN** the server responds with `501 NotImplemented` and never falls through to `ListObjects`

### Requirement: Path-Style and Virtual-Hosted-Style Addressing
The S3 router SHALL always accept path-style requests (`/{bucket}/{key}`) and, when `SNOWY_SERVER_S3_DOMAIN` (`--s3-domain`) is configured, SHALL strip optional `:port` from `Host`, extract `<bucket>` by matching the `.<s3-domain>` suffix (supporting dotted bucket names), route virtual-hosted `GET /` to `ListObjects` on `<bucket>`, and verify SigV4 `host` against the raw `Host` header.

#### Scenario: Virtual-hosted S3 request resolves bucket from Host header
- **WHEN** `--s3-domain s3.example.test` is configured and a client sends a SigV4-signed `GET /models/weights.bin` with `Host: xet-cache.s3.example.test`
- **THEN** SigV4 verifies against `Host: xet-cache.s3.example.test` and the router serves key `models/weights.bin` from bucket `xet-cache`

### Requirement: Atomic RenameObject Operation
The S3 data plane SHALL implement `PUT /{bucket}/{dstKey}?renameObject` with URL-decoded `x-amz-rename-source` (within the same bucket, rejecting cross-bucket or `?versionId=` sources, treating self-rename as a precondition-checked no-op) and source/destination `If-Match` / `If-None-Match` preconditions as an atomic key rename across `cas`, `filetree`, and `memory` buckets without copying payload bytes.

#### Scenario: RenameObject moves key atomically without copying blob
- **WHEN** a client sends `PUT /data/final.parquet?renameObject` with `x-amz-rename-source: staging.parquet`
- **THEN** `final.parquet` points to the original object's payload/metadata, `HeadObject` on `staging.parquet` returns `404 NoSuchKey`, and zero payload bytes are duplicated

### Requirement: SigV4 Browser POST Object Uploads
The S3 data plane SHALL support `POST /{bucket}` multipart/form-data uploads authenticated with SigV4 POST policies (`X-Amz-Algorithm=AWS4-HMAC-SHA256`, `policy`, `X-Amz-Signature`), enforcing policy expiration, content-length-range, and field conditions.

#### Scenario: Presigned POST form upload succeeds within policy bounds
- **WHEN** an HTTP client submits a `multipart/form-data` `POST /{bucket}` matching a valid, non-expired SigV4 POST policy and `content-length-range`
- **THEN** the server streams and commits the uploaded object and returns the configured success status (`204`, `201`, or redirect)

### Requirement: Dual S3 Conformance Verification Gates
Protocol compatibility SHALL be verified continuously against the pure-Go Tigris S3 API compatibility suite on pull requests and against the Ceph `s3-tests` suite (`boto3`/`pytest` with documented out-of-scope exclusions such as multi-grantee ACLs and versioning) as the deep conformance suite.

#### Scenario: Pull request CI catches S3 compatibility regressions
- **WHEN** a pull request modifies S3 routing, authentication, or storage handlers
- **THEN** GitHub Actions boots an ephemeral `snowy serve --dev` instance and executes the Go S3 compatibility suite against it

### Requirement: Raw Request Path Preservation and Reserved /snowy S3 Errors
The HTTP entrypoint MUST dispatch S3 requests without Go `http.ServeMux` path cleaning so keys containing `//`, `.`, or `..` segments do not trigger `301` redirects and preserve exact SigV4 canonical URIs. Non-browser S3 methods (`PUT`, `DELETE`, `POST`), `HEAD` with S3/non-HTML semantics, or SigV4-authenticated requests targeting `/snowy` MUST return S3 XML `400 InvalidBucketName` (with empty body on `HEAD`).

#### Scenario: Object key with double slash does not 301 redirect
- **WHEN** an S3 client sends a signed `PUT /data/a//b.txt` and `GET /data/a//b.txt`
- **THEN** the server does not emit `301 Moved Permanently` and verifies SigV4 against `/data/a//b.txt`

#### Scenario: PUT /snowy returns S3 XML InvalidBucketName
- **WHEN** an S3 client sends a signed `PUT /snowy` (`CreateBucket`)
- **THEN** the server responds with `400 Bad Request` and S3 `<Error><Code>InvalidBucketName</Code>...</Error>` XML

### Requirement: Streaming SigV4 Browser POST Policy Bounds
`POST /{bucket}` multipart/form-data uploads MUST enforce bounded pre-`file` form parsing (`policy`, `X-Amz-Signature`, conditions `eq`, `starts-with`, `content-length-range`, `${filename}`, and optional `X-Amz-Security-Token`), rejecting missing or invalid policies before reading the `file` part and streaming `file` directly under `min(policy.maxContentLength, remaining_bucket_quota)`.

#### Scenario: POST upload missing policy before file part fails without buffering file
- **WHEN** a client submits `multipart/form-data` `POST /{bucket}` with the `file` part appearing before `policy` or `X-Amz-Signature`
- **THEN** the server rejects the request with `400 InvalidPolicyDocument` before staging the `file` payload
