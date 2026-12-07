# Spec Delta

## MODIFIED Requirements

### Requirement: Closed Subresource Routing Allowlist
S3 dispatchers MUST allowlist only implemented subresources (`list-type`, `uploads`, `location`, `versioning`, `versions`, `versionId`, `tagging`, `lifecycle`, `policy`, `cors`, `delete`, `ownershipControls`, `acl`, `uploadId`, `partNumber`, `attributes`, `renameObject`), listing params (`prefix`, `delimiter`, `marker`, `continuation-token`, `start-after`, `fetch-owner`, `*-marker`, `max-*`, `encoding-type`), `response-*`, `X-Amz-*`, and `x-id`, returning `501 NotImplemented` otherwise.

#### Scenario: Unsupported bucket subresource delete does not delete bucket
- **WHEN** an S3 client sends `DELETE /{bucket}?encryption` or `DELETE /{bucket}?replication`
- **THEN** the server responds with `501 NotImplemented` and leaves `{bucket}` and its objects completely intact

#### Scenario: Unsupported bucket subresource GET does not return ListBucketResult
- **WHEN** an S3 client sends `GET /{bucket}?accelerate` or `GET /{bucket}?requestPayment`
- **THEN** the server responds with `501 NotImplemented` and never falls through to `ListObjects`

#### Scenario: Tagging, versions, and lifecycle subresources dispatch cleanly
- **WHEN** an authorized client sends requests using `?tagging`, `?versions`, `?versionId=...`, or `?lifecycle`
- **THEN** the S3 dispatcher routes them to their respective handlers rather than returning `501 NotImplemented`

#### Scenario: Attributes and completed-object partNumber subresources dispatch cleanly
- **WHEN** an authorized client sends `GET /{bucket}/{key}?attributes` or `GET`/`HEAD /{bucket}/{key}?partNumber=1` (without `uploadId`) versus `PUT /{bucket}/{key}?partNumber=1` (without `uploadId`)
- **THEN** `GET`/`HEAD` route to `GetObjectAttributes` and completed-object part retrieval while `PUT ?partNumber` without `uploadId` still fails validation

### Requirement: Dual S3 Conformance Verification Gates
Protocol compatibility SHALL be verified continuously against the pure-Go Tigris S3 API compatibility suite on pull requests and against the Ceph `s3-tests` suite (`boto3`/`pytest`, covering versioning on `cas`, tagging, lifecycle, HTTP headers, flexible checksums, `?partNumber`, `GetObjectAttributes`, and `ListBuckets` pagination alongside documented exclusions) as the deep conformance suite.

#### Scenario: Pull request CI catches S3 compatibility regressions
- **WHEN** a pull request modifies S3 routing, authentication, or storage handlers
- **THEN** GitHub Actions boots an ephemeral `snowy serve --dev` instance and executes the Go S3 compatibility suite against it

#### Scenario: Ceph s3-tests verifies versioning, tagging, and lifecycle conformance
- **WHEN** the Ceph `s3-tests` conformance workflow runs against `cas` and `filetree` backends
- **THEN** versioning tests pass on `cas`, tagging, lifecycle, and persisted HTTP header tests pass on both `cas` and `filetree`, and bucket cleanup tears down versioned buckets cleanly

#### Scenario: Ceph s3-tests verifies checksums, part retrieval, attributes, and pagination conformance
- **WHEN** the Ceph `s3-tests` conformance workflow runs against `cas` and `filetree` backends
- **THEN** flexible checksum, completed-object `?partNumber`, `GetObjectAttributes`, and `ListBuckets` pagination suites pass on both `cas` and `filetree`

### Requirement: S3 Object HTTP Header Persistence
The S3 data plane SHALL persist `Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, and `Expires` across `PutObject`, multipart uploads, and `CopyObject` (`MetadataDirective` `COPY`|`REPLACE`) across all three bucket kinds—stripping `aws-chunked` from persisted `Content-Encoding` on streaming and non-streaming `PutObject`—and return them on `HeadObject`/`GetObject` (`response-*` overrides win on `GetObject`).

#### Scenario: PutObject and CompleteMultipartUpload persist standard HTTP headers
- **WHEN** a client uploads an object with `Cache-Control: max-age=3600`, `Content-Disposition: attachment; filename="a.bin"`, `Content-Encoding: gzip`, `Content-Language: en-US`, and `Expires`
- **THEN** subsequent `HeadObject` and `GetObject` responses return those exact HTTP header values

#### Scenario: Non-streaming PutObject strips aws-chunked from persisted Content-Encoding
- **WHEN** a client sends a non-streaming `PutObject` with `Content-Encoding: aws-chunked, gzip` or `Content-Encoding: aws-chunked`
- **THEN** the server strips `aws-chunked` before persisting `Content-Encoding`, returning `gzip` (or omitting `Content-Encoding` when empty) on subsequent `HeadObject` and `GetObject` calls

#### Scenario: CopyObject respects MetadataDirective COPY and REPLACE for HTTP headers
- **WHEN** a client copies an object with `x-amz-metadata-directive: COPY` versus `REPLACE`
- **THEN** `COPY` preserves the source object's persisted HTTP headers while `REPLACE` applies only the HTTP headers supplied on the `CopyObject` request

#### Scenario: GetObject response query parameters override persisted HTTP headers
- **WHEN** a client calls `GetObject` with `response-cache-control=no-store` on an object whose persisted `Cache-Control` is `max-age=3600`
- **THEN** the `GetObject` response emits `Cache-Control: no-store` while leaving the stored `Cache-Control` unchanged

### Requirement: Object Tagging API and Header Semantics
The S3 data plane SHALL implement `Get/Put/DeleteObjectTagging` (`?tagging`, `?versionId=`), `x-amz-tagging` on `PutObject`, `CreateMultipartUpload`, `CopyObject`, and `POST` (accepting bare keys without `=` as empty values), `x-amz-tagging-directive` (`COPY`|`REPLACE`), and `x-amz-tagging-count` on `Get`/`HeadObject` when tagged. Tags MUST enforce max 10 unique keys (`1..128`, value `0..256`, S3 charset; `400 InvalidTag`) with `read`/`write` RBAC.

#### Scenario: PutObject with x-amz-tagging returns x-amz-tagging-count on HeadObject
- **WHEN** a client uploads an object with `x-amz-tagging: env=prod&team=ml`
- **THEN** `GetObjectTagging` returns both tags and `HeadObject`/`GetObject` include `x-amz-tagging-count: 2`

#### Scenario: PutObject x-amz-tagging accepts bare key without equals sign
- **WHEN** a client uploads an object with `x-amz-tagging: foo=bar&bar`
- **THEN** the server persists `foo` as `"bar"` and `bar` as `""` and `GetObjectTagging` returns both tags

#### Scenario: Invalid or excess object tags rejected with 400 InvalidTag
- **WHEN** a client sends `PutObjectTagging` with 11 tags, duplicate keys, a key longer than 128 characters, or disallowed characters
- **THEN** the server rejects the request with `400 InvalidTag` and leaves existing tags unchanged

#### Scenario: CopyObject respects x-amz-tagging-directive COPY and REPLACE
- **WHEN** a client calls `CopyObject` with default/`COPY` versus `x-amz-tagging-directive: REPLACE`
- **THEN** `COPY` copies the source object's tags onto the destination while `REPLACE` sets only the tags from the copy request's `x-amz-tagging` header

#### Scenario: Object tagging on a delete marker returns 405 MethodNotAllowed
- **WHEN** a client calls `GetObjectTagging`, `PutObjectTagging`, or `DeleteObjectTagging` targeting a delete marker version
- **THEN** the server responds with `405 MethodNotAllowed` and includes `x-amz-delete-marker: true`

### Requirement: Object Versioning Protocol Semantics
On `cas` and `memory` buckets, the S3 data plane SHALL implement `Get/PutBucketVersioning` (`Enabled`|`Suspended`, `admin`/owner only; accepting `<MfaDelete>Disabled</MfaDelete>` while rejecting `Enabled` with `501 NotImplemented`), `ListObjectVersions` (`?versions`), and version-aware operations. Unversioned `DeleteObject` MUST insert a delete marker (`x-amz-delete-marker: true`); reading one returns `404` without `?versionId=` and `405` with `?versionId=`.

#### Scenario: Overwriting and deleting an object on an Enabled bucket preserves history
- **WHEN** a client enables versioning on a `cas` bucket, uploads `doc.txt` twice, and calls `DeleteObject` without `?versionId=`
- **THEN** each `PutObject` returns a distinct `x-amz-version-id`, `DeleteObject` returns `x-amz-delete-marker: true` with a marker `x-amz-version-id`, `GetObject` without `?versionId=` returns `404 NoSuchKey` with `x-amz-delete-marker: true`, and `GetObject` with an earlier `?versionId=` still returns that version's payload

#### Scenario: PutBucketVersioning accepts MfaDelete Disabled and rejects Enabled
- **WHEN** a bucket owner calls `PutBucketVersioning` with `<Status>Enabled</Status><MfaDelete>Disabled</MfaDelete>` versus `<MfaDelete>Enabled</MfaDelete>`
- **THEN** `<MfaDelete>Disabled</MfaDelete>` succeeds with `200 OK` while `<MfaDelete>Enabled</MfaDelete>` fails with `501 NotImplemented`

#### Scenario: Targeting a delete marker with versionId returns 405 MethodNotAllowed
- **WHEN** a client sends `GetObject` or `HeadObject` with `?versionId=<markerId>` targeting a delete marker
- **THEN** the server responds with `405 MethodNotAllowed`, `x-amz-delete-marker: true`, and `x-amz-version-id: <markerId>`

#### Scenario: Permanent delete of latest version promotes the next newest version
- **WHEN** a client sends `DeleteObject` with `?versionId=<latestId>` (or deletes a latest delete marker)
- **THEN** that specific version row is permanently removed and the next newest remaining version for that key becomes current

#### Scenario: ListObjectVersions returns versions and delete markers newest-first per key
- **WHEN** a client calls `GET /{bucket}?versions` with optional `prefix`, `delimiter`, `key-marker`, `version-id-marker`, `max-keys`, and `encoding-type=url`
- **THEN** the response lists all versions and delete markers ordered by key ascending and newest-first within each key, with accurate `IsLatest` flags and pagination markers

#### Scenario: ListObjectsV2 hides noncurrent versions and delete markers
- **WHEN** a versioned bucket contains multiple versions and keys whose latest entry is a delete marker
- **THEN** `ListObjects` and `ListObjectsV2` return only current non-delete-marker object versions

## ADDED Requirements

### Requirement: Persisted Flexible S3 Additional Checksums
The S3 data plane SHALL persist `CRC32`, `CRC32C`, `SHA1`, `SHA256`, and `CRC64NVME` checksums (`FULL_OBJECT` and `COMPOSITE`) across `PutObject`, `CopyObject`, and multipart uploads (`CreateMultipartUpload`, `UploadPart`, `UploadPartCopy`, `ListParts`, `CompleteMultipartUpload`) on `cas`, `filetree`, and `memory`. `GetObject` and `HeadObject` MUST emit `x-amz-checksum-<alg>` and `x-amz-checksum-type` strictly when `x-amz-checksum-mode: ENABLED` is supplied.

#### Scenario: Single-part upload persists checksum and returns it only under ChecksumMode ENABLED
- **WHEN** a client uploads an object with `x-amz-checksum-algorithm: CRC32C` (or via `aws-chunked` trailers) and sends `HeadObject` without and with `x-amz-checksum-mode: ENABLED`
- **THEN** the first `HeadObject` omits `x-amz-checksum-crc32c` and `x-amz-checksum-type`, while the second returns `x-amz-checksum-crc32c` and `x-amz-checksum-type: FULL_OBJECT`

#### Scenario: CopyObject preserves source checksum or computes explicitly requested algorithm
- **WHEN** a client calls `CopyObject` without `x-amz-checksum-algorithm` versus with an explicit `x-amz-checksum-algorithm: SHA256`
- **THEN** zero-copy intra-store copies (`cas`/`memory` and `filetree` same-key) preserve the source's stored checksum metadata (`FULL_OBJECT` or `COMPOSITE`, plus `object_parts` when multipart), byte-copy single-part paths (`filetree` cross-key and cross-backend copies) preserve the source's checksum algorithm and persist a `FULL_OBJECT` digest over the copied single-part payload, and an explicit target algorithm computes and persists the requested `FULL_OBJECT` checksum on the destination

#### Scenario: Multipart upload enforces algorithm and checksum-type compatibility
- **WHEN** a client initiates a `CRC64NVME` multipart upload with `x-amz-checksum-type: COMPOSITE` or a `SHA1`/`SHA256` upload with `x-amz-checksum-type: FULL_OBJECT`
- **THEN** `CreateMultipartUpload` rejects the request with `400 InvalidRequest`, while valid `COMPOSITE` (`<base64(alg(concat(raw_part_digests)))>-<N>`) and `FULL_OBJECT` (`CRC32`, `CRC32C`, `CRC64NVME`) uploads persist matching checksums across `ListParts`, `CompleteMultipartUpload`, and `GetObject`/`HeadObject` under `x-amz-checksum-mode: ENABLED`

#### Scenario: CompleteMultipartUpload rejects mismatched part or top-level checksum
- **WHEN** a client submits a `<Part><Checksum*>` value or top-level `x-amz-checksum-<alg>` header on `CompleteMultipartUpload` that does not match stored part digests
- **THEN** the server rejects completion with `400 InvalidDigest` (or `400 BadDigest`) without committing the object

### Requirement: Completed-Object PartNumber Retrieval
The S3 data plane SHALL support `GET` and `HEAD /{bucket}/{key}?partNumber=N` (with optional `?versionId=`) across `cas`, `filetree`, and `memory`, rejecting simultaneous `Range`+`?partNumber` with `400 InvalidRequest`, non-integer or out-of-range (`1..10000`) values with `400 InvalidArgument`, and `partNumber` exceeding part count with `416 InvalidRange`, returning `206` (or `200` for 0-byte), `Content-Range`, `x-amz-mp-parts-count`, and part checksums under `ChecksumMode=ENABLED`.

#### Scenario: GET and HEAD ?partNumber=N return exact multipart slice and parts count
- **WHEN** a client completes a 3-part multipart upload and sends `HEAD` and `GET /{bucket}/{key}?partNumber=2` with `x-amz-checksum-mode: ENABLED`
- **THEN** the server responds with `206 Partial Content`, `Content-Range` covering part 2's exact byte offset and length, `Content-Length: <part2Size>`, `x-amz-mp-parts-count: 3`, part 2's checksum header, and on `GET` streams only part 2's bytes

#### Scenario: Single-part object supports partNumber=1 and rejects partNumber>1
- **WHEN** a client sends `GET /{bucket}/{key}?partNumber=1` versus `?partNumber=2` on a non-empty single-part object
- **THEN** `partNumber=1` returns `206 Partial Content` with `Content-Range: bytes 0-(size-1)/size` (`200 OK` on 0-byte objects) while `partNumber=2` returns `416 InvalidRange`

#### Scenario: Simultaneous Range and partNumber headers rejected with 400 InvalidRequest
- **WHEN** a client sends `GET /{bucket}/{key}?partNumber=1` with `Range: bytes=0-10`
- **THEN** the server responds with `400 InvalidRequest`

### Requirement: GetObjectAttributes API
The S3 data plane SHALL implement `GET /{bucket}/{key}?attributes` (`?versionId=`) across `cas`, `filetree`, and `memory` with `read` RBAC (auth required for `?versionId=`) and delete-marker `404`/`405` headers. Requests MUST supply valid `x-amz-object-attributes` (`ETag`, `Checksum`, `ObjectParts`, `StorageClass`, `ObjectSize`; `400 InvalidArgument` otherwise), returning `Last-Modified`, `x-amz-version-id`, and paginated `<ObjectParts>` (`x-amz-max-parts`, `x-amz-part-number-marker`).

#### Scenario: GetObjectAttributes returns requested fields and paginated ObjectParts
- **WHEN** an authorized client sends `GET /{bucket}/{key}?attributes` with `x-amz-object-attributes: ETag,Checksum,ObjectParts,ObjectSize,StorageClass` and `x-amz-max-parts: 2` on a 3-part object
- **THEN** the server returns `200 OK` with `Last-Modified`, `<ETag>`, `<Checksum>`, `<ObjectSize>`, `<StorageClass>`, and `<ObjectParts>` containing `TotalPartsCount=3`, `MaxParts=2`, `IsTruncated=true`, `NextPartNumberMarker=2`, and parts 1 and 2 with sizes and per-part checksums

#### Scenario: Missing or unknown x-amz-object-attributes rejected with 400 InvalidArgument
- **WHEN** a client sends `GET /{bucket}/{key}?attributes` without `x-amz-object-attributes` or with an unknown attribute name
- **THEN** the server responds with `400 InvalidArgument`

#### Scenario: GetObjectAttributes on delete marker returns 404 or 405 with delete-marker header
- **WHEN** a client sends `GET /{bucket}/{key}?attributes` targeting a current delete marker versus `?attributes&versionId=<markerId>`
- **THEN** the unversioned request returns `404 NoSuchKey` and the explicit `?versionId=` request returns `405 MethodNotAllowed`, both carrying `x-amz-delete-marker: true`

### Requirement: ListBuckets Pagination and Prefix Filtering
`ListBuckets` (`GET /`) SHALL accept optional `max-buckets` (`1..10000`, rejecting invalid values with `400 InvalidArgument`), `prefix`, and opaque `continuation-token` query parameters, filtering authorized buckets in ascending ASCII name order and emitting `<ContinuationToken>` (when truncated) and `<Prefix>` (when provided) inside `<ListAllMyBucketsResult>`.

#### Scenario: ListBuckets paginates prefix-filtered buckets with continuation token
- **WHEN** an authorized caller owns buckets `app-a`, `app-b`, `app-c`, and `logs` and sends `GET /?prefix=app-&max-buckets=2` followed by `GET /?prefix=app-&max-buckets=2&continuation-token=<token>`
- **THEN** the first response returns `app-a` and `app-b` with `<Prefix>app-</Prefix>` and `<ContinuationToken>`, and the second response returns `app-c` with no `<ContinuationToken>`

#### Scenario: Invalid max-buckets rejected with 400 InvalidArgument
- **WHEN** a caller sends `GET /?max-buckets=0` or `GET /?max-buckets=10001`
- **THEN** the server responds with `400 InvalidArgument`
