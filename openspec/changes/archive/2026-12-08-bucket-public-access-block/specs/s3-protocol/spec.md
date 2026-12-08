# Delta for s3-protocol

## ADDED Requirements

### Requirement: Bucket Public Access Block and Policy Status Protocol Semantics
Across `cas`, `filetree`, and `memory`, S3 SHALL implement `?publicAccessBlock` (`Get`/`Put`/`DeletePublicAccessBlock`, `404 NoSuchPublicAccessBlockConfiguration` when unset, strict 64 KiB XML) and `?policyStatus` (`404 NoSuchBucketPolicy` when private, else `IsPublic=true`), limited to `admin`/owner (`403 AccessDenied`). `BlockPublicPolicy` MUST reject public `PutBucketPolicy`, and `RestrictPublicBuckets` MUST block anonymous S3 access (`403 AccessDenied`).

#### Scenario: Owner configures, inspects, and deletes Public Access Block
- **WHEN** a bucket owner or `admin` calls `GetPublicAccessBlock` on a new bucket, calls `PutPublicAccessBlock`, calls `GetPublicAccessBlock` again, calls `DeletePublicAccessBlock` twice, and calls `GetPublicAccessBlock` once more
- **THEN** the initial `GetPublicAccessBlock` returns `404 NoSuchPublicAccessBlockConfiguration`, `PutPublicAccessBlock` returns `200 OK`, the second `GetPublicAccessBlock` returns all four configured boolean flags, both `DeletePublicAccessBlock` calls return `204 No Content`, and the final `GetPublicAccessBlock` returns `404 NoSuchPublicAccessBlockConfiguration`

#### Scenario: BlockPublicPolicy rejects public PutBucketPolicy and RestrictPublicBuckets blocks anonymous reads
- **WHEN** a bucket owner enables `BlockPublicPolicy=true` and attempts `PutBucketPolicy`, or enables `RestrictPublicBuckets=true` on a `public` bucket while an anonymous caller and an authenticated owner/collaborator invoke `GetObject`, `HeadObject`, `ListObjectsV2`, `GetBucketLocation`, and `GetObjectAttributes`
- **THEN** `PutBucketPolicy` fails with `403 AccessDenied` under `BlockPublicPolicy=true`, all anonymous calls fail with `403 AccessDenied` under `RestrictPublicBuckets=true`, and authenticated owners, `admin`s, and explicitly granted collaborators remain completely unaffected

#### Scenario: GetBucketPolicyStatus reflects bucket policy public status and RBAC
- **WHEN** a bucket owner calls `GetBucketPolicyStatus` on a `private` bucket versus a `download`/`public` bucket (with or without `RestrictPublicBuckets=true`), and a non-owner collaborator calls `GetBucketPolicyStatus` or `?publicAccessBlock`
- **THEN** the `private` bucket returns `404 NoSuchBucketPolicy`, the `download`/`public` bucket returns `200 OK` with `<IsPublic>true</IsPublic>`, and the non-owner collaborator receives `403 AccessDenied`

#### Scenario: Malformed Public Access Block XML rejected with 400 MalformedXML
- **WHEN** an authorized client sends `PutPublicAccessBlock` with malformed XML, unknown elements, duplicate flags, invalid boolean text, or a body exceeding 64 KiB
- **THEN** the server rejects the request with `400 MalformedXML` without mutating bucket configuration

## MODIFIED Requirements

### Requirement: Closed Subresource Routing Allowlist
S3 MUST allowlist implemented subresources (`list-type`, `uploads`, `location`, `versioning`, `versions`, `versionId`, `tagging`, `lifecycle`, `object-lock`, `retention`, `legal-hold`, `encryption`, `publicAccessBlock`, `policyStatus`, `policy`, `cors`, `delete`, `ownershipControls`, `acl`, `uploadId`, `partNumber`, `attributes`, `renameObject`), standard listing and `response-*` params, `X-Amz-*`, and `x-id`; all others MUST return `501 NotImplemented`.

#### Scenario: Bucket publicAccessBlock and policyStatus subresources dispatch cleanly
- **WHEN** an authorized client sends `GET`, `PUT`, or `DELETE /{bucket}?publicAccessBlock` or `GET /{bucket}?policyStatus`
- **THEN** the S3 dispatcher routes the request to `GetPublicAccessBlock`, `PutPublicAccessBlock`, `DeletePublicAccessBlock`, or `GetBucketPolicyStatus` rather than returning `501 NotImplemented`
