# Delta Specification: S3 Protocol

## MODIFIED Requirements

### Requirement: Closed Subresource Routing Allowlist
S3 MUST allowlist implemented subresources (`list-type`, `uploads`, `location`, `versioning`, `versions`, `versionId`, `tagging`, `lifecycle`, `object-lock`, `retention`, `legal-hold`, `encryption`, `publicAccessBlock`, `policyStatus`, `website`, `notification`, `policy`, `cors`, `delete`, `ownershipControls`, `acl`, `uploadId`, `partNumber`, `attributes`, `renameObject`), standard listing and `response-*` params, `X-Amz-*`, and `x-id`; all others MUST return `501 NotImplemented`.

#### Scenario: Unsupported bucket subresource delete does not delete bucket
- **WHEN** an S3 client sends `DELETE /{bucket}?replication` or `DELETE /{bucket}?logging`
- **THEN** the server responds with `501 NotImplemented` and leaves `{bucket}` and its objects completely intact

#### Scenario: Bucket notification subresource dispatches cleanly
- **WHEN** an authorized client sends `GET` or `PUT /{bucket}?notification` versus `DELETE /{bucket}?notification`
- **THEN** `GET` and `PUT` route to `GetBucketNotificationConfiguration` and `PutBucketNotificationConfiguration`, while `DELETE` returns `405 MethodNotAllowed` without modifying the bucket

## ADDED Requirements

### Requirement: S3 Bucket Event Notifications Subresource and Mutation Event Hooks
Across `cas`, `filetree`, and `memory`, S3 SHALL implement `GET`/`PUT /{bucket}?notification` (`<TopicConfiguration>` targeting enabled `arn:snowy:webhook::<name>` targets, `prefix`/`suffix` filters, empty `<NotificationConfiguration/>` clear, `400 InvalidArgument` on unsupported blocks or disabled/unknown targets, `admin`/owner RBAC, `control` audit) and emit post-commit S3 and lifecycle events with zero overhead when unset.

#### Scenario: S3 ?notification XML CRUD validates targets and emits matching events across backends
- **WHEN** an owner or `admin` configures `<TopicConfiguration>` rules via `PutBucketNotificationConfiguration` across `cas`, `filetree`, and `memory` and performs `PutObject`, `POST`, `CopyObject`, `CompleteMultipartUpload`, `DeleteObject`, `DeleteObjects`, `Put/DeleteObjectTagging`, `RenameObject`, and Lifecycle expirations (plus non-matching keys and unsupported `<QueueConfiguration>` or disabled targets)
- **THEN** unsupported configs and disabled/missing targets fail with `400 InvalidArgument`, matching mutations deliver AWS S3 Event Notification JSON with CloudEvents v1.0 Binary headers and Standard Webhooks HMAC signatures, non-matching keys emit nothing, and empty `<NotificationConfiguration/>` clears rules
