# Spec Delta

## MODIFIED Requirements

### Requirement: Filetree Unversioned POSIX Invariant and Lifecycle Support
`filetree` buckets SHALL remain strictly unversioned and MUST reject Object Lock (`PutBucketVersioning`, S3 `CreateBucket` with `x-amz-bucket-object-lock-enabled: true`, and `PutObjectLockConfiguration` return `400 InvalidBucketState`; Control-Plane `"object_lock_enabled": true` returns `422`), while supporting Tagging and Bucket Lifecycle evaluation (removing expired files via `os.Root` and aborting incomplete `.snowy-staging/` multiparts).

#### Scenario: PutBucketVersioning fails on filetree without altering files
- **WHEN** a client sends `PutBucketVersioning` with `Status=Enabled` to a `filetree` bucket
- **THEN** the server responds with `400 InvalidBucketState` explaining that `filetree` buckets do not support object versioning

#### Scenario: Object Lock creation and configuration rejected on filetree buckets
- **WHEN** a client requests Object Lock on a `filetree` bucket via S3 `CreateBucket` (`x-amz-bucket-object-lock-enabled: true`), Control-Plane `POST /snowy/api/v1/buckets` (`"object_lock_enabled": true`), or S3 `PutObjectLockConfiguration`
- **THEN** S3 requests fail with `400 InvalidBucketState` (`"filetree buckets do not support object lock"`) and the Control-Plane request fails with `422 Unprocessable Entity`, preserving pure POSIX `buckets/{bucket}/{key}` layout with zero version or lock sidecars

#### Scenario: Lifecycle expiration deletes expired filetree objects cleanly
- **WHEN** a `filetree` bucket has an enabled lifecycle `Expiration` rule matching `logs/` objects older than 7 days and the lifecycle evaluator runs
- **THEN** matching files are unlinked through `os.Root`, their SQLite metadata rows are deleted, and bucket byte/object counters decrease accordingly
