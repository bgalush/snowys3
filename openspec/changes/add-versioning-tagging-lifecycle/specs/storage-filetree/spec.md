# Spec Delta

## ADDED Requirements

### Requirement: Filetree Object Tags and HTTP Header Persistence
For `filetree` buckets, object tags (`tags_json`) and persisted HTTP headers (`Cache-Control`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, `Expires`) SHALL be stored exclusively in SQLite metadata rows with zero per-object sidecar files on disk, preserving the plain POSIX `buckets/{bucket}/{key}` directory tree.

#### Scenario: Tagging a filetree object creates no sidecar files on disk
- **WHEN** a client uploads `photos/trip.jpg` with `Cache-Control: max-age=60` and calls `PutObjectTagging` on a `filetree` bucket
- **THEN** `HeadObject` and `GetObjectTagging` return the persisted header and tags while `buckets/photos/` contains only `trip.jpg` and zero sidecar files

### Requirement: Filetree Unversioned POSIX Invariant and Lifecycle Support
`filetree` buckets SHALL remain strictly unversioned—rejecting `PutBucketVersioning` with `400 InvalidBucketState`—while supporting Object Tagging, Bucket Tagging, and Bucket Lifecycle evaluation (permanently removing expired files from `buckets/{bucket}/{key}` through `os.Root` and aborting incomplete `.snowy-staging/` multipart uploads).

#### Scenario: PutBucketVersioning fails on filetree without altering files
- **WHEN** a client sends `PutBucketVersioning` with `Status=Enabled` to a `filetree` bucket
- **THEN** the server responds with `400 InvalidBucketState` explaining that `filetree` buckets do not support object versioning

#### Scenario: Lifecycle expiration deletes expired filetree objects cleanly
- **WHEN** a `filetree` bucket has an enabled lifecycle `Expiration` rule matching `logs/` objects older than 7 days and the lifecycle evaluator runs
- **THEN** matching files are unlinked through `os.Root`, their SQLite metadata rows are deleted, and bucket byte/object counters decrease accordingly
