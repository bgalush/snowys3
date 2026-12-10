## MODIFIED Requirements

### Requirement: Bucket Versioning Lifecycle Across Storage Kinds
Buckets SHALL initialize as `Unversioned`, except `cas`/`memory` buckets created with Object Lock (`Enabled`). Without Object Lock, S3 `PutBucketVersioning` and Control-Plane `PUT /buckets/{bucket}/versioning` transition `Unversioned` to `Enabled` and toggle `Enabled`/`Suspended` (never back to `Unversioned`); with Object Lock enabled, suspending MUST fail (`409`). On `filetree`, versioning and Object Lock mutations MUST fail (`400` on S3; `409` on Control Plane).

#### Scenario: Enabling and suspending versioning on a CAS or memory bucket
- **WHEN** a bucket owner calls `PutBucketVersioning` or `PUT /snowy/api/v1/buckets/{bucket}/versioning` with `Enabled`/`enabled` followed by `Suspended`/`suspended` on a `cas` or `memory` bucket without Object Lock enabled
- **THEN** `GetBucketVersioning` and `GET /snowy/api/v1/buckets/{bucket}/versioning` reflect `Enabled`/`enabled` then `Suspended`/`suspended`, uploads while `Enabled` receive unique opaque `version_id`s, and uploads while `Suspended` write version `"null"` overwriting any prior `"null"` version

#### Scenario: Suspending versioning rejected on Object Lock-enabled bucket
- **WHEN** a bucket owner calls `PutBucketVersioning` or `PUT /snowy/api/v1/buckets/{bucket}/versioning` with `Suspended`/`suspended` on a `cas` or `memory` bucket with `object_lock_enabled = true`
- **THEN** the server rejects the request with `409` (`InvalidBucketState` on S3 / `409 Conflict` on Control Plane) and leaves `versioning_status = 'enabled'`

#### Scenario: PutBucketVersioning rejected on filetree buckets
- **WHEN** an owner or admin calls `PutBucketVersioning` or `PUT /snowy/api/v1/buckets/{bucket}/versioning` with `Enabled`/`enabled` or `Suspended`/`suspended` on a `filetree` bucket
- **THEN** the server rejects the request (`400 InvalidBucketState` on S3 / `409 Conflict` on Control Plane) and leaves the bucket unversioned
