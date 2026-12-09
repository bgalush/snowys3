# Delta Specification: Storage Buckets

## ADDED Requirements

### Requirement: Uniform Bucket Notification Configuration Persistence
Across `cas`, `filetree`, and `memory` buckets, `buckets.notification_config` SHALL persist validated JSON bucket event notification rules (`''` when unset or cleared, returning an empty rule slice on read) and expose `NotificationConfig` on `storage.Bucket` returned by `GetBucket` and `ListBuckets` so hot-path mutation hooks skip unconfigured buckets with zero overhead.

#### Scenario: Bucket notification configuration persists and clears uniformly across cas, filetree, and memory
- **WHEN** callers put, read, list, clear via empty rule set, and delete `NotificationConfig` on `cas`, `filetree`, and `memory` buckets
- **THEN** all three backends persist and return identical rules, expose `NotificationConfig` on `GetBucket`/`ListBuckets`, and store `''` when cleared or deleted idempotently
