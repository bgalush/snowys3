# Delta Specification: Storage Buckets

## ADDED Requirements

### Requirement: Uniform Static Website Configuration and Redirect Persistence
Migration `0009` SHALL add `buckets.website_config`, `objects.website_redirect_location`, and `multipart_uploads.website_redirect_location` (`TEXT NOT NULL DEFAULT ''`), persisted uniformly across `cas`, `filetree`, and `memory` without adding sidecar files to `filetree`.

#### Scenario: Migration 0009 upgrades existing databases and persists website metadata across all backends
- **WHEN** an existing database upgrades through Migration `0009` and callers persist website configs and object redirect locations across `cas`, `filetree`, and `memory`
- **THEN** pre-existing rows default safely to `''` and all three backends round-trip website metadata identically
