## ADDED Requirements

### Requirement: Dynamic Lifecycle Expiration Response Header
Across `cas`, `filetree`, and `memory`, `PutObject`, `HeadObject`, `GetObject`, `CopyObject`, `CompleteMultipartUpload`, and browser `POST` responses MUST dynamically emit `x-amz-expiration` (`expiry-date="<RFC1123 UTC midnight>", rule-id="<url-encoded-id>"`) for current non-delete-marker objects matching an `Enabled` `<Expiration>` rule (`Days` rounded to next-day UTC midnight or `Date`; earliest match wins), while keeping `GET`/`HEAD` write-free on SQLite.

#### Scenario: Matching current objects emit dynamic x-amz-expiration across write and read operations
- **WHEN** a bucket has an `Enabled` current-object `<Expiration>` rule (`Days` or `Date`, optionally filtered by prefix, size bounds, or tags) and a client executes `PutObject`, `HeadObject`, `GetObject`, `CopyObject`, `CompleteMultipartUpload`, or browser `POST` on a matching current object
- **THEN** the response includes `x-amz-expiration` formatted with the earliest matching UTC-midnight `expiry-date` and URL-encoded `rule-id`, `GET` and `HEAD` perform zero SQLite writes (skipping parsing when unconfigured and using lazy read-only tag lookup only when required), and disabled, noncurrent-only, delete-marker-only rules or noncurrent versions queried via `?versionId=` omit `x-amz-expiration`
