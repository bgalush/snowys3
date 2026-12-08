# Design: Dynamic `x-amz-expiration` Response Header

## Context

SnowyS3 stores canonical normalized Bucket Lifecycle v2 configurations as JSON in `buckets.lifecycle_json` (`internal/lifecycle/`). Every S3 object handler already loads the bucket record (`storage.Bucket`) and produces a `storage.Object` with `Key`, `Size`, `UpdatedAt`, `IsLatest`, `IsDeleteMarker`, `VersionID`, and `TagCount`.

## Goals / Non-Goals

- **Goals:**
  - Match AWS S3 and Ceph `s3-tests` `x-amz-expiration` semantics for current non-delete-marker objects across `PutObject`, `HeadObject`, `GetObject`, `CopyObject`, `CompleteMultipartUpload`, and browser `POST`.
  - Preserve lock-free, write-free SQLite reads on `GET`/`HEAD` (zero SQLite writes; zero extra queries when no lifecycle config exists or no tag-filtered rule applies).
  - Work uniformly across `cas`, `filetree`, and `memory` buckets.
  - Surface `Expiration` in `snowy s3 stat` (`table`, `json`, `yaml`) only when present.
- **Non-Goals:**
  - No database schema migrations or stored expiration columns (rules can change at any time, so dynamic evaluation at request time is authoritative).
  - No `x-amz-expiration` emission for noncurrent versions (`NoncurrentVersionExpiration`), delete markers (`ExpiredObjectDeleteMarker`), or storage-class transitions (`501 NotImplemented`).

## Decisions

1. **AWS S3 Midnight-UTC Rounding (`ExpectedExpirationTime`):**
   - For `Expiration.Date`: uses the rule's exact UTC midnight (`00:00:00 GMT`).
   - For `Expiration.Days`: truncates `lastModified.UTC()` to UTC midnight and adds `days + 1` calendar days (`midnight.AddDate(0, 0, days+1)`), matching AWS S3 ("adding the number of days to object creation time and rounding to the next day midnight UTC"), Ceph RGW, and MinIO, while avoiding `time.Duration` overflow for large day counts.
2. **Earliest Match & Deterministic Tie-Breaking:**
   - Evaluates all `Enabled` rules with a current-object `<Expiration>` (`Days > 0` or non-zero `Date`).
   - Strictly earlier expiration timestamps win; ties preserve the first matching rule in configuration order.
   - Rules whose candidate expiration cannot beat an already-matched `bestExpiry` are skipped before evaluating filters or loading tags.
3. **Rule ID Percent-Encoding (`FormatExpirationHeader`):**
   - Formats `expiry-date="Mon, 02 Jan 2006 00:00:00 GMT", rule-id="<encoded>"` where `<encoded>` applies RFC 3986 percent-encoding (`strings.ReplaceAll(url.QueryEscape(ruleID), "+", "%20")`), keeping simple ASCII rule IDs verbatim while encoding spaces (`%20`), quotes (`%22`), control characters, and non-ASCII bytes safely.
4. **Zero-Write Lazy Tag Resolution (`internal/s3/expiration.go`):**
   - Immediately returns if `bkt.LifecycleJSON == ""`, `!obj.IsLatest`, or `obj.IsDeleteMarker`.
   - `PutObject`, browser `POST`, and `CopyObject` with `TaggingDirective=REPLACE` pass their in-memory tags directly without querying storage.
   - `GetObject`, `HeadObject`, `CompleteMultipartUpload`, and `CopyObject` with `TaggingDirective=COPY` skip tag queries entirely when `obj.TagCount == 0`, and otherwise lazily call read-only `Store.GetObjectTagging` at most once only if an eligible tag-filtered rule passes prefix and size checks.
   - Non-fatal evaluation errors (such as a concurrent object delete race during lazy tag lookup) log a warning and omit the header rather than failing an already-succeeded read or committed write.
5. **CLI Surface (`internal/cli/cmd_s3.go`):**
   - Adds `Expiration string` (`json:"expiration,omitempty" yaml:"expiration,omitempty"`) to `s3StatResult`, populated from `HeadObjectOutput.Expiration`, and prints an `Expiration:` row in `writeS3StatTable` when non-empty.
