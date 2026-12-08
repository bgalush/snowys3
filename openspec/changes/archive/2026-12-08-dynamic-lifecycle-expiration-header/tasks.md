## 1. Pure Lifecycle Expiration Header Evaluator

- [x] 1.1 Refactor `Filter` matching helpers (`matchesKeyAndSize`, `matchesTags`) in `internal/lifecycle/matcher.go`.
- [x] 1.2 Implement `ExpectedExpirationTime`, `FormatExpirationHeader`, and `EvaluateExpirationHeader` in `internal/lifecycle/expiration_header.go` with fast-path empty-config return, AWS S3 next-UTC-midnight rounding, earliest-expiry selection, deterministic tie-breaking, URL-encoded `rule-id`, and lazy single-call tag resolution.
- [x] 1.3 Add unit tests in `internal/lifecycle/expiration_header_test.go`.

## 2. S3 Data-Plane Header Emission

- [x] 2.1 Implement `setExpirationHeader` helper in `internal/s3/expiration.go` skipping empty lifecycle configs, noncurrent versions, and delete markers while using in-memory tags on writes and read-only lazy `GetObjectTagging` only when `obj.TagCount > 0`.
- [x] 2.2 Wire `x-amz-expiration` emission into `PutObject`, `HeadObject`, `GetObject`, `CopyObject`, `CompleteMultipartUpload`, and browser `POST` handlers.

## 3. CLI (`snowy s3 stat`)

- [x] 3.1 Add `Expiration` (`expiration,omitempty`) to `s3StatResult`, populate from `HeadObjectOutput.Expiration`, and render `Expiration:` in `writeS3StatTable`.

## 4. Tests, Conformance Ratchet & Documentation

- [x] 4.1 Add end-to-end integration tests across `cas`, `filetree`, and `memory` covering all 6 S3 operations, versioned current vs noncurrent behavior, tag-filtered rules, and `PRAGMA data_version` zero-SQLite-write verification on `GET`/`HEAD`.
- [x] 4.2 Add CLI unit and `testscript` tests verifying `snowy s3 stat` displays `Expiration` across `table`, `json`, and `yaml` with isolated `HOME`/`XDG_CONFIG_HOME`.
- [x] 4.3 Un-exclude `test_lifecycle_expiration_header_` in `tests/conformance/ceph_s3_tests_exclusions.txt`, add sentinel entries to `tests/conformance/run_ceph_s3tests.sh`, and update `tests/conformance/README.md`.
- [x] 4.4 Update Hugo docs (`site/content/docs/s3-compatibility.md`, `site/content/docs/cli-reference.md`, `site/content/docs/operations.md`), sync canonical OpenSpec specs, validate strictly, and archive the change.
