# Tasks

## 1. S3 Transfer, Metadata & Move Parity

- [x] 1.1 Add `--content-type`, `--cache-control`, `--content-disposition`, `--content-encoding`, `--content-language`, `--expires`, repeatable `--metadata k=v`, `--metadata-directive COPY|REPLACE`, and extension-based MIME auto-detection (`--no-guess-mime-type`) to `snowy s3 cp` (`internal/cli/cmd_s3_transfer.go`), wiring all fields into `PutObject`, `CreateMultipartUpload`, and `CopyObject`, and verify round-trip persistence with `snowy s3 stat` in `internal/cli/s3_test.go`.
- [x] 1.2 Add concurrent multipart upload for seekable local files larger than `64 MiB` (aborting cleanly on error) plus `--concurrency`, `--dry-run`, and `--include`/`--exclude` filters on recursive `s3 cp`/`mv`/`rm`, and verify with tests in `internal/cli/s3_test.go`.
- [x] 1.3 Share the full transfer flag binder onto `snowy s3 mv` (`internal/cli/cmd_s3_transfer.go`) so SSE/SSE-C, checksum, tags, Object Lock, website redirect, metadata, and HTTP headers work identically (falling back to `CopyObject + DeleteObject` when destination modifiers are passed), and verify SSE-C moves in `internal/cli/s3_test.go`.
- [x] 1.4 Add download flags (`--range`, `--part-number`, `--if-match`/`--if-none-match`, `--verify-checksum` sending `ChecksumMode: ENABLED`) and conditional write flags (`--if-match`/`--if-none-match`) on `snowy s3 cp`, plus `--part-number` on `snowy s3 stat`, verifying each against the live S3 handler in `internal/cli/s3_test.go` and `internal/cli/s3_checksum_test.go`.

## 2. S3 Operational Commands, Bucket Tagging & Presign Parity

- [x] 2.1 Implement `snowy s3 multipart list <s3://bucket[/prefix]>`, `parts <s3://bucket/key> --upload-id <id>`, and `abort <s3://bucket/key> --upload-id <id>` (plus `--all -y` cleanup) in `internal/cli/cmd_s3_multipart.go` with table/JSON/YAML/`-q` output and completions, verifying against `internal/s3` in `internal/cli/s3_test.go`.
- [x] 2.2 Extend `snowy s3 tag` (`internal/cli/cmd_s3_tag.go`) to accept bucket-only `s3://<bucket>` URIs (routing to `Get/Put/DeleteBucketTagging`) and add incremental `s3 tag add` and `s3 tag unset` subcommands, verifying both object and bucket tagging in `internal/cli/versioning_lifecycle_tag_test.go`.
- [x] 2.3 Paginate `ListBuckets` via `ContinuationToken` in `snowy s3 ls`, add `--limit`, `--start-after`, and `--summarize`, and expand `snowy s3 presign` (`internal/cli/cmd_s3.go`) with `HEAD`/`DELETE`, `--version-id`, `--content-type`, and `response-content-disposition`/`response-content-type`/`response-cache-control`, verifying in `internal/cli/s3_test.go`.

## 3. S3 Convenience Commands (`sync`, `cat`, `mb`, `rb`) & Incremental Notifications

- [x] 3.1 Implement `snowy s3 sync <src> <dst>` (`internal/cli/cmd_s3_sync.go`) supporting `--delete` (with `-y` non-TTY guardrail unless `--dry-run`), `--dry-run`, `--size-only`, `--concurrency`, and `--include`/`--exclude` across local↔S3 and S3↔S3, verifying incremental sync behavior in `internal/cli/s3_test.go`.
- [x] 3.2 Implement `snowy s3 cat <s3://bucket/key>` (`--version-id`, `--range`, `--sse-c-key*`) and `snowy s3 mb <s3://bucket> [--type ...] [--object-lock]` / `snowy s3 rb <s3://bucket> [--force] [-y]` in `internal/cli/cmd_s3.go`, verifying S3-only credential workflows in `internal/cli/s3_test.go`.
- [x] 3.3 Add incremental `snowy bucket notification add` and `remove <id>` subcommands (`internal/cli/cmd_bucket_notification.go`), verifying rule preservation and missing-ID exit-`4` handling in `internal/cli/notifications_test.go`.

## 4. Control-Plane Pagination, Metrics/OpenAPI, Profiles & Secret-Input Parity

- [x] 4.1 Expose `--limit` and `--cursor` across all 8 remaining paginated Control-Plane commands (`user list`, `key list`, `token list`, `bucket list`, `bucket grant list`, `backup list`, `webhook list`, `webhook deliveries`) with single-page `{items, next_cursor}` structured output when provided, verifying in `internal/cli/client_pagination_test.go` and `internal/cli/webhooks_test.go`.
- [x] 4.2 Add `snowy metrics` and `snowy openapi` commands (`internal/cli/cmd_metrics.go`) honoring `--profile`/`--addr`/`--token`/`--ca-cert`/`--insecure` and `-o`/`-q`, verifying authenticated and public metrics fetches in `internal/cli/observability_cli_test.go`.
- [x] 4.3 Make `[name]` optional on `snowy profile get` (defaulting to active profile), add `snowy profile current` and `snowy profile env [--format aws|snowy]`, and add `SNOWY_PROFILES_FILE`, `SNOWY_QUIET`, and explicit `--profile ""` bypass support (`internal/cli/profiles.go`, `internal/cli/cmd_backups_profiles.go`), verifying in `internal/cli/profiles_test.go`.
- [x] 4.4 Add TTY `promptSecret` on `user create --kind human` and `--password-stdin`/`--password-file` on `user create/update`, `init`, and `login` (plus `--setup-token-file` on `init`), `@<path>`/`@-` on `bucket create/update --cors`, `bucket vector query --filter`, and `bucket vector put --metadata`, `-` stdout on `backup download`, and `-f/--file` on `bucket vector delete`, verifying in `internal/cli/cli_test.go`, `internal/cli/bucket_vectors_test.go`, and `internal/cli/device_login_test.go`.
- [x] 4.5 Add optional `{"dry_run": true}` request body support to `POST /snowy/api/v1/encryption/rotate` (`handlers/encryption/encryption.go`, `actions/encryption.go`, OpenAPI spec) and enable `--dry-run` on online `snowy encryption rotate` (`internal/cli/cmd_encryption.go`), updating `site/content/docs/reference/{cli,configuration}.md` and verifying with `tests/feature/`, `internal/cli/encryption_test.go`, and `mise run check`.
