# Proposal

## Why

The CLI parity audit found significant capabilities that SnowyS3's server already implements—including persisted HTTP metadata headers, `x-amz-meta-*`, multipart upload management, bucket tagging, Control-Plane list pagination, `/snowy/metrics`, and S3-only bucket creation—that are unreachable or awkward via the `snowy` CLI. Closing these gaps makes `snowy` a complete, self-sufficient operator and developer tool without needing `curl` or external AWS CLI workarounds.

## What Changes

- **S3 Transfer & Metadata Parity**
  - Add `--content-type`, `--cache-control`, `--content-disposition`, `--content-encoding`, `--content-language`, `--expires`, repeatable `--metadata k=v`, `--metadata-directive COPY|REPLACE`, and automatic MIME-type detection via file extension (with `--no-guess-mime-type`) on `snowy s3 cp` (wired into `PutObject`, `CreateMultipartUpload`, and `CopyObject`).
  - Add concurrent multipart upload for large local files (>64 MiB), plus `--concurrency`, `--dry-run`, `--include`, and `--exclude` on recursive `s3 cp`/`mv`/`rm`.
  - Share the full transfer flag set onto `snowy s3 mv` (`--sse*`, `--checksum-algorithm`, `--tags`, `--lock-*`, `--website-redirect`, `--metadata`, HTTP headers, `--version-id`), falling back to `CopyObject + DeleteObject` when destination modifiers are supplied.
- **S3 Operational Parity**
  - Add `snowy s3 multipart list <s3://bucket[/prefix]>`, `parts <s3://bucket/key> --upload-id <id>`, and `abort <s3://bucket/key> --upload-id <id>` (plus `--all -y` bucket cleanup).
  - Support bucket tagging via bucket-only `s3://<bucket>` URIs on `snowy s3 tag get|set|rm` (routing to `Get/Put/DeleteBucketTagging`).
  - Paginate `ListBuckets` via `ContinuationToken` in `snowy s3 ls` and add `--limit`, `--start-after`, and `--summarize`.
  - Add download controls on `snowy s3 cp` (`--range`, `--part-number`, `--if-match`/`--if-none-match`, `--verify-checksum` sending `ChecksumMode: ENABLED`), conditional write flags (`--if-match`/`--if-none-match`) on uploads, and `--part-number` on `snowy s3 stat`.
  - Expand `snowy s3 presign` with `HEAD`/`DELETE` methods, `--version-id`, `--content-type`, and `response-content-disposition`/`response-content-type`/`response-cache-control` overrides.
- **S3 Convenience Commands & Incremental Mutations**
  - Add `snowy s3 sync <src> <dst> [--delete] [--dry-run] [--size-only] [--concurrency] [--include/--exclude]`.
  - Add `snowy s3 cat <s3://bucket/key>` (supporting `--version-id`, `--range`, `--sse-c-key*`).
  - Add `snowy s3 mb <s3://bucket> [--type ...] [--object-lock]` and `snowy s3 rb <s3://bucket> [--force] [-y]` for S3-only credential holders.
  - Add incremental rule/tag helpers: `snowy bucket notification add/remove <bucket> <id>` and `snowy s3 tag add/unset` (or `--merge`).
- **Control-Plane, Profile & Secret-Input Parity**
  - Expose consistent `--limit` and `--cursor` pagination flags across all 8 remaining paginated Control-Plane commands (`user list`, `key list`, `token list`, `bucket list`, `bucket grant list`, `backup list`, `webhook list`, `webhook deliveries`) — auto-paginating when omitted and returning single-page `{"items": [...], "next_cursor": ...}` when specified.
  - Add `snowy metrics` (and `snowy openapi`) for authenticated `/snowy/metrics` and `/snowy/api/v1/openapi.json` access with profile/TLS plumbing.
  - Make `<name>` optional on `snowy profile get [name]` (defaulting to active profile), add `snowy profile current` and `snowy profile env [--format aws|snowy]`, and add `SNOWY_PROFILES_FILE`, `SNOWY_QUIET`, and explicit `--profile ""` bypass support.
  - Add TTY `promptSecret` (when `--kind human` and `--password` omitted) plus `--password-stdin` / `--password-file` on `user create/update`, `init`, and `login` (plus `--setup-token-file` on `init`); support `@<path>`/`@-` on `bucket create/update --cors`, `bucket vector query --filter`, and `bucket vector put --metadata`; support `-` stdout on `backup download`; support `-f/--file` batch key deletion on `bucket vector delete`; add optional `{"dry_run": true}` support on `POST /snowy/api/v1/encryption/rotate` and enable `--dry-run` on online `snowy encryption rotate`.

## Capabilities

### New Capabilities
- *(none)*

### Modified Capabilities
- `cli-and-config`: Expand `snowy s3` command scope (`sync`, `cat`, `mb`, `rb`, `multipart`, bucket-level `tag`, transfer/download/presign flags), Control-Plane pagination (`--limit`/`--cursor`), `snowy metrics`/`openapi`, profile ergonomics (`profile get [name]`, `profile current`, `profile env`, `SNOWY_PROFILES_FILE`, `SNOWY_QUIET`), secret-input file/stdin/prompt parity, and online `encryption rotate --dry-run`.
- `control-plane-and-observability`: Add optional `{"dry_run": true}` request body support to `POST /snowy/api/v1/encryption/rotate` for online key-rotation dry runs.

## Impact

- **CLI (`internal/cli/`):** `cmd_s3.go`, `cmd_s3_transfer.go`, `cmd_s3_tag.go`, new `cmd_s3_multipart.go` & `cmd_s3_sync.go`, `cmd_backups_profiles.go`, `profiles.go`, `cmd_users.go`, `cmd_auth.go`, `cmd_buckets.go`, `cmd_bucket_notification.go`, `cmd_bucket_vectors.go`, `cmd_keys_tokens.go`, `cmd_webhooks.go`, `cmd_encryption.go`, new `cmd_metrics.go`.
- **Control Plane (`handlers/`, `actions/`):** `handlers/encryption/encryption.go`, `actions/encryption.go` (optional `dry_run` flag on `POST /snowy/api/v1/encryption/rotate` + OpenAPI schema).
- **Docs & Tests:** `site/content/docs/reference/{cli,configuration}.md`, `site/content/docs/operations/`, `internal/cli/*_test.go`, `tests/feature/`, `tests/integration/`.
