# Design

## Context

See `proposal.md` for motivation. Phase 1 establishes CLI contracts and safety guardrails and Phase 2 establishes completions/help/UX; Phase 3 closes the functional parity gaps between SnowyS3's server capabilities (Control Plane + S3 data plane) and the `snowy` CLI.

## Goals / Non-Goals

**Goals:**
- Give `snowy s3` complete transfer, metadata, multipart, bucket-tagging, sync, `cat`, `mb`/`rb`, and presign parity with the SnowyS3 S3 server.
- Expose consistent `--limit`/`--cursor` pagination, `/snowy/metrics`, `/snowy/api/v1/openapi.json`, profile conveniences, safe stdin/file secret inputs, and online `encryption rotate --dry-run`.
- Keep all new commands conforming to Phase 1's output/`-q`/exit-code/`-y` contracts and Phase 2's completion/progress patterns.

**Non-Goals:**
- Implementing S3 features the SnowyS3 server itself does not support (e.g., Glacier restore, bucket replication, S3 Select).
- Adding interactive TUI browsers or external runtime dependencies.

## Decisions

1. **Shared S3 transfer flag binder (`s3TransferFlags`) & concurrent multipart uploader:**
   - *Choice:* Extract a shared flag struct/binder used by both `s3 cp` and `s3 mv` (and subsetted cleanly by `s3 sync`). For `s3 mv`, when same-bucket atomic `RenameObject` cannot apply destination modifiers (`--sse*`, `--metadata*`, `--tags`, `--content-type`, `--lock-*`, `--website-redirect`), automatically perform `CopyObject + DeleteObject` so `mv` behaves uniformly on all objects including SSE-C.
   - *Local-file multipart upload:* When uploading a seekable local file larger than `64 MiB` (configurable part size `16 MiB`, bounded by `--concurrency`, default `4`), stream parts via `CreateMultipartUpload` / `UploadPart` / `CompleteMultipartUpload`, aborting the upload on failure so orphaned parts do not leak quota.
   - *MIME auto-detection:* Default to `mime.TypeByExtension(filepath.Ext(localPath))` when `--content-type` is unset and `--no-guess-mime-type` is false, falling back to `application/octet-stream` when unknown.

2. **`snowy s3 sync` comparison & safety model:**
   - *Choice:* Build a deterministic walker comparing source and destination listings (local ↔ S3 or S3 ↔ S3) by relative key, byte size, and mtime (or size-only with `--size-only`), supporting `--delete` (requiring `-y` or interactive confirmation when non-TTY unless `--dry-run`), `--dry-run`, `--include`/`--exclude` glob filters, and bounded `--concurrency`.

3. **Bucket-level vs. object-level routing in `snowy s3 tag`:**
   - *Choice:* Parse URI with a helper allowing either `s3://<bucket>` (bucket tagging via `Get/Put/DeleteBucketTagging`) or `s3://<bucket>/<key>` (object tagging via `Get/Put/DeleteObjectTagging`). Add `s3 tag add <uri> <k=v...>` and `s3 tag unset <uri> <key...>` performing read-modify-write against the current tag set.

4. **Incremental `bucket notification add/remove`:**
   - *Choice:* Implement `add` and `remove <id>` as read-modify-write over `GET`/`PUT /snowy/api/v1/buckets/{bucket}/notifications` (updating matching `id` on `add`, failing `4` if `id` is missing on `remove`), while keeping `set` as full replacement.

5. **Online `POST /snowy/api/v1/encryption/rotate` dry-run support:**
   - *Choice:* Decode optional JSON body `struct { DryRun bool \`json:"dry_run"\` }` in `handlers/encryption/encryption.go` (accepting empty body as `DryRun: false` for full backwards compatibility) and pass `dryRun` into `actions.RotateEncryptionKeys`, skipping `UPDATE` queries while computing exact counts and undecryptable failure lists.

6. **`snowy profile env` secret-safety boundary:**
   - *Choice:* `snowy profile env [--format aws|snowy]` prints shell `export ...` lines (`AWS_ENDPOINT_URL`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`; or `SNOWY_ADDR`, `SNOWY_TOKEN`, `SNOWY_ACCESS_KEY_ID`, etc.) strictly when explicitly invoked by the user, quoting values safely for POSIX shells (`sh`-safe single quoting).

## Risks / Trade-offs

- **[Risk] `s3 sync --delete` could cause accidental bulk deletion if invoked recklessly** → Support `--dry-run` preview and enforce `-y/--yes` confirmation when `--delete` is combined with non-TTY stdin (matching `s3 rm --recursive`).
- **[Risk] Concurrent multipart uploads / recursive transfers could overwhelm small single-node SQLite instances if concurrency is unbounded** → Default `--concurrency` to `4` and cap/validate positive bounds (`1..64`).
- **[Risk] Changing `s3 ls` bucket listing to paginate `ContinuationToken` could loop on broken S3 servers** → Guard against repeated/empty continuation tokens and honor context cancellation.
