# Spec Delta

## MODIFIED Requirements

### Requirement: Dedicated snowy s3 Data-Plane Command Group and Tab Completion
The `snowy` CLI SHALL group S3 commands under `snowy s3`—`ls` (`--versions`), `cp` (local↔S3, `-`, S3→S3, `--recursive`, `--version-id`, `--tags`, `--checksum-algorithm`), `mv` (`RenameObject` with `CopyObject`+`DeleteObject` fallback on `400 InvalidBucketState`), `stat` (`--version-id`, checksum mode + `parts_count`), `rm` (`--recursive`, `--version-id`, `--all-versions`), `tag` (`get|set|rm`), and `presign` (`--ttl`, `--method`)—with `s3://` URIs and shell completion.

#### Scenario: Uploading and presigning an object via snowy s3
- **WHEN** an operator runs `snowy s3 cp ./guide.pdf s3://docs/guide.pdf` followed by `snowy s3 presign s3://docs/guide.pdf --ttl 15m`
- **THEN** `snowy` streams `./guide.pdf` to `docs/guide.pdf` and prints a valid SigV4 presigned URL to stdout

#### Scenario: snowy s3 cp with checksum-algorithm and snowy s3 stat output
- **WHEN** an operator runs `snowy s3 cp --checksum-algorithm CRC32C ./guide.pdf s3://docs/guide.pdf` and then `snowy s3 stat s3://docs/guide.pdf -o json`
- **THEN** `cp` uploads with `CRC32C` checksum verification and persistence, and `stat` sends `x-amz-checksum-mode: ENABLED` and prints checksum algorithm, checksum type, checksum value, and (when multipart) `parts_count` in deterministic `snake_case` JSON (and aligned `table`/`yaml`)

#### Scenario: snowy s3 mv falls back cleanly on versioned buckets
- **WHEN** an operator runs `snowy s3 mv s3://versioned/a.txt s3://versioned/b.txt` and the server rejects `RenameObject` with `400 InvalidBucketState`
- **THEN** `snowy s3 mv` automatically falls back to `CopyObject` followed by `DeleteObject` so the move succeeds cleanly

#### Scenario: snowy s3 tag and version flags operate on specific versions
- **WHEN** an operator runs `snowy s3 ls --versions s3://versioned/`, `snowy s3 tag set s3://versioned/a.txt env=prod --version-id <id>`, and `snowy s3 stat s3://versioned/a.txt --version-id <id>`
- **THEN** `ls --versions` displays version IDs, latest flags, and delete markers, `tag set` updates the targeted version's tags, and `stat` reports metadata for that version
