# Spec Delta

## MODIFIED Requirements

### Requirement: Positional Target Grammar and Resource CRUD Surface
Positional args MUST name the target resource (`<user>`, `<bucket>`, `<key>`), while flags supply attributes. Commands SHALL be: `serve`, `restore <snapshot>`, `init`, `login`, `logout`, `whoami`, `status`, `version` (plus `--version`/`-v`), `completion`, `user`, `bucket` (+ `scan`, `grant`, `ungrant`, `grants`, `versioning`, `lifecycle`), `key` (`create --save`), `token`, `backup` (`list|create|download|delete`), and `profile` (`list|get|use|update|delete`).

#### Scenario: Resource updates use uniform positional subject and attribute flags
- **WHEN** an admin changes user `alice`'s role and deletes S3 key `SNOWYABC123`
- **THEN** the admin runs `snowy user update alice --role admin` and `snowy key delete SNOWYABC123 -y` rather than bespoke verb subcommands

#### Scenario: S3 key saved into active profile or updated manually
- **WHEN** a user runs `snowy key create ci-key --grants=inherit --save` or edits a profile via `snowy profile update default --ca-cert /path/to/ca.pem`
- **THEN** `profiles.yaml` is atomically updated (`0600`) so subsequent `snowy s3` commands use the stored credentials and TLS settings

#### Scenario: Global --version flag and bucket versioning/lifecycle subcommands
- **WHEN** a user runs `snowy --version`, `snowy bucket versioning enable artifacts`, and `snowy bucket lifecycle run artifacts --dry-run`
- **THEN** `snowy --version` prints version metadata matching `snowy version`, `bucket versioning enable` activates versioning on `artifacts`, and `bucket lifecycle run --dry-run` reports candidate expirations without mutating data

### Requirement: Dedicated snowy s3 Data-Plane Command Group and Tab Completion
The `snowy` CLI SHALL group S3 commands under `snowy s3`—`ls` (`--versions`), `cp` (local↔S3, `-`, S3→S3, `--recursive`, `--version-id`, `--tags`), `mv` (`RenameObject`, with `CopyObject`+`DeleteObject` fallback on `400 InvalidBucketState`), `stat` (`--version-id`), `rm` (`--recursive`, `--version-id`, `--all-versions`), `tag` (`get|set|rm`), and `presign` (`--ttl`, `--method`)—using `s3://<bucket>/<key>` URIs, dynamic tab completion, and `snowy completion bash|zsh|fish`.

#### Scenario: Uploading and presigning an object via snowy s3
- **WHEN** an operator runs `snowy s3 cp ./guide.pdf s3://docs/guide.pdf` followed by `snowy s3 presign s3://docs/guide.pdf --ttl 15m`
- **THEN** `snowy` streams `./guide.pdf` to `docs/guide.pdf` and prints a valid SigV4 presigned URL to stdout

#### Scenario: snowy s3 mv falls back cleanly on versioned buckets
- **WHEN** an operator runs `snowy s3 mv s3://versioned/a.txt s3://versioned/b.txt` and the server rejects `RenameObject` with `400 InvalidBucketState`
- **THEN** `snowy s3 mv` automatically falls back to `CopyObject` followed by `DeleteObject` so the move succeeds cleanly

#### Scenario: snowy s3 tag and version flags operate on specific versions
- **WHEN** an operator runs `snowy s3 ls --versions s3://versioned/`, `snowy s3 tag set s3://versioned/a.txt env=prod --version-id <id>`, and `snowy s3 stat s3://versioned/a.txt --version-id <id>`
- **THEN** `ls --versions` displays version IDs, latest flags, and delete markers, `tag set` updates the targeted version's tags, and `stat` reports metadata for that version

### Requirement: Prompt versus Destructive Flag Separation
`-y`/`--yes` SHALL answer stderr confirmation prompts (`user/bucket/key/token/backup/profile delete`, `bucket scan --prune`, `s3 rm --recursive`, `s3 rm --all-versions`, `restore`; non-TTY without `-y` exits non-zero), whereas `--force` enables destructive overrides (`bucket delete --force`). `snowy s3` MUST format SDK errors as single sentences while disabling `~/.aws/*` and EC2 IMDS.

#### Scenario: Non-TTY delete without -y fails immediately without hanging
- **WHEN** a non-interactive script runs `snowy bucket delete logs` or `snowy s3 rm --all-versions s3://versioned/a.txt` without `-y`
- **THEN** `snowy` writes an error naming `-y` to stderr and exits non-zero without reading stdin

#### Scenario: snowy s3 ignores local AWS credentials and IMDS
- **WHEN** `~/.aws/credentials` exists with unrelated keys and `SNOWY_ACCESS_KEY_ID` is unset
- **THEN** `snowy s3 ls` does not read `~/.aws/credentials` or query EC2 IMDS

### Requirement: Storage Capacity and Maintenance Server Knobs
`snowy serve` MUST wire 1:1 flags and `SNOWY_SERVER_*` variables for `--memory-max-bytes` (`512MiB`), `--disk-max-bytes` (`0`), `--disk-min-free-bytes` (`1GiB`), `--default-bucket-max-bytes` (`0`), `--default-bucket-max-objects` (`0`), `--multipart-ttl` (`168h`), `--scrubber-interval` (`24h`), `--scrubber-budget` (`100MiB/min`), `--backup-interval` (`24h`), `--backup-retention` (`7`), and `--lifecycle-interval` (`1h`, `0` disables).

#### Scenario: Storage floor and multipart TTL defaults apply when unconfigured
- **WHEN** `snowy serve` starts without storage capacity or maintenance overrides
- **THEN** the server enforces `512MiB` memory cap, `1GiB` free-space floor, `168h` multipart TTL, `24h` scrubber/backup intervals, `7` backup retention, and `1h` lifecycle interval
