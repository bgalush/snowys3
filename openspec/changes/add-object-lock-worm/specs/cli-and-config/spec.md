# Spec Delta

## MODIFIED Requirements

### Requirement: Positional Target Grammar and Resource CRUD Surface
Positional args MUST name the target resource (`<user>`, `<bucket>`, `<key>`), while flags supply attributes. Commands SHALL be: `serve`, `restore <snapshot>`, `init`, `login`, `logout`, `whoami`, `status`, `version` (`--version`/`-v`), `completion`, `user`, `bucket` (`create --object-lock`, `delete --force --bypass-governance`, `scan`, `grant`/`ungrant`/`grants`, `versioning`, `lifecycle`, `lock`), `key`, `token`, `backup`, and `profile`.

#### Scenario: Resource updates use uniform positional subject and attribute flags
- **WHEN** an admin changes user `alice`'s role and deletes S3 key `SNOWYABC123`
- **THEN** the admin runs `snowy user update alice --role admin` and `snowy key delete SNOWYABC123 -y` rather than bespoke verb subcommands

#### Scenario: S3 key saved into active profile or updated manually
- **WHEN** a user runs `snowy key create ci-key --grants=inherit --save` or edits a profile via `snowy profile update default --ca-cert /path/to/ca.pem`
- **THEN** `profiles.yaml` is atomically updated (`0600`) so subsequent `snowy s3` commands use the stored credentials and TLS settings

#### Scenario: Global --version flag and bucket versioning/lifecycle subcommands
- **WHEN** a user runs `snowy --version`, `snowy bucket versioning enable artifacts`, and `snowy bucket lifecycle run artifacts --dry-run`
- **THEN** `snowy --version` prints version metadata matching `snowy version`, `bucket versioning enable` activates versioning on `artifacts`, and `bucket lifecycle run --dry-run` reports candidate expirations without mutating data

#### Scenario: Bucket Object Lock creation, enablement, default retention, and governance-bypass delete
- **WHEN** an operator runs `snowy bucket create backups --object-lock`, `snowy bucket lock set-default backups --mode GOVERNANCE --days 30`, `snowy bucket lock get backups`, `snowy bucket lock enable existing-versioned`, and `snowy bucket delete backups --force --bypass-governance -y`
- **THEN** `create --object-lock` provisions an Object Lock-enabled bucket, `lock set-default`/`get`/`enable` manage S3 Object Lock configuration, and `delete --force --bypass-governance` sends `?force=true&bypass_governance=true` to the Control Plane

### Requirement: Dedicated snowy s3 Data-Plane Command Group and Tab Completion
The `snowy` CLI SHALL group S3 commands under `snowy s3`—`ls` (`--versions`), `cp` (local↔S3, `-`, S3→S3, `--recursive`, `--version-id`, `--tags`, `--checksum-algorithm`, `--lock-*`), `mv` (`RenameObject` with copy+delete fallback), `stat` (`--version-id`, checksums, `parts_count`, lock fields), `rm` (`--recursive`, `--version-id`, `--all-versions`, `--bypass-governance`), `tag`, `lock` (`get|set-retention|set-legal-hold`), and `presign`—with `s3://` URIs and tab completion.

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

#### Scenario: snowy s3 cp, stat, lock, and rm manage Object Lock retention and legal holds
- **WHEN** an operator uploads via `snowy s3 cp --lock-mode GOVERNANCE --lock-retain-until <rfc3339> --lock-legal-hold ON ./snap.tar s3://backups/snap.tar`, inspects it with `snowy s3 stat s3://backups/snap.tar -o json` and `snowy s3 lock get s3://backups/snap.tar`, updates it with `snowy s3 lock set-legal-hold` / `snowy s3 lock set-retention --bypass-governance`, and deletes a version via `snowy s3 rm --version-id <id> --bypass-governance`
- **THEN** `stat` displays `object_lock_mode`, `object_lock_retain_until_date`, and `object_lock_legal_hold_status` across `table`/`json`/`yaml`, `lock` subcommands read and mutate retention and legal holds, and `rm --bypass-governance` passes `BypassGovernanceRetention` cleanly

### Requirement: Prompt versus Destructive Flag Separation
`-y`/`--yes` SHALL answer stderr confirmation prompts (`* delete`, `bucket scan --prune`, `s3 rm --recursive|--all-versions`, `restore`; non-TTY without `-y` exits non-zero), whereas `--force` and `--bypass-governance` enable explicit destructive overrides (`bucket delete --force --bypass-governance`, `s3 rm`/`s3 lock set-retention --bypass-governance`). `snowy s3` MUST format SDK errors as single sentences while disabling `~/.aws/*` and EC2 IMDS.

#### Scenario: Non-TTY delete without -y fails immediately without hanging
- **WHEN** a non-interactive script runs `snowy bucket delete logs` or `snowy s3 rm --all-versions s3://versioned/a.txt` without `-y`
- **THEN** `snowy` writes an error naming `-y` to stderr and exits non-zero without reading stdin

#### Scenario: snowy s3 ignores local AWS credentials and IMDS
- **WHEN** `~/.aws/credentials` exists with unrelated keys and `SNOWY_ACCESS_KEY_ID` is unset
- **THEN** `snowy s3 ls` does not read `~/.aws/credentials` or query EC2 IMDS
