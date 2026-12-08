# Spec Delta

## MODIFIED Requirements

### Requirement: Strict Host versus Client Command Boundary
`snowy serve`, `snowy restore`, and `snowy rotate-key` SHALL be the sole commands that accept `--data-dir` (or split-volume `--db-dir`, `--cas-dir`, `--buckets-dir`, `--backup-dir` / `SNOWY_SERVER_*_DIR`) or access local SQLite and storage directories, and MUST NOT advertise `--addr`, `--token`, or `--profile`. Every other command SHALL act strictly as a remote HTTP/S3 client with no `--local` database bypass mode.

#### Scenario: Client command runs without touching local server files
- **WHEN** a user runs `snowy bucket list` or `snowy user list` in a directory containing server data
- **THEN** the CLI communicates exclusively over HTTP with `SNOWY_ADDR` and never opens local SQLite files

#### Scenario: Offline snowy rotate-key operates locally under exclusive database lock
- **WHEN** an operator runs `snowy rotate-key --data-dir /var/lib/snowy --secret-key <new> --previous-secret-keys <old>` while `snowy serve` is stopped versus while `snowy serve` is running
- **THEN** when stopped, `snowy rotate-key` acquires the exclusive `db/snowy.lock`, re-wraps previous-key envelopes onto `--secret-key`, and prints the rotation summary; when `snowy serve` holds the lock, `snowy rotate-key` fails fast without corrupting SQLite

### Requirement: Positional Target Grammar and Resource CRUD Surface
Positional args MUST name the target resource (`<user>`, `<bucket>`, `<key>`), while flags supply attributes. Commands SHALL be: `serve`, `restore <snapshot>`, `rotate-key`, `init`, `login`, `logout`, `whoami`, `status`, `version` (`--version`/`-v`), `completion`, `encryption` (`rotate`), `user`, `bucket` (`create --object-lock`, `delete --force --bypass-governance`, `scan`, `grant`/`ungrant`/`grants`, `versioning`, `lifecycle`, `lock`, `encryption`), `key`, `token`, `backup`, and `profile`.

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

#### Scenario: Online encryption rotate and bucket encryption subcommands manage SSE
- **WHEN** an admin runs `snowy bucket encryption enable vault`, `snowy bucket encryption get vault`, `snowy bucket encryption delete vault`, and `snowy encryption rotate -o json`
- **THEN** the `bucket encryption` commands manage S3 default `AES256` encryption on `vault`, and `snowy encryption rotate` invokes `POST /snowy/api/v1/encryption/rotate` and prints `{rewrapped_blobs, rewrapped_credentials, skipped_current}` in `table`/`json`/`yaml`

### Requirement: Dedicated snowy s3 Data-Plane Command Group and Tab Completion
The `snowy` CLI SHALL group S3 commands under `snowy s3`—`ls` (`--versions`), `cp` (local↔S3, `-`, S3→S3, `--recursive`, `--version-id`, `--tags`, `--checksum-algorithm`, `--lock-*`, `--sse`, `--sse-c-key*`), `mv` (`RenameObject` + fallback), `stat` (`--version-id`, `--sse-c-key*`, checksums, `parts_count`, lock/SSE fields), `rm` (`--recursive`, `--version-id`, `--all-versions`, `--bypass-governance`), `tag`, `lock`, and `presign`—with `s3://` URIs and completion.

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

#### Scenario: snowy s3 cp and stat support SSE-S3 and SSE-C flags and metadata
- **WHEN** an operator uploads with `snowy s3 cp --sse AES256 ./a.bin s3://vault/a.bin` and with `snowy s3 cp --sse-c-key-file ./key.bin ./b.bin s3://vault/b.bin`, then inspects both with `snowy s3 stat` (`--sse-c-key-file ./key.bin` for `b.bin`)
- **THEN** `cp` sends the corresponding `SSE-S3` or `SSE-C` headers (computing base64 key and MD5 automatically without logging raw key material), downloads decrypt cleanly when matching `--sse-c-key*` is supplied, and `stat` prints deterministic `snake_case` SSE fields across `table`/`json`/`yaml`

### Requirement: Auth Bootstrap and Secret Configuration Flags
`snowy serve` MUST wire 1:1 flags and `SNOWY_SERVER_*` variables for `--secret-key` (`*_FILE`), `--previous-secret-keys` (`*_FILE`, comma-separated old keys, redacted), `--bootstrap-admin-username` (unset), `--bootstrap-admin-password` (`*_FILE`, unset), and `--allow-member-bucket-create` (`true`).

#### Scenario: Bootstrap admin password loaded via mounted secret file
- **WHEN** `SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME=admin` and `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE` point to a secret file
- **THEN** `snowy serve` seeds the initial admin using the trimmed secret file contents

#### Scenario: Previous secret keys loaded via mounted secret file
- **WHEN** `SNOWY_SERVER_PREVIOUS_SECRET_KEYS_FILE` points to a file containing comma-separated prior master keys
- **THEN** `snowy serve` reads and trims the keys for zero-downtime decryption of existing credentials and `SSE-S3` DEKs without printing key material to logs

### Requirement: Offline Restore Flag Surface and Client Output Schemas
`snowy restore <snapshot-file>` and `snowy rotate-key` MUST accept `--data-dir` and split-dir `--*-dir` flags (plus `-y` on `restore`; `--secret-key`/`--previous-secret-keys` with `*_FILE` on `rotate-key`). `$XDG_CONFIG_HOME/snowy/profiles.yaml` (`0700`/`0600`) MUST store `active_profile` and `profiles.<slug>` (`addr`, `token`, `access_key_id`, `secret_access_key`, `session_token`, `ca_cert`, `insecure`). `-o json|yaml` MUST emit deterministic `snake_case` (`[]` when empty).

#### Scenario: Profile creation writes restricted permissions and snake_case JSON
- **WHEN** `snowy login` stores a profile and `snowy bucket list -o json` runs against an empty server
- **THEN** `profiles.yaml` is created with `0600` permissions inside a `0700` directory and `snowy bucket list -o json` prints `[]` to stdout

#### Scenario: Offline snowy rotate-key requires persistent keys and exclusive DB lock
- **WHEN** an operator invokes `snowy rotate-key` without `--secret-key` or without `--previous-secret-keys`
- **THEN** the command fails validation without modifying SQLite, whereas with valid persistent keys and an unlocked database it re-wraps envelopes and prints a deterministic rotation summary
