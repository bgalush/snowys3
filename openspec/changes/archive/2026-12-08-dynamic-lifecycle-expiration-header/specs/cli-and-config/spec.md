## MODIFIED Requirements

### Requirement: Dedicated snowy s3 Data-Plane Command Group and Tab Completion
The `snowy` CLI SHALL group S3 commands under `snowy s3`—`ls` (`--versions`), `cp` (local↔S3, `-`, S3→S3, `--recursive`, `--version-id`, `--tags`, `--checksum-algorithm`, `--lock-*`, `--sse`, `--sse-c-key*`), `mv` (`RenameObject` + fallback), `stat` (`--version-id`, `--sse-c-key*`, `expiration`, checksums, `parts_count`, lock/SSE), `rm` (`--recursive`, `--version-id`, `--all-versions`, `--bypass-governance`), `tag`, `lock`, and `presign`—with `s3://` URIs and completion.

#### Scenario: Uploading and presigning an object via snowy s3
- **WHEN** an operator runs `snowy s3 cp ./guide.pdf s3://docs/guide.pdf` followed by `snowy s3 presign s3://docs/guide.pdf --ttl 15m`
- **THEN** `snowy` streams `./guide.pdf` to `docs/guide.pdf` and prints a valid SigV4 presigned URL to stdout

#### Scenario: snowy s3 cp with checksum-algorithm and snowy s3 stat output
- **WHEN** an operator runs `snowy s3 cp --checksum-algorithm CRC32C ./guide.pdf s3://docs/guide.pdf` and then `snowy s3 stat s3://docs/guide.pdf -o json`
- **THEN** `cp` uploads with `CRC32C` checksum verification and persistence, and `stat` sends `x-amz-checksum-mode: ENABLED` and prints checksum algorithm, checksum type, checksum value, and (when multipart) `parts_count` in deterministic `snake_case` JSON (and aligned `table`/`yaml`)

#### Scenario: snowy s3 stat displays dynamic lifecycle expiration when present
- **WHEN** an operator runs `snowy s3 stat` in `table`, `json`, or `yaml` output against an object matched by an enabled bucket lifecycle `<Expiration>` rule versus an unmatched object
- **THEN** `stat` displays `Expiration` in table output and `expiration` in `json`/`yaml` for the matched object and omits the field when no lifecycle expiration header is returned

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
