## MODIFIED Requirements

### Requirement: Dedicated snowy s3 Data-Plane Command Group and Tab Completion
`snowy s3` SHALL cover `ls`, `cp`, `mv`, `sync`, `cat`, `stat`, `rm`, `mb`, `rb`, `tag`, `lock`, `multipart`, and `presign` using `s3://` URIs, S3 auth flags, `-o`/`-q`, and dynamic completion. `cp`/`mv` MUST support HTTP headers, `--metadata`, MIME detection, SSE/SSE-C, lock, tags, checksums, and `--concurrency`/`--dry-run`; `tag` MUST support bucket URIs and `add`/`unset`; `presign` MUST support `GET|PUT|HEAD|DELETE`.

#### Scenario: Uploading and presigning an object via snowy s3
- **WHEN** an operator runs `snowy s3 cp ./guide.pdf s3://docs/guide.pdf` followed by `snowy s3 presign s3://docs/guide.pdf --ttl 15m` (and with `-o json`)
- **THEN** `snowy` streams `./guide.pdf` to `docs/guide.pdf`, prints a valid SigV4 presigned URL to stdout in `table` mode, and emits structured `snake_case` JSON for both commands under `-o json`

#### Scenario: snowy s3 cp with checksum-algorithm and snowy s3 stat output
- **WHEN** an operator runs `snowy s3 cp --checksum-algorithm CRC32C ./guide.pdf s3://docs/guide.pdf` and then `snowy s3 stat s3://docs/guide.pdf` in `table` and `-o json`
- **THEN** `cp` uploads with `CRC32C` checksum verification and persistence, and `stat` sends `x-amz-checksum-mode: ENABLED` and prints `UPPER_SNAKE_CASE` keys in `table` output and deterministic `snake_case` fields in `json`/`yaml`

#### Scenario: snowy s3 stat displays dynamic lifecycle expiration when present
- **WHEN** an operator runs `snowy s3 stat` in `table`, `json`, or `yaml` output against an object matched by an enabled bucket lifecycle `<Expiration>` rule versus an unmatched object
- **THEN** `stat` displays `EXPIRATION` in `table` output and `expiration` in `json`/`yaml` for the matched object and omits the field when no lifecycle expiration header is returned

#### Scenario: snowy s3 cp --website-redirect and snowy s3 stat display WebsiteRedirectLocation
- **WHEN** an operator uploads or copies an object with `snowy s3 cp --website-redirect /target.html` and inspects it with `snowy s3 stat` in `table`, `json`, or `yaml`
- **THEN** `cp` validates and sends `x-amz-website-redirect-location`, and `stat` prints `WEBSITE_REDIRECT_LOCATION` in `table` and `website_redirect_location` in `json`/`yaml`

#### Scenario: snowy s3 mv falls back cleanly on versioned buckets
- **WHEN** an operator runs `snowy s3 mv s3://versioned/a.txt s3://versioned/b.txt` and the server rejects `RenameObject` with `400 InvalidBucketState`
- **THEN** `snowy s3 mv` automatically falls back to `CopyObject` followed by `DeleteObject` so the move succeeds cleanly

#### Scenario: snowy s3 tag and version flags operate on specific versions
- **WHEN** an operator runs `snowy s3 ls --versions s3://versioned/`, `snowy s3 tag set s3://versioned/a.txt env=prod --version-id <id>`, and `snowy s3 stat s3://versioned/a.txt --version-id <id>`
- **THEN** `ls --versions` displays version IDs, latest flags, and delete markers, `tag set` updates the targeted version's tags, and `stat` reports metadata for that version

#### Scenario: snowy s3 cp, stat, lock, and rm manage Object Lock retention and legal holds
- **WHEN** an operator uploads via `snowy s3 cp --lock-mode GOVERNANCE --lock-retain-until <rfc3339> --lock-legal-hold ON ./snap.tar s3://backups/snap.tar`, inspects it with `snowy s3 stat s3://backups/snap.tar -o json` and `snowy s3 lock get s3://backups/snap.tar`, updates it with `snowy s3 lock set-legal-hold` / `snowy s3 lock set-retention --bypass-governance`, and deletes a version via `snowy s3 rm --version-id <id> --bypass-governance`
- **THEN** `stat` displays `OBJECT_LOCK_MODE`, `OBJECT_LOCK_RETAIN_UNTIL`, and `OBJECT_LOCK_LEGAL_HOLD` in `table` (`object_lock_mode`, `object_lock_retain_until_date`, and `object_lock_legal_hold_status` in `json`/`yaml`), `lock` subcommands read and mutate retention and legal holds, and `rm --bypass-governance` passes `BypassGovernanceRetention` cleanly

#### Scenario: snowy s3 cp and stat support SSE-S3 and SSE-C flags and metadata
- **WHEN** an operator uploads with `snowy s3 cp --sse AES256 ./a.bin s3://vault/a.bin` and with `snowy s3 cp --sse-c-key-file ./key.bin ./b.bin s3://vault/b.bin`, copies S3→S3 with `--sse-c-copy-source-key-file`, and inspects both with `snowy s3 stat` (`--sse-c-key-file ./key.bin` for `b.bin`)
- **THEN** `cp` validates that `--sse` requires an `s3://` destination, `--sse` and `--sse-c-key*` are mutually exclusive, and `--sse-c-copy-source-key*` requires S3→S3 URIs, sends the corresponding `SSE-S3` or `SSE-C` headers (computing base64 key and MD5 automatically without logging raw key material), downloads decrypt cleanly when matching `--sse-c-key*` is supplied, and `stat` prints `UPPER_SNAKE_CASE` SSE labels (`SSE_ALGORITHM`, `SSE_CUSTOMER_ALGORITHM`, `SSE_CUSTOMER_KEY_MD5`) in `table` and `snake_case` SSE fields in `json`/`yaml`

#### Scenario: Uploading static site files infers MIME types and persists HTTP headers and metadata
- **WHEN** an operator runs `snowy s3 cp ./site/ s3://docs/ -r --cache-control "max-age=3600" --metadata env=prod`, `snowy s3 stat s3://docs/index.html`, and `snowy s3 mv s3://docs/index.html s3://archive/index.html --sse-c-key-file ./key.bin`
- **THEN** `index.html` is stored with `Content-Type: text/html` (unless `--no-guess-mime-type` or `--content-type` is given), `Cache-Control: max-age=3600`, and `x-amz-meta-env: prod`, and `s3 mv` supports full transfer flags via `CopyObject + DeleteObject` when destination modifiers are supplied

#### Scenario: Operator inspects and aborts abandoned multipart uploads and manages bucket tags
- **WHEN** an operator runs `snowy s3 multipart list s3://uploads/`, `snowy s3 multipart parts s3://uploads/big.bin --upload-id <id>`, `snowy s3 multipart abort s3://uploads/big.bin --upload-id <id>`, and `snowy s3 tag set s3://uploads team=infra` / `snowy s3 tag add s3://uploads/a.txt tier=hot`
- **THEN** multipart commands call `ListMultipartUploads`, `ListParts`, and `AbortMultipartUpload` (with `--all -y` cleanup), bucket-only `s3 tag` URIs call `Get/Put/DeleteBucketTagging`, and `s3 tag add`/`unset` mutate tags incrementally

#### Scenario: Operator syncs directories, streams via cat, and manages buckets with S3-only credentials
- **WHEN** an S3-only credential holder runs `snowy s3 mb s3://scratch --type cas`, `snowy s3 sync ./local s3://scratch/ --delete --dry-run`, `snowy s3 cat s3://scratch/notes.txt --range bytes=0-63`, `snowy s3 presign s3://scratch/notes.txt --method HEAD --response-content-disposition attachment`, and `snowy s3 rb s3://scratch -y`
- **THEN** each command runs exclusively over S3 SigV4 endpoints without a Bearer token, `sync --dry-run` previews changes without mutating, `cat` streams bytes to stdout, and `presign` signs the requested method and response overrides

## ADDED Requirements

### Requirement: Uniform Control-Plane List Pagination Flags
Every paginated Control-Plane collection command (`user`, `key`, `token`, `bucket`, `bucket grant`, `backup`, `webhook list|deliveries`, `bucket vector [index] list`) SHALL accept `--limit` and `--cursor`. Omitting both flags MUST auto-paginate all pages (bare JSON/YAML array); passing either flag MUST fetch one page and emit `{"items": [...], "next_cursor": ...}` in JSON/YAML.

#### Scenario: Operator pages through webhook deliveries and buckets with --limit and --cursor
- **WHEN** an operator runs `snowy webhook deliveries alerts --limit 10 -o json` and follows `next_cursor` with `--cursor <token>`
- **THEN** the CLI fetches a single page of up to 10 records and emits `{"items": [...], "next_cursor": "..."}` rather than draining the entire collection

### Requirement: Control-Plane Metrics, OpenAPI, Profile Ergonomics, and Incremental Notifications
The CLI SHALL provide `snowy metrics` (`/snowy/metrics`) and `snowy openapi` (`/snowy/api/v1/openapi.json`) with profile/TLS/Bearer auth, `snowy profile get [name]` (defaulting to active profile), `snowy profile current`, `snowy profile env [--format aws|snowy]`, `SNOWY_PROFILES_FILE`/`SNOWY_QUIET`/`--profile ""` bypass, and incremental `snowy bucket notification add` / `remove <id>`.

#### Scenario: Operator exports profile credentials for external tools and inspects Prometheus metrics
- **WHEN** an operator runs `snowy profile get`, `snowy profile current`, `snowy profile env --format aws`, `snowy metrics`, and `snowy bucket notification add uploads --id on-put --target alerts --event s3:ObjectCreated:*`
- **THEN** `profile get`/`current` resolve the active profile cleanly, `profile env` outputs shell-safe `AWS_*` exports, `snowy metrics` authenticates via Bearer token and custom CA settings, and `bucket notification add` updates rule `on-put` without wiping existing rules

### Requirement: Non-Argv Secret Input Parity and Online Encryption Rotate Dry Run
Human password commands (`user create|update`, `init`, `login`) SHALL support `--password-stdin` and `--password-file` (plus TTY `promptSecret` on `user create --kind human` and `--setup-token-file` on `init`). Inline JSON flags (`--cors`, `--filter`, `--metadata`) SHALL accept `@<path>`/`@-`, `backup download` SHALL accept `-` (stdout), `bucket vector delete` SHALL accept `-f/--file`, and online `snowy encryption rotate` SHALL support `--dry-run`.

#### Scenario: Operator creates a human user without argv passwords and previews online key rotation
- **WHEN** an admin pipes a password into `snowy user create alice --kind human --password-stdin`, streams `snowy backup download <id> -`, and runs `snowy encryption rotate --dry-run -o json`
- **THEN** the password is never exposed in process arguments, backup bytes stream cleanly to stdout, and online `encryption rotate --dry-run` reports candidate counts with `dry_run: true` without mutating stored envelopes
