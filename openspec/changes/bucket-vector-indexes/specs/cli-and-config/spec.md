# Spec Delta: CLI and Config

## MODIFIED Requirements

### Requirement: Core Server Directory and Auth Configuration Catalog
`snowy serve` MUST wire 1:1 `--<flag>` and `SNOWY_SERVER_<FLAG>` controls for `--listen` (`127.0.0.1:9000`), `--dev` (`false`), `--data-dir` (`./data`), `--db-dir`, `--cas-dir`, `--buckets-dir`, `--backup-dir`, `--vectors-dir` (`<data-dir>/vectors`), `--default-bucket-type` (`cas`, or `memory` under `--dev`), `--worker-concurrency` (`4`), and `--watch` (`*` or comma-separated `filetree` bucket names, unset by default).

#### Scenario: Server honors SNOWY_SERVER_DEV and split-volume environment overrides
- **WHEN** `SNOWY_SERVER_DEV=true`, `SNOWY_SERVER_DB_DIR=/nvme/db`, and `SNOWY_SERVER_VECTORS_DIR=/nvme/vectors` are set without CLI flags
- **THEN** `snowy serve` starts in dev mode while placing SQLite inside `/nvme/db` and persistent vector storage inside `/nvme/vectors`

### Requirement: Offline Restore Flag Surface and Client Output Schemas
`snowy restore <snapshot-file>` MUST accept `--data-dir`, split-dir `--*-dir` (including `--vectors-dir`), `-y`, `--log-*`, `--audit-*`, `-o`, and `-q`. `snowy encryption rotate --offline` MUST accept `--data-dir`, `--db-dir`, `--master-key{,-file}`, `--previous-master-keys{,-file}`, `--dry-run`, `--log-*`, `--audit-*`, `-o`, and `-q`. When audit targets `stdout`, summaries MUST NOT mix into `stdout`. `profiles.yaml` (`0700`/`0600`) MUST store profiles and `-o json|yaml` MUST emit `snake_case`.

#### Scenario: Profile creation writes restricted permissions and snake_case JSON
- **WHEN** `snowy login` stores a profile and `snowy bucket list -o json` runs against an empty server
- **THEN** `profiles.yaml` is created with `0600` permissions inside a `0700` directory and `snowy bucket list -o json` prints `[]` to stdout

#### Scenario: snowy restore keeps stdout pure JSONL when audit targets stdout
- **WHEN** an operator runs `snowy restore <snapshot> -y --audit-level=mutations` without `--audit-log-path` (audit JSONL targeting `stdout`, in `text` vs `json` log format) versus with `--audit-log-path <file>`
- **THEN** when audit JSONL targets `stdout`, `stdout` contains only valid audit JSONL records, while `stderr` receives the human-readable summary in `--log-format=text` mode and structured JSON `slog` records only in `--log-format=json` mode (keeping `stderr` pure JSON); when audit writes exclusively to a file (or is `off`), the summary (in `table`, `json`, or `yaml`) is written to `stdout`

#### Scenario: Offline snowy rotate-key requires persistent keys, pre-flight checks, and exclusive DB lock
- **WHEN** an operator invokes `snowy encryption rotate --offline` without `--master-key`/`--master-key-file`, without `--previous-master-keys`/`--previous-master-keys-file`, with `--master-key` matching a previous key, or against a symlink SQLite file/sidecar, versus with valid distinct keys and optional `--log-*`/`--audit-*` flags
- **THEN** invalid invocations fail validation in pre-flight without modifying SQLite, whereas valid invocations support `--dry-run` (executing SQLite in `query_only` mode with no row updates or file-mode changes), re-wrap decryptable envelopes onto `--master-key`, emit structured `slog` logs and `system_mutation` audit events when enabled, warn rather than failing on post-commit permission/close errors after a committed rotation, and print a deterministic rotation summary (including partial progress, exact failure totals, and up to 100 failed row IDs per category on stderr if any row cannot be decrypted)

### Requirement: Dynamic Resource and Enum Flag Shell Completions
The CLI SHALL register timeout-bounded `ValidArgsFunction` completions for profiles, buckets, users, keys, tokens, webhooks, backups, and bucket vector indexes (failing silently without hanging the shell) and `RegisterFlagCompletionFunc` for all enum and profile flags (`-o/--output`, `--profile`, `--type`, `--default-bucket-type`, `--access`, `--kind`, `--role`, `--method`, `--log-*`, `--audit-*`, `--permissions`, `--probe`, `--metric`, and lock/SSE/checksum flags).

#### Scenario: Shell completion suggests local profiles, remote resources, and enum flag values
- **WHEN** a shell invokes `snowy __complete` for `profile use`, `bucket get`, `bucket vectors index get`, `--output`, `--profile`, `--type`, `--role`, `--probe`, `--metric`, or `s3 presign --method`
- **THEN** `snowy` returns matching local profiles, remote Control-Plane resource names (when authenticated and reachable within the completion timeout), and valid enum flag candidates with `ShellCompDirectiveNoFileComp`

## ADDED Requirements

### Requirement: Bucket Vector Index and Query CLI Subcommands
The CLI MUST provide `snowy bucket vectors` (Control-Plane Bearer auth) with `index create|list|get|delete` (`rm` alias, `-y` confirmation) and data commands `put` (`-f` JSON/JSONL or `-`), `get`, `list`, `delete` (`rm`), and `query` (`--vector`, `--top-k`, `--max-distance`, `--filter`) targeting `<bucket>` with `--index` defaulting to `default`, supporting `-o` (`table|json|yaml`), `-q`, and structured exit codes.

#### Scenario: Operator manages vector indexes and queries vectors via snowy bucket vectors
- **WHEN** an operator runs `snowy bucket vectors index create docs --dimension 768 --metric cosine`, `snowy bucket vectors index list docs`, `snowy bucket vectors put docs -f vectors.jsonl`, `snowy bucket vectors query docs --vector '[...]' --top-k 5 --max-distance 0.5 --filter '{"category":"tax"}' -o json`, `snowy bucket vectors delete docs --key doc-1#0`, and `snowy bucket vectors index delete docs -y`
- **THEN** each command targets `/snowy/api/v1/buckets/docs/vectors/indexes/default*`, prints deterministic `table`, `json`, or `yaml` output (`-q` printing bare names/keys on lists), requires `-y` on non-TTY index deletion, and maps API errors to SnowyS3's structured exit codes
