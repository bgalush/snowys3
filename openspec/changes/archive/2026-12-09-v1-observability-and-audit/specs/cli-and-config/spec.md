## MODIFIED Requirements

### Requirement: Offline Restore Flag Surface and Client Output Schemas
`snowy restore <snapshot-file>` and `snowy rotate-key` MUST accept `--data-dir`, split-dir `--*-dir`, `--log-*`, and `--audit-*` flags (`-y` on `restore`; `--secret-key`/`--previous-secret-keys` + `*_FILE` on `rotate-key`). When audit JSONL targets `stdout`, `snowy restore` MUST write its summary to `stderr`. `$XDG_CONFIG_HOME/snowy/profiles.yaml` (`0700`/`0600`) MUST store profiles, and `-o json|yaml` MUST emit deterministic `snake_case`.

#### Scenario: Profile creation writes restricted permissions and snake_case JSON
- **WHEN** `snowy login` stores a profile and `snowy bucket list -o json` runs against an empty server
- **THEN** `profiles.yaml` is created with `0600` permissions inside a `0700` directory and `snowy bucket list -o json` prints `[]` to stdout

#### Scenario: snowy restore keeps stdout pure JSONL when audit targets stdout
- **WHEN** an operator runs `snowy restore <snapshot> -y --audit-level=mutations` without `--audit-log-path` (audit JSONL targeting `stdout`) versus with `--audit-log-path <file>`
- **THEN** when audit JSONL targets `stdout`, `stdout` contains only valid audit JSONL records and the human-readable restore summary is written to `stderr`; when audit writes exclusively to a file (or is `off`), the human summary is written to `stdout`

#### Scenario: Offline snowy rotate-key requires persistent keys, pre-flight checks, and exclusive DB lock
- **WHEN** an operator invokes `snowy rotate-key` without `--secret-key`, without `--previous-secret-keys`, with `--secret-key` matching a previous key, or against a symlink SQLite file/sidecar, versus with valid distinct keys and optional `--log-*`/`--audit-*` flags
- **THEN** invalid invocations fail validation in pre-flight without modifying SQLite, whereas valid invocations support `--dry-run` (executing SQLite in `query_only` mode with no row updates or file-mode changes), re-wrap decryptable envelopes onto `--secret-key`, emit structured `slog` logs and `system_mutation` audit events when enabled, warn rather than failing on post-commit permission/close errors after a committed rotation, and print a deterministic rotation summary (including partial progress, exact failure totals, and up to 100 failed row IDs per category on stderr if any row cannot be decrypted)

### Requirement: Server Diagnostic Logging and Audit Configuration Knobs
`snowy serve` MUST wire 1:1 flags and `SNOWY_SERVER_*` variables for `--log-{level,format}`, `--access-log`, `--otel-{endpoint,service-name,sample-ratio,headers}` (`*_FILE`), `--audit-{level,mode,log-path,stdout,log-max-*,log-compress,redact-pii,webhook-*}`, and `--webhook-{allowed-cidrs,allow-http,timeout}` (`SIGHUP` reopen; `--dev` auto-allows HTTP/loopback; JSON mode suppresses stderr banners).

#### Scenario: Logging and audit environment variables map 1:1 with CLI flag precedence
- **WHEN** `SNOWY_SERVER_LOG_LEVEL=debug`, `SNOWY_SERVER_ACCESS_LOG=true`, `SNOWY_SERVER_OTEL_ENDPOINT=http://127.0.0.1:4318`, `SNOWY_SERVER_OTEL_SERVICE_NAME=snowy-prod`, `SNOWY_SERVER_OTEL_SAMPLE_RATIO=0.25`, `SNOWY_SERVER_AUDIT_LEVEL=all`, `SNOWY_SERVER_AUDIT_MODE=strict`, and `SNOWY_SERVER_AUDIT_LOG_PATH=/var/log/snowy/audit.jsonl` are set and `--audit-stdout=true` is passed as a CLI flag
- **THEN** `snowy serve` resolves all logging, OTel, access-log, and audit settings cleanly with CLI flags overriding environment variables and environment variables overriding defaults

#### Scenario: SIGHUP triggers audit file sink reopen without interrupting serving
- **WHEN** an operator rotates the file at `--audit-log-path` externally and sends `SIGHUP` to the running `snowy serve` process
- **THEN** `snowy serve` reopens the audit log file cleanly and continues serving HTTP/S3 traffic without dropping listeners

#### Scenario: Invalid logging/audit options or unkeyed hmac mode fail startup
- **WHEN** `snowy serve` receives an invalid enum/size/duration value, invalid `--otel-endpoint` URL, out-of-range `--otel-sample-ratio` (`< 0` or `> 1`), malformed `--otel-headers`, or `--audit-redact-pii=hmac` without a persistent `--secret-key`
- **THEN** startup fails fast with a non-zero exit code before binding the listener

#### Scenario: Audit webhook and outbound webhook policy flags resolve secrets from files and fail fast on unsafe URLs
- **WHEN** `snowy serve` runs with `--audit-webhook-url` plus `--audit-webhook-secret-file` / `--audit-webhook-token-file` (or `SNOWY_SERVER_AUDIT_WEBHOOK_*_FILE`), versus an `http://` URL in production without `--webhook-allow-http`, invalid `--webhook-allowed-cidrs`, or a missing secret/token file
- **THEN** valid configurations trim and load mounted secrets cleanly (and `--dev` auto-allows `http://` and loopback `127.0.0.0/8,::1/128`), while invalid CIDRs, unsafe URLs, or unreadable secret files fail startup before binding the listener
