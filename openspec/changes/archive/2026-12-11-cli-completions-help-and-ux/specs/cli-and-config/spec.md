## MODIFIED Requirements

### Requirement: Dynamic Resource and Enum Flag Shell Completions
The CLI SHALL register single-page timeout-bounded `ValidArgsFunction` completions with `\t` descriptions for profiles, buckets, users, grant users, keys, tokens (`--user`-aware), webhooks, backups, vector indexes/keys, and S3 URIs (protocol-safe, `NoSpace` only on `/` prefixes). Enum and dynamic flags MUST prefix-filter valid values (`--audit-redact-pii`: `none|hmac|omit`), with dir/file/no-file directives and `bash|zsh|fish|powershell`.

#### Scenario: Shell completion suggests local profiles, remote resources, and enum flag values
- **WHEN** a shell invokes `snowy __complete` for `profile use`, `bucket get`, `bucket vector index get`, `--output`, `--profile`, `--type`, `--role`, `--probe`, `--metric`, or `s3 presign --method`
- **THEN** `snowy` returns matching local profiles, bounded single-page remote Control-Plane resource names with `\t` descriptions (when authenticated and reachable within the completion timeout), and prefix-filtered enum flag candidates with `ShellCompDirectiveNoFileComp`

#### Scenario: Shell completion emits exact valid enums, descriptions, and proper directives
- **WHEN** a shell invokes `snowy __complete` for `serve --audit-redact-pii ""`, `s3 cp --lock-mode gov`, `s3 cp s3://alpha/docs/hello.txt` vs `s3://alpha/docs/`, `token delete --user alice ""`, `bucket notification set bkt --event ""`, `serve --data-dir ""`, `bucket list ""`, and `completion powershell`
- **THEN** `--audit-redact-pii` emits exact values `none`, `hmac`, `omit` (never `mask`), `--lock-mode` prefix-filters to `GOVERNANCE`, S3 leaf keys omit `NoSpace` while `/` prefixes keep `NoSpace`, `token delete` queries `alice`'s tokens with descriptions, `--event` suggests all 14 `s3:*` patterns, `--data-dir` returns directory-only completion, `bucket list` returns `NoFileComp`, and `completion powershell` outputs a valid script

## ADDED Requirements

### Requirement: Grouped Help Organization, Ergonomic Aliases, and Flag Metadata
`snowy bucket` SHALL group subcommands and `snowy serve` SHALL group flags into logical sections in `--help`. Control-Plane `list` commands SHALL alias `ls`, `s3 ls` SHALL alias `list`, `s3 stat` SHALL alias `head`, and `bucket public-access-block` SHALL alias `pab`. Commands MUST keep `Short <= 60` chars, omit raw REST paths from `Long`, avoid 1-space help collisions, and use Cobra flag constraints keeping exit `2`.

#### Scenario: Help output is grouped, aligned, and aliases resolve identically
- **WHEN** a user runs `snowy bucket --help`, `snowy serve --help`, `snowy bucket ls`, `snowy s3 list`, `snowy s3 head s3://docs/a.txt`, and `snowy bucket pab get docs`
- **THEN** `bucket --help` and `serve --help` display grouped sections with clean padding and concise descriptions, and every alias dispatches identically to its primary command

### Requirement: Live TTY Progress and Actionable Error Context
Slow or bulk CLI operations (`bucket scan`, `s3 cp`/`mv`, `backup download`, `bucket vector put -f`, and `login` device wait) SHALL render progress strictly to `stderr` only on an interactive non-quiet `table` TTY. `snowy whoami` table output SHALL include active `PROFILE` and `ADDR`. Control-Plane HTTP `401` errors MUST include a re-authentication hint naming `snowy login` and target context, and unknown profile names MUST suggest the closest configured profile when available.

#### Scenario: Interactive progress stays off stdout and errors include actionable hints
- **WHEN** an interactive user runs `snowy bucket scan run <bucket>` or `snowy s3 cp -r ./dir s3://docs/` on a TTY versus piped or with `-q`/`-o json`, or triggers a Control-Plane HTTP `401` or `--profile prd` when `prod` exists
- **THEN** live progress renders only on `stderr` on interactive non-quiet table runs (zero bytes on non-TTY/`-q`/`-o json`), Control-Plane HTTP `401` errors direct the caller to `snowy login` with target context, and missing profile errors suggest `Did you mean "prod"?`
