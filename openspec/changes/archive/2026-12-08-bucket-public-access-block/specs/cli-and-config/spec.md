# Delta for cli-and-config

## MODIFIED Requirements

### Requirement: Positional Target Grammar and Resource CRUD Surface
Positional args MUST name the target resource (`<user>`, `<bucket>`, `<key>`), while flags supply attributes. Commands SHALL be: `serve`, `restore <snapshot>`, `rotate-key`, `audit` (`hash`), `init`, `login`, `logout`, `whoami`, `status` (with audit summary), `version` (`--version`/`-v`), `completion`, `encryption` (`rotate`), `user`, `bucket` (`create`, `delete`, `scan`, `grant*`, `versioning`, `lifecycle`, `lock`, `encryption`, `public-access-block`), `key`, `token`, `backup`, and `profile`.

#### Scenario: Bucket public-access-block CLI subcommands manage PAB flags via Control Plane
- **WHEN** an operator runs `snowy bucket public-access-block set <bucket> --all`, `snowy bucket public-access-block set <bucket> --block-public-policy=false --restrict-public-buckets=true`, `snowy bucket public-access-block get <bucket> -o json`, and `snowy bucket public-access-block delete <bucket> -y`
- **THEN** `set` and `get` manage the four flags across `table`/`json`/`yaml` via `/snowy/api/v1/buckets/{bucket}/public-access-block`, and `delete` requires confirmation or `-y` before removing the configuration

### Requirement: Auth Bootstrap and Secret Configuration Flags
`snowy serve` MUST wire 1:1 flags and `SNOWY_SERVER_*` variables for `--secret-key` (`*_FILE`), `--previous-secret-keys` (`*_FILE`, comma-separated old keys, redacted), `--bootstrap-admin-username` (unset), `--bootstrap-admin-password` (`*_FILE`, unset), `--allow-member-bucket-create` (`true`), and `--default-block-public-access` (`false`).

#### Scenario: Default block public access flag auto-protects newly created buckets
- **WHEN** `snowy serve` runs with `--default-block-public-access` or `SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS=true` and a client creates a new bucket via S3 `CreateBucket` or Control-Plane `POST /snowy/api/v1/buckets`
- **THEN** the newly created bucket automatically persists all four Public Access Block flags as `true` (and explicit CLI flags override `SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS`)
