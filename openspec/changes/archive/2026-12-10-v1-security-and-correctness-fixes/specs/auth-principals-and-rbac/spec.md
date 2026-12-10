## MODIFIED Requirements

### Requirement: Safe First-Boot Admin Bootstrap
`snowy serve --dev` SHALL auto-seed ephemeral dev admin credentials printed to stderr, whereas production `snowy serve` on an empty `users` table MUST NEVER create silent defaults—supporting declarative bootstrap (`SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME` and `SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD`/`*_FILE`, enforcing an 8-char minimum) and a hashed single-use setup token validated in constant time before bcrypt.

#### Scenario: First production boot without env vars requires one-time setup token
- **WHEN** `snowy serve` starts on an empty database without `--dev` and without `SNOWY_SERVER_BOOTSTRAP_ADMIN_*`
- **THEN** the server logs a single-use setup token that `snowy init` / `POST /snowy/api/v1/bootstrap` redeems once inside a serialized transaction to create the initial `human` `admin`, invalidating the setup token and returning an initial Bearer token

#### Scenario: Invalid setup token rejected before password hashing
- **WHEN** an unauthenticated caller sends `POST /snowy/api/v1/bootstrap` with an invalid `setup_token`
- **THEN** the server validates the setup token in constant time and rejects the request with `401 Unauthorized` before invoking bcrypt password hashing

#### Scenario: Declarative bootstrap rejects passwords shorter than 8 characters
- **WHEN** `snowy serve` or startup declarative bootstrap is configured with a `bootstrap-admin-password` shorter than 8 characters
- **THEN** validation fails before creating the initial admin user

#### Scenario: Bootstrap rejected once initialized
- **WHEN** a client sends `POST /snowy/api/v1/bootstrap` after at least one user already exists
- **THEN** the server rejects the request with `409 Conflict`

### Requirement: Bearer Token Lifecycle and Constant-Time Login Throttling
Bearer tokens SHALL use `snowy_tok_<id>_<secret>` with debounced `last_used_at` updates. `POST /snowy/api/v1/login` MUST enforce constant-time checks (`401` across unknown/disabled/`service` accounts) with dual-key `429` throttling; `POST /snowy/api/v1/logout` revokes the presenting token; `POST`/`PATCH /snowy/api/v1/auth/tokens*` MUST authorize before validating input (`403` before `422`).

#### Scenario: Logout revokes only the presenting Bearer token
- **WHEN** a user holding two active Bearer tokens calls `POST /snowy/api/v1/logout` using token A
- **THEN** token A immediately fails authentication with `401 Unauthorized` while token B remains valid

#### Scenario: Unprivileged callers receive 403 before 422 on token mutations
- **WHEN** an `auditor` or a `member` targeting another user's token sends an invalid payload to `POST /snowy/api/v1/auth/tokens` or `PATCH /snowy/api/v1/auth/tokens/{token}`
- **THEN** the Control Plane rejects the request with `403 Forbidden` before returning any `422 Unprocessable Entity` validation error
