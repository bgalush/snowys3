# Spec Delta

## MODIFIED Requirements

### Requirement: Safe First-Boot Admin Bootstrap
`snowy serve --dev` SHALL auto-seed ephemeral dev admin credentials, whereas production on an empty `users` table MUST NEVER create silent defaults—supporting declarative bootstrap (`--bootstrap-admin-username`, `--bootstrap-admin-password` / `-file`, `>= 8` chars) and a single-use setup token validated in constant time before bcrypt, with per-IP `429` (`Retry-After`) rate limiting on `POST /snowy/api/v1/bootstrap`.

#### Scenario: First production boot without env vars requires one-time setup token
- **WHEN** `snowy serve` starts on an empty database without `--dev` and without `SNOWY_SERVER_BOOTSTRAP_ADMIN_*`
- **THEN** the server logs a single-use setup token that `snowy init` / `POST /snowy/api/v1/bootstrap` redeems once inside a serialized transaction to create the initial `human` `admin`, invalidating the setup token and returning an initial Bearer token

#### Scenario: Invalid setup token rejected before password hashing
- **WHEN** an unauthenticated caller sends `POST /snowy/api/v1/bootstrap` with an invalid `setup_token`
- **THEN** the server validates the setup token in constant time and rejects the request with `401 Unauthorized` before invoking bcrypt password hashing

#### Scenario: Repeated bootstrap attempts from one IP are rate-limited
- **WHEN** a client IP exceeds the per-minute attempt budget on `POST /snowy/api/v1/bootstrap`
- **THEN** subsequent requests from that IP fail with `429 Too Many Requests` carrying a `Retry-After` header without invoking setup-token redemption or bcrypt, while another IP remains unaffected

#### Scenario: Declarative bootstrap rejects passwords shorter than 8 characters
- **WHEN** `snowy serve` or startup declarative bootstrap is configured with a `bootstrap-admin-password` shorter than 8 characters
- **THEN** validation fails before creating the initial admin user

#### Scenario: Bootstrap rejected once initialized
- **WHEN** a client sends `POST /snowy/api/v1/bootstrap` after at least one user already exists
- **THEN** the server rejects the request with `409 Conflict`
