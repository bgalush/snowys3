# Delta Specification: auth-s3-credentials

## MODIFIED Requirements

### Requirement: Fail-Closed Encrypted S3 Secret Storage
When `--master-key` is persistent, both `secret_access_key` and non-null `session_token` SHALL be encrypted at rest (`encv1:`) using distinct HKDF-SHA256 subkeys and row-bound AAD `(user_id, access_key_id)`; without a persistent key, new values use `plain:` and decoding `encv1:` MUST fail closed. Key rotation MUST upgrade legacy `plain:` (and legacy unprefixed `session_token`) rows to `encv1:`.

#### Scenario: Persistent secret key encrypts S3 secrets with encv1 and fails closed if missing
- **WHEN** the server runs with a persistent `--master-key` and stores an S3 credential (including any `session_token`), and is later restarted without `--master-key`
- **THEN** both `secret_access_key` and `session_token` use `encv1:` bound to distinct HKDF subkeys and `(user_id, access_key_id)` AAD, cross-field swapping fails authentication, and decoding either `encv1:` field without a persistent `--master-key` fails closed rather than attempting decryption with an ephemeral key

#### Scenario: Unkeyed or dev mode stores plain-prefixed S3 secrets
- **WHEN** the server runs in `--dev` mode or without a persistent `--master-key` and stores an S3 credential
- **THEN** `secret_access_key` (and any non-null `session_token`) uses the `plain:<value>` format prefix and remains readable by the SigV4 decoder

#### Scenario: Key rotation upgrades legacy plain S3 credentials and session tokens to encv1
- **WHEN** an operator adds a persistent `--master-key` to a database containing legacy `plain:` `secret_access_key` rows and `plain:` or bare unprefixed `session_token` rows and runs key rotation (`POST /snowy/api/v1/encryption/rotate` or `snowy encryption rotate --offline`)
- **THEN** all legacy `plain:` `secret_access_key` rows and `plain:`/bare `session_token` rows are upgraded in-place to `encv1:` under the current persistent key and remain valid for SigV4 authentication without `--previous-master-keys`
