## MODIFIED Requirements

### Requirement: User-Owned S3 Credentials with STS and Encryption Seams
Every S3 credential SHALL belong to a `users` principal (`user_id`), store its secret and any non-null `session_token` using `encv1:<payload>` (AES-256-GCM when `--secret-key` is persistent) or `plain:<value>` (`--dev`/unkeyed, failing closed if `encv1:` is decoded without a persistent key), support `expires_at` and `default_bucket_type`, and decode and verify `X-Amz-Security-Token` in constant time when `session_token` is set, rejecting it on long-term keys.

#### Scenario: Expired S3 credential rejected
- **WHEN** an S3 request authenticates via SigV4 or presigned URL using a credential whose `expires_at` is in the past
- **THEN** the system rejects the request with `403 AccessDenied` (`ExpiredToken` while row exists, `InvalidAccessKeyId` after reaping) and background cleanup reaps expired rows

#### Scenario: Temporary session credential verifies X-Amz-Security-Token
- **WHEN** a credential row has a non-null `session_token` (stored as `encv1:` when keyed or `plain:` when unkeyed) and an S3 client signs a header or presigned URL request
- **THEN** SigV4 verification decodes `session_token`, succeeds only when `X-Amz-Security-Token` matches in constant time, zeroes transient plaintext bytes, and fails closed if an `encv1:` token lacks a persistent key

### Requirement: Fail-Closed Encrypted S3 Secret Storage
When `--secret-key` is persistent, both `secret_access_key` and non-null `session_token` SHALL be encrypted at rest (`encv1:`) using distinct HKDF-SHA256 subkeys and row-bound AAD `(user_id, access_key_id)`; without a persistent key, new values use `plain:` and decoding `encv1:` MUST fail closed. Key rotation MUST upgrade legacy `plain:` secrets and session tokens to `encv1:`.

#### Scenario: Persistent secret key encrypts S3 secrets with encv1 and fails closed if missing
- **WHEN** the server runs with a persistent `--secret-key` and stores an S3 credential (including any `session_token`), and is later restarted without `--secret-key`
- **THEN** both `secret_access_key` and `session_token` use `encv1:` bound to distinct HKDF subkeys and `(user_id, access_key_id)` AAD, cross-field swapping fails authentication, and decoding either `encv1:` field without a persistent `--secret-key` fails closed rather than attempting decryption with an ephemeral key

#### Scenario: Unkeyed or dev mode stores plain-prefixed S3 secrets
- **WHEN** the server runs in `--dev` mode or without a persistent `--secret-key` and stores an S3 credential
- **THEN** `secret_access_key` (and any non-null `session_token`) uses the `plain:<value>` format prefix and remains readable by the SigV4 decoder

#### Scenario: Key rotation upgrades legacy plain S3 credentials and session tokens to encv1
- **WHEN** an operator adds a persistent `--secret-key` to a database containing legacy `plain:` `secret_access_key` and `session_token` rows and runs key rotation (`POST /snowy/api/v1/encryption/rotate` or `snowy rotate-key`)
- **THEN** all legacy `plain:` `secret_access_key` and `session_token` rows are upgraded in-place to `encv1:` under the current persistent key and remain valid for SigV4 authentication without `--previous-secret-keys`
