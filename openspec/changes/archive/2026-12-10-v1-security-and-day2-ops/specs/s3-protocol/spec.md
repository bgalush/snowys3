# Spec Delta

## MODIFIED Requirements

### Requirement: Fail-Closed Production SSE Transport and KEK Guards
In production (non-`--dev`), `SSE-C` requests MUST arrive over HTTPS (`RequestScheme(r) == "https"`, i.e. `r.TLS != nil` or trusted `X-Forwarded-Proto: https`; `--public-url=https://...` MUST NOT bypass this check), rejecting plaintext HTTP with `400 InvalidRequest`, and `SSE-S3` MUST require a persistent `--master-key`. In `--dev`, HTTP `SSE-C` is allowed with an ephemeral KEK.

#### Scenario: Plaintext HTTP SSE-C rejected in production and permitted in dev mode
- **WHEN** a client sends an `SSE-C` request over plaintext HTTP without TLS or a trusted `X-Forwarded-Proto: https` header to a production server (including when `--public-url=https://...` is configured) versus a `--dev` server
- **THEN** the production server rejects the request with `400 InvalidRequest` (`"Requests specifying Server Side Encryption with Customer provided keys must be made over a secure connection."`), while `--dev` processes the request normally

#### Scenario: Trusted proxy X-Forwarded-Proto https satisfies production SSE-C guard
- **WHEN** a production server receives an `SSE-C` request with `X-Forwarded-Proto: https` from a peer inside `--trusted-proxies` versus from an untrusted peer
- **THEN** the request from `--trusted-proxies` passes the transport guard, whereas the untrusted peer's `X-Forwarded-Proto` header is ignored and rejected with `400 InvalidRequest`

#### Scenario: Production SSE-S3 fails closed without persistent secret key while dev uses ephemeral KEK
- **WHEN** a client calls `PutBucketEncryption` or uploads an `SSE-S3` object against a production server started without `--master-key` versus a `--dev` server
- **THEN** the production server fails closed (`400 InvalidRequest` or `500 InternalError`) without writing unencrypted data, whereas `--dev` encrypts and decrypts cleanly using its boot-time ephemeral KEK
