# Spec Delta: Auth Principals and RBAC

## ADDED Requirements

### Requirement: Ephemeral Human-Only Browser Sessions
The Control Plane SHALL support ephemeral in-memory browser sessions for enabled `human` principals using a session cookie scoped strictly to `Path=/snowy` (`HttpOnly`, `SameSite=Lax`, `Secure` on HTTPS). Sessions MUST reject `service` accounts, regenerate session IDs on sign-in, share constant-time dual-key login throttling, and invalidate immediately upon logout, principal disablement, password change, or server restart.

#### Scenario: Disabled or service principal cannot hold a browser session
- **WHEN** a `service` principal attempts browser sign-in, or an active `human` principal is disabled or has their password changed while holding a browser session cookie
- **THEN** the `service` login fails with `401 Unauthorized` without setting a session, and the disabled or password-changed user's next browser request invalidates the session and redirects to `/snowy/login`

#### Scenario: Session cookie is scoped strictly to /snowy
- **WHEN** an enabled `human` principal completes browser sign-in at `POST /snowy/login`
- **THEN** the response sets an `HttpOnly`, `SameSite=Lax` session cookie with `Path=/snowy` (and `Secure` over HTTPS) and regenerates the session identifier

### Requirement: Device-Code CLI Token Authorization
The system SHALL allow CLI clients to start bounded, TTL-expiring device login challenges (`device_code` + unambiguous 8-character `user_code`) and exchange an approved challenge once for a hashed `snowy_tok_<id>_<secret>` Bearer token. Approval MUST require an authenticated browser session, explicit CSRF-protected confirmation displaying the `user_code`, and immediate single-use removal of the minted token upon pickup or expiry.

#### Scenario: Returning browser user approves a CLI login in one click and picks up the token once
- **WHEN** a CLI starts a device challenge, an already-signed-in human user approves the matching `user_code` via CSRF-protected `POST /snowy/login/device`, and the CLI polls `POST /snowy/api/v1/auth/device/token` twice
- **THEN** the first poll returns `200 OK` with the user record, freshly minted `snowy_tok_*` Bearer token, and token metadata, and the second poll returns `410 Gone` because the single-use challenge was wiped on pickup

#### Scenario: Denied, expired, or colliding token-name device requests fail safely
- **WHEN** a user explicitly denies a device challenge, lets a challenge expire past its TTL, or approves a challenge whose requested `token_name` already exists for that user
- **THEN** denial causes the CLI poll to receive `403 Forbidden`, expiry returns `410 Gone`, and duplicate `token_name` returns `409 Conflict` without minting a duplicate token
