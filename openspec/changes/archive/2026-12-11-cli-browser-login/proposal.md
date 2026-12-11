# Proposal: CLI Browser Login Flow

## Why

Today `snowy login` only authenticates by prompting for or passing a username and password in the terminal (`POST /snowy/api/v1/login`). That prevents password-manager autofill, adds friction whenever operators re-authenticate or manage multiple profiles, and couples CLI authentication directly to password prompts before future OIDC/SSO or passkey support arrives. Adding a minimal, server-rendered device-polling browser login flow dramatically improves CLI ergonomics without prematurely committing to a full browser Admin UI.

## What Changes

- **Device-polling browser login protocol:** Add two Control-Plane API endpoints (`POST /snowy/api/v1/auth/device` and `POST /snowy/api/v1/auth/device/token`) backed by a bounded, TTL-swept in-memory pending-challenge store (no SQLite schema migration) so the CLI can initiate a login session, open the browser with a prefilled 8-character `user_code`, and poll until approved, denied, or expired.
- **Minimal server-rendered web login & approval pages:** Add lightweight, CSRF-protected HTML routes under `/snowy/login`, `/snowy/logout`, and `/snowy/login/device` with strict security headers and no frontend SPA or JS build pipeline. Browser sessions stay ephemeral in memory (using Laravel Go's default `memory` session driver and `120m` idle lifetime) with cookies strictly scoped to `Path=/snowy`. Returning users with an active browser session skip the password form and go straight to a 1-click Approve/Deny screen (with a "Switch account" option).
- **Interactive-first `snowy login` UX:**
  - Bare `snowy login` (no `--username` / `--password` flags) defaults to the automatic browser device flow: first short-circuiting if the target profile already holds a valid token for the same `--addr` (unless `--force`, `--no-save`, `--token-name`, or `--expires` is passed), then starting the device flow and launching the system browser.
  - Add `--force` (always re-authenticate and mint a fresh token even when the profile token is valid) and `--no-browser` (print the verification URL and code without launching a local browser—ideal for SSH, containers, and remote shells).
  - Running bare `snowy login` in a non-TTY environment without `--no-browser` or `--username`/`--password` fails fast with exit code `2` instead of hanging while polling.
  - Explicit `--username` / `--password` invocations preserve direct `POST /snowy/api/v1/login` behavior with 100% backwards compatibility for CI scripts and existing workflows.
- **Audit, rate limiting, and OpenAPI parity:** Reuse constant-time bcrypt and dual-key login throttling for browser sign-in, rate-limit device start/poll/lookup endpoints, emit `control` audit events (honoring `--audit-mode=strict`), and document the new API endpoints in `/snowy/api/v1/openapi.json`.

## Capabilities

### New Capabilities

<!-- None: extends existing auth, control-plane, and CLI specifications. -->

### Modified Capabilities

- `auth-principals-and-rbac`: Add requirements for ephemeral human-only browser sessions (invalidated immediately on disablement or password change, isolated to `Path=/snowy`) and single-use device-code CLI token authorization.
- `control-plane-and-observability`: Add requirements for minimal server-rendered `/snowy/login`, `/snowy/logout`, and `/snowy/login/device` HTML pages with strict security headers, plus OpenAPI-documented `POST /snowy/api/v1/auth/device` and `POST /snowy/api/v1/auth/device/token` endpoints, reverse-proxy verification URL resolution, and control-plane audit integration.
- `cli-and-config`: Update `snowy login` requirements to default interactive no-flag invocations to the browser device-polling flow, add `--force` and `--no-browser`, short-circuit on valid saved profile tokens, and fail fast with exit code `2` in non-TTY mode when neither `--no-browser` nor direct credentials are provided.

## Impact

- **Backend (`bootstrap/`, `models/`, `services/`, `actions/`, `routes/`, `handlers/`, `middleware/`, `internal/audit/`, `internal/openapi/`):** New `internal/deviceauth/` in-memory challenge store, custom `models.Users` session provider, `auth.Session[models.User]` web middleware, minimal web auth handlers + Go `html/template` views, API device handlers, audit middleware classification, and OpenAPI 3.1 schema updates. Zero SQLite schema changes and zero new `snowy serve` flags.
- **CLI (`internal/cli/`):** Updates to `snowy login` (`cmd_auth.go`), cross-platform browser opener with test injection hook, device polling loop with cancellation and stderr progress output, and short-circuit `/whoami` pre-check.
- **Tests & Docs (`tests/feature/`, `tests/cli/`, `internal/cli/`, `site/content/docs/`):** Unit tests for the device store, feature tests for browser sessions/CSRF/rate-limiting/strict-audit/OpenAPI parity, CLI unit and `testscript` tests covering short-circuiting, `--force`, `--no-browser`, non-TTY fail-fast, and full device approval/denial/expiry flows, plus CLI/auth documentation updates.
