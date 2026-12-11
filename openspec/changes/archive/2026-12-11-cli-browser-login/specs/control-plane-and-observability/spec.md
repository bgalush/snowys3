# Spec Delta: Control Plane and Observability

## ADDED Requirements

### Requirement: Minimal Browser Login and Device Approval Web Routes
The Control Plane SHALL serve minimal, server-rendered, CSRF-protected HTML routes at `/snowy/login`, `/snowy/logout`, and `/snowy/login/device` (never exposed on virtual-hosted S3 or Static Website hosts) with `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and a strict Content-Security-Policy. Redirect `next` parameters MUST be restricted strictly to relative `/snowy` paths.

#### Scenario: Browser auth routes enforce security headers, CSRF, and safe relative redirects
- **WHEN** a browser requests `GET /snowy/login?next=https://evil.example`, submits `POST /snowy/login` or `POST /snowy/login/device` without a valid CSRF token, or signs in and clicks "Switch account" via `POST /snowy/logout`
- **THEN** responses carry `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and strict CSP headers, unsafe external `next` URLs fall back to `/snowy`, invalid CSRF posts fail with `419`, and `POST /snowy/logout` clears the browser session

#### Scenario: Static Website and virtual-hosted S3 hosts never expose browser login routes
- **WHEN** an HTTP client requests `GET /snowy/login` or `GET /snowy/login/device` against a configured `--website-domain`, `--website-custom-domains` host, or virtual-hosted `<bucket>.<s3-domain>` host
- **THEN** the request routes to the Website or S3 handler and never serves the Control-Plane login or device approval pages

### Requirement: Device Login Control-Plane Endpoints and Strict Audit
`/snowy/api/v1/*` SHALL expose OpenAPI 3.1 endpoints `POST /snowy/api/v1/auth/device` (rate-limited, bounded sessions, resolving `verification_uri` via `--public-url` > trusted `X-Forwarded-*` > `Host`) and `POST /snowy/api/v1/auth/device/token` (`202` pending, `200` pickup, `403` denied, `410` expired/unknown, `429` slow-down). Start, terminal exchange, and browser auth mutations MUST emit `control` audit events honoring `--audit-mode=strict` while omitting `202` pending polls.

#### Scenario: Device API resolves verification URI safely and enforces polling status semantics
- **WHEN** a client calls `POST /snowy/api/v1/auth/device` behind a trusted proxy or `--public-url`, polls `POST /snowy/api/v1/auth/device/token` before approval, polls faster than the cadence, and polls with an unknown code
- **THEN** `/auth/device` returns `201 Created` with `verification_uri` derived from `--public-url` or trusted proxy headers (never spoofed untrusted headers), pending polls return `202 Accepted` without emitting audit spam, too-fast polls return `429 Too Many Requests` with `Retry-After`, unknown/expired codes return `410 Gone`, and both endpoints match `/snowy/api/v1/openapi.json`

#### Scenario: Strict audit mode fails closed on browser login and device approval without leaking secrets
- **WHEN** `--audit-mode=strict` is active with all audit sinks healthy versus all sinks failing while a user completes `POST /snowy/login`, `POST /snowy/login/device` approval, and `POST /snowy/api/v1/auth/device/token` pickup
- **THEN** healthy sinks record `control` audit events (`actor.auth_type="session"` for browser actions, `resource_type="token"` on approval/pickup) without logging raw passwords, `device_code`, or Bearer tokens, and failing sinks abort mutations pre-execution with `503 Service Unavailable`
