# Design: CLI Browser Login Flow

## Context

See [proposal.md](./proposal.md) for motivation and scope.

SnowyS3 serves a single-port HTTP surface via [internal/server/server.go](../../../internal/server/server.go): `/` handles raw streaming S3 traffic, website domains route exclusively to the Static Website handler (never exposing `/snowy*`), and `/snowy/*` routes into the embedded `*laravel.App` (with [routes/web.go](../../../routes/web.go) running Laravel Go's `web` middleware group and [routes/api.go](../../../routes/api.go) mounted at `/snowy/api/v1`).

Relevant existing constraints:
- `bootstrap/app.go` already configures `lcfg.Session.Driver = "memory"` (ephemeral in-RAM sessions, default `120m` idle lifetime).
- `models.User` has `ID`, `Username`, `Kind` (`human`|`service`), `Role`, `Password`, and `DisabledAt`, with no `remember_token` column.
- `actions/auth.go` already implements constant-time bcrypt verification, dual-key login rate limiting, password rehashing, and `snowy_tok_<id>_<secret>` token persistence.
- `internal/server/proxy.go` (`ProxyResolver.EffectiveBaseURL`) resolves external URLs in strict precedence: `--public-url` > unambiguous trusted `X-Forwarded-*` > request `Host` + TLS.
- `internal/cli/cmd_auth.go` saves Control-Plane tokens atomically to `$XDG_CONFIG_HOME/snowy/profiles.yaml` (`0700`/`0600`) via `saveSessionProfile`.
- SnowyS3 is headless in v1 (no SPA Admin UI) and single-node by design.

## Goals / Non-Goals

**Goals:**
- Provide a single device-polling browser login flow that works identically on local desktops (auto-opening the browser with a prefilled code) and over SSH/containers/remote shells (`--no-browser` or automatic SSH/headless fallback).
- Reuse an active ephemeral browser session so returning users skip password entry and authorize with one click (with a "Switch account" escape hatch).
- Short-circuit `snowy login` when the target profile already holds a valid token for the same server, with `--force` to unconditionally re-authenticate.
- Keep zero SQLite schema migrations, zero new `snowy serve` flags, zero frontend JS build tooling, and strict isolation between `/snowy` web cookies and `/` S3 requests.
- Maintain full audit logging (`best-effort` and `strict` quorum), OpenAPI 3.1 bidirectional parity, and deterministic race-clean testing.

**Non-Goals:**
- Browser Admin UI / SPA dashboard (deferred until the access model and features settle).
- Persistent/cross-restart browser sessions, "Remember me" cookies, or SQLite `sessions` table.
- Localhost loopback callback (`127.0.0.1:<port>`) OAuth listener.
- OIDC/SSO or WebAuthn/passkeys (this flow establishes the browser-auth seam that future OIDC/passkeys can plug into directly).
- Automatic minting or rotation of S3 SigV4 access keys during `snowy login` (scoped strictly to Control-Plane Bearer tokens).

## Decisions

### 1. Device-Polling Protocol Instead of Localhost Callback + PKCE

- **Choice:** RFC 8628-inspired device authorization flow (`POST /snowy/api/v1/auth/device` + `POST /snowy/api/v1/auth/device/token`) with server-rendered browser approval at `/snowy/login/device`.
- **Rationale:** Works uniformly across desktop laptops, SSH sessions, WSL, and containers without opening a local port in the CLI, without `redirect_uri` validation, and without hitting browser mixed-content or Local Network Access prompts when an `https://` server redirects to `http://127.0.0.1:<port>`. Because the CLI polls the server directly over HTTPS, the raw Bearer token never enters browser URLs, history, or loopback HTTP.
- **Alternative considered:** Localhost callback + PKCE (`127.0.0.1:0`). Rejected as primary transport because it still requires a device-code fallback for headless/SSH environments and faces increasing browser restrictions on `https` → loopback redirects.

### 2. Bounded In-Memory Challenge Store (`internal/deviceauth`)

- **Choice:** Store pending device challenges exclusively in RAM inside a mutex-guarded `deviceauth.Store` attached to `services.Services`, with:
  - Lookup keyed by `sha256(device_code)` (raw `device_code` is never stored).
  - Unambiguous 8-character uppercase `user_code` (`XXXX-XXXX` from 30-char alphabet `23456789ABCDEFGHJKMNPQRSTVWXYZ`, ~39.2 bits of entropy; normalized on lookup by uppercasing and stripping hyphens/whitespace).
  - Default TTL `5m` (`300s`), default poll interval `2s`, and hard capacity ceiling (`1024` active challenges after sweeping expired entries, returning `429 Too Many Requests` when full).
  - Atomic single-use token pickup: `Approve` attaches the minted `actions.LoginResult` in memory; the first `Poll` returns it and immediately deletes the entry; expired or uncollected entries are swept and cleared.
  - Injectable clock (`now func() time.Time`) and poll interval config so tests run deterministically with zero sleeps.
- **Rationale:** SnowyS3 is single-node; pending login challenges are transient (5m max) and do not warrant SQLite migrations or disk writes for abandoned login tabs.
- **Alternative considered:** SQLite table for pending device codes. Rejected because it adds schema churn, write-gate contention on unauthenticated `/start` calls, and lingering raw/encrypted token handling in SQLite backups.

### 3. Control-Plane Polling Status Codes (`202 Accepted` for Pending)

- **Choice:** `POST /snowy/api/v1/auth/device/token` returns:
  - `202 Accepted` (`{"status": "pending", "interval": 2}`) while awaiting browser approval.
  - `200 OK` (`{"user": ..., "token": "snowy_tok_...", "token_info": ...}`) once approved (single-use).
  - `403 Forbidden` (`{"status": "denied", "message": "..."}`) when explicitly denied in the browser (single-use).
  - `410 Gone` (`{"status": "expired", "message": "..."}`) when expired, already consumed, or unknown `device_code` (uniform response avoids existence oracles).
  - `429 Too Many Requests` (`Retry-After` header, `{"status": "slow_down", "interval": ...}`) when polled faster than allowed or exceeding per-IP limits.
- **Rationale:** Returning `202 Accepted` instead of RFC 8628's `400 Bad Request` during normal polling avoids inflating SnowyS3's Prometheus `4xx` HTTP error counters and triggering false-positive error alerts on every login.

### 4. Ephemeral Browser Sessions Isolated to `/snowy` via `go.laravel.com`

- **Choice:** Retain `lcfg.Session.Driver = "memory"` and Laravel Go's default `120m` idle `Session.Lifetime`. Configure cookie attributes explicitly in `bootstrap/app.go`:
  - `Cookie: "snowy_session"`, `Path: "/snowy"`, `HTTPOnly: true`, `SameSite: http.SameSiteLaxMode`, `Secure: config.SecureAuto`.
  - Append `auth.Session[models.User]{Username: "username"}` to `m.Web`.
  - Register a custom `models.Users` provider (`laravel.Users[models.User](models.Users{})`) whose `Find` and `FindForLogin` filter `disabled_at IS NULL AND kind = 'human'` and whose `UpdateRememberToken` is a no-op returning `nil`.
- **Rationale:**
  - `Path: "/snowy"` prevents browsers from ever sending the session cookie to `/` S3 paths on the same host.
  - Custom `models.Users` ensures disabled accounts immediately lose browser sessions on their next request, `service` principals can never hold browser sessions, and `auth.Logout(r)` safely invalidates the session without touching a non-existent `remember_token` column.
  - `auth.Session` automatically regenerates the session ID on `auth.Login(r, user, false)` (defeating session fixation) and hashes `User.Password` as a session fingerprint (automatically invalidating browser sessions if the user's password changes).

### 5. Minimal Server-Rendered HTML Pages Under `/snowy/login*`

- **Choice:** Render 3 lightweight Go `html/template` pages via `handlers/weblogin/` mounted in [routes/web.go](../../../routes/web.go):
  - `GET/POST /snowy/login` (named `"login"`): sign-in form with standard `autocomplete="username"` / `autocomplete="current-password"`, Laravel CSRF `_token`, safe relative `?next=` redirect (validated strictly to `/snowy` or `/snowy/...` without `//` or scheme/host), reusing extracted `actions.VerifyHumanCredentials` (same dual-key rate limits, constant-time bcrypt, and transparent rehash as `POST /snowy/api/v1/login`).
  - `POST /snowy/logout`: CSRF-protected sign-out clearing the browser session and redirecting to validated `next` (powers "Switch account").
  - `GET/POST /snowy/login/device`: redirects guests to `/snowy/login?next=...`; rate-limits code lookups per IP (`30/min`); shows manual code input if `?code=` is absent; displays the 1-click **Approve / Deny** screen showing the signed-in username/role, formatted `user_code`, `client_label`, and requested `token_name`/`expires_at`. On **Approve**, calls shared `actions.MintLoginToken` and marks the challenge approved; if `token_name` collides with an existing token for that user, renders a clear `409 Conflict` message without minting.
  - Apply strict security headers on all web auth responses: `Cache-Control: no-store`, `Pragma: no-cache`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`.
- **Verification URI origin:** Pass `EffectiveBaseURL` (from `ProxyResolver.EffectiveBaseURL` in `internal/server/server.go`, falling back to `r.Root()` in standalone `laraveltest`) into `services.Services` so `verification_uri` and `verification_uri_complete` strictly honor `--public-url` > trusted `X-Forwarded-*` > `Host`.

### 6. Audit Instrumentation Without Poll Noise

- **Choice:** Add `audit.AuthTypeSession = "session"` in [internal/audit/types.go](../../../internal/audit/types.go).
  - `POST /snowy/api/v1/auth/device` is audited through existing `middleware.Audit` as `ControlPlane.StartDeviceLogin` (`control`).
  - `POST /snowy/api/v1/auth/device/token` is exempted from blanket per-poll `middleware.Audit` so `202` pending polls do not flood audit logs; instead, the handler emits a single `ControlPlane.ExchangeDeviceToken` (`control`) outcome on terminal state transitions (`200` pickup with `actor.user_id` & `token_id`, `403` denied, `410` expired).
  - Web auth mutations (`POST /snowy/login`, `POST /snowy/logout`, `POST /snowy/login/device`) emit `control` audit events (`ControlPlane.WebLogin`, `ControlPlane.WebLogout`, `ControlPlane.ApproveDeviceLogin`, `ControlPlane.DenyDeviceLogin`) and enforce `--audit-mode=strict` pre-execution `intent` quorum checks (failing closed with `503 Service Unavailable` before creating a session or minting a token).

### 7. CLI Mode Selection, Short-Circuiting, and Non-TTY Guard

- **Choice:** Update `snowy login` in [internal/cli/cmd_auth.go](../../../internal/cli/cmd_auth.go) with `--force` and `--no-browser`:
  1. **Direct password mode:** If `--username` or `--password` is supplied, execute the existing `POST /snowy/api/v1/login` path unchanged.
  2. **Short-circuit check (browser mode):** When `!force && !noSave && tokenName == "" && expires == ""`, if `profiles.yaml` already contains a non-empty `token` for `profileName` whose saved `addr` matches the resolved `cfg.Addr`, probe `GET /snowy/api/v1/whoami` with that saved token.
     - `200 OK` → return immediately with exit `0` (table summary + stderr note to use `--force`; structured JSON/YAML `{"status":"already_logged_in","user":...,"profile":...,"addr":...}`; `-q` prints the saved token so `TOKEN=$(snowy login -q)` stays idempotent).
     - `401 Unauthorized` → proceed into browser device login.
     - Network/TLS/5xx errors → return the error immediately without opening a browser.
  3. **Non-TTY fail-fast:** Before starting a device session, if `!noBrowser && !isTerminalReader(cmd.InOrStdin())`, exit `2` with clear usage guidance pointing to `--username`/`--password` or `--no-browser`.
  4. **Browser launch & polling:** Start device session, write instructions and `user_code` to **stderr** (preserving pure **stdout** for `-o json`/`yaml`/`-q`), attempt OS browser open (`open` / `xdg-open` / `rundll32`) unless `--no-browser` or an SSH session (`SSH_CONNECTION`/`SSH_CLIENT`/`SSH_TTY`) is detected, fall back cleanly to manual URL instructions if launch fails, and poll with context cancellation until approved (`0`), denied (`3`), expired (`3`), or canceled.

## Risks / Trade-offs

- **[Login-CSRF / tricking an already-logged-in user into approving an attacker's CLI session]** → Require an explicit CSRF-protected `POST` click on the **Approve** button displaying the matching `user_code` and `client_label`, never auto-approving on `GET`.
- **[Memory exhaustion from unauthenticated `POST /snowy/api/v1/auth/device` floods]** → Enforce per-IP rate limiting (`20/min`), sweep expired entries lazily, and cap total active challenges at `1024` (returning `429` when full).
- **[Brute-forcing `user_code` against `/snowy/login/device`]** → Combine ~39.2 bits of uniform random entropy, a 5-minute TTL, and per-IP lookup rate limiting (`30/min`), plus requiring an authenticated browser session.
- **[Browser session cookie sent to S3 bucket paths on the same origin]** → Scope `snowy_session` strictly to `Path=/snowy` with `HttpOnly`, `SameSite=Lax`, and `SecureAuto`, and never read cookies on S3 routes.
- **[Open redirect via `?next=` on `/snowy/login` or `/snowy/logout`]** → Strictly allow only relative paths matching `/snowy` or `/snowy/...` without leading `//`, backslashes, or host/scheme components.
- **[Server restart drops active browser sessions and in-flight device codes]** → Accepted trade-off for single-node simplicity; affected users simply re-enter credentials in the browser or re-run `snowy login`.
- **[Browser cannot reach server using custom self-signed CA passed only to CLI via `--ca-cert`]** → Documented expectation: browser relies on OS/browser trust store while CLI uses `--ca-cert`; direct `--username`/`--password` remains available as an immediate fallback.

## Migration Plan

- No SQLite migrations, layout version bumps, or `snowy serve` configuration changes are required.
- Upgrading the binary enables `/snowy/login*` and `/snowy/api/v1/auth/device*` immediately; rolling back cleanly restores prior behavior with zero persisted state to unwind.
- Existing `snowy login --username ... --password ...` scripts and CI pipelines remain 100% compatible.
