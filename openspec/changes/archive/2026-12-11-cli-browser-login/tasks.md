# Tasks

## 1. Device Challenge Store and Shared Auth Primitives

- [x] 1.1 Create `internal/deviceauth/` implementing a mutex-guarded, bounded (`maxEntries = 1024`), TTL-swept (`5m` default, `2s` default poll interval) in-memory challenge store with SHA-256-hashed `device_code` keys, unambiguous 8-character `XXXX-XXXX` `user_code` normalization, poll-cadence enforcement, single-use token pickup, and injectable clock; verify with `go test -race ./internal/deviceauth/...` covering creation, normalization, expiry sweep, capacity limit, slow-down cadence, approval single-use wipe, denial, and concurrent access.
- [x] 1.2 Extract `actions.VerifyHumanCredentials` (reusing dual-key throttling, constant-time bcrypt, and optional password rehash without minting a token) and `actions.MintLoginToken` from `actions/auth.go`, and add `audit.AuthTypeSession = "session"` in `internal/audit/types.go`; verify existing auth tests stay green via `go test -race ./actions/... ./internal/audit/... ./tests/feature -run 'TestAuth|TestLogin|TestToken'`.

## 2. Ephemeral Browser Sessions and Minimal Web Auth Routes

- [x] 2.1 Add custom `models.Users` provider (`Find`/`FindForLogin` filtering `disabled_at IS NULL AND kind = 'human'`, no-op `UpdateRememberToken`), attach `auth.Session[models.User]{Username: "username"}` to `m.Web`, configure `snowy_session` cookie (`Path: "/snowy"`, `HTTPOnly: true`, `SameSite: http.SameSiteLaxMode`, `Secure: config.SecureAuto`) while keeping `memory` driver and default `120m` lifetime in `bootstrap/app.go` (and matching test harness wiring in `tests/tests.go`), and wire `DeviceAuth *deviceauth.Store` plus `EffectiveBaseURL` into `services.Services` and `internal/server/server.go`; verify with `go test -race ./bootstrap/... ./services/... ./internal/server/...`.
- [x] 2.2 Implement `handlers/weblogin/` and mount `GET/POST /snowy/login` (named `"login"`), `POST /snowy/logout`, and `GET/POST /snowy/login/device` in `routes/web.go` using embedded Go `html/template` pages, strict response security headers (`Cache-Control: no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, strict CSP), relative `/snowy` `next` sanitization, per-IP `user_code` lookup throttling, and `control` audit emission with `--audit-mode=strict` pre-execution `intent` checks.
- [x] 2.3 Add Control-Plane feature tests in `tests/feature/device_login_test.go` verifying browser sign-in/sign-out, `Path=/snowy` cookie attributes, immediate session invalidation on disablement or password change, `service` principal rejection, CSRF `419` rejection, open-redirect blocking, 1-click returning-user approval, duplicate `token_name` `409` handling, strict audit fail-closed `503` without secret leaks, and isolation from virtual-hosted S3 and Static Website hosts; verify with `go test -race ./tests/feature -run 'TestWebLogin|TestDeviceLogin'`.

## 3. Device Authorization Control-Plane API and OpenAPI Parity

- [x] 3.1 Implement `handlers/deviceauth/` (`Start` for `POST /snowy/api/v1/auth/device` and `Token` for `POST /snowy/api/v1/auth/device/token`), mount them in `routes/api.go`, update `middleware/audit.go` (auditing `ControlPlane.StartDeviceLogin`, exempting `202` pending polls from blanket middleware, and emitting `ControlPlane.ExchangeDeviceToken` only on terminal pickup/denial/expiry), and document both endpoints and schemas in `internal/openapi/openapi.json`; verify with `go test -race ./middleware/... ./internal/openapi/... ./tests/feature -run 'TestOpenAPI|TestDeviceLogin|TestAudit'`.
- [x] 3.2 Document the ephemeral browser login and device authorization endpoints, cookie isolation, and security model in `site/content/docs/authentication-and-rbac.md` and `site/content/docs/operations.md`; verify docs build cleanly via `mise run docs:build`.

## 4. Interactive `snowy login` CLI, Short-Circuiting, and Browser Launch

- [x] 4.1 Add cross-platform browser launch helper (`internal/cli/browser.go` with OS opener, SSH environment detection, and test injection hooks) and update `newLoginCmd` in `internal/cli/cmd_auth.go` to add `--force` and `--no-browser`, short-circuit on valid saved profile tokens for the matching `--addr` (skipped for `--force`, `--no-save`, `--token-name`, `--expires`, or explicit credentials), fail fast with exit code `2` on non-TTY without `--no-browser` or credentials, stream URL/code instructions only to stderr, poll with `Ctrl+C` cancellation and `429` backoff, and preserve `--username`/`--password` direct login.
- [x] 4.2 Add unit and end-to-end CLI tests (`internal/cli/device_login_test.go` and `tests/cli/testdata/script/device_login.txtar`) covering valid-token short-circuiting, `--force` re-authentication, `--no-browser` headless/non-TTY approval, bare non-TTY exit code `2`, SSH no-auto-launch fallback, browser approval/denial/expiry (exit code `3`), pure `-o json|yaml` and `-q` stdout, `--save-tls`/`--no-save` profile rules, and backwards-compatible `--username`/`--password` login; verify with `go test -race ./internal/cli/... ./tests/cli/...`.
- [x] 4.3 Update CLI login usage, flags (`--force`, `--no-browser`), and examples in `site/content/docs/cli-reference.md` and `README.md`; verify docs build cleanly via `mise run docs:build`.

## 5. End-to-End Verification

- [x] 5.1 Run full repository validation (`mise run check` and `mise run docs:build`) and confirm formatting, `go vet`, `golangci-lint` (including cognitive complexity), strict OpenSpec validation, full race test suite, binary build, and Hugo docs site all pass cleanly.

## Workflow follow-up

- After implementation and review are complete, archive `cli-browser-login` via `openspec-archive-change` to sync delta specs into `openspec/specs/`.
