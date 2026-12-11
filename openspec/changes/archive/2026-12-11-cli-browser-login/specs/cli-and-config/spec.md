# Spec Delta: CLI and Config

## ADDED Requirements

### Requirement: Interactive Browser Device Login and Profile Short-Circuiting
`snowy login` without `--username`/`--password` SHALL default to browser device polling, short-circuiting via `/whoami` when the target profile already holds a valid token for the same `--addr` unless `--force`, `--no-save`, `--token-name`, or `--expires` is set. It MUST support `--force` and `--no-browser`, fail with exit `2` on non-TTY without `--no-browser` or credentials, write interactive prompts only to stderr, and preserve direct password login.

#### Scenario: Already-valid profile token short-circuits unless --force is passed
- **WHEN** a profile already stores a valid Bearer token for the resolved `--addr` and the user runs `snowy login` without `--force` versus `snowy login --force --no-browser`
- **THEN** `snowy login` verifies `/whoami`, exits `0` immediately reporting the active principal without starting a device session (emitting pure JSON/YAML under `-o json|yaml` and the active token under `-q`), whereas `--force` bypasses the short-circuit and mints a fresh token

#### Scenario: Browser device flow saves profile cleanly and keeps stdout pure
- **WHEN** a user runs `snowy login --addr https://s3.example` (interactive TTY) or `snowy login --addr https://s3.example --no-browser -o json` (including non-TTY or SSH sessions) and approves the displayed `user_code` in the browser
- **THEN** `snowy` writes the verification URL and `user_code` strictly to stderr, launches the browser only when interactive without `--no-browser` or SSH, saves the minted token atomically into `profiles.yaml` (`0600`, respecting `--save-tls`/`--no-save`), and emits only the formatted session output on stdout

#### Scenario: Non-TTY bare snowy login fails fast while explicit credentials keep direct login
- **WHEN** a non-interactive script runs bare `snowy login --addr https://s3.example` (with no valid saved token and no `--no-browser`) versus `snowy login --addr https://s3.example --username admin --password secret`
- **THEN** bare non-TTY `snowy login` exits immediately with exit code `2` guiding the caller to `--username`/`--password` or `--no-browser` without polling, while explicit `--username`/`--password` authenticates directly via `POST /snowy/api/v1/login`

#### Scenario: Denied or expired browser approval exits with auth error code 3
- **WHEN** a user denies a pending device login request in the browser or lets it expire before approving
- **THEN** `snowy login` stops polling immediately, leaves `profiles.yaml` unchanged, reports the denial or expiry on stderr (or JSON error envelope under `-o json`), and exits with code `3`
