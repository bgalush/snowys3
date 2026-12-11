# AGENTS.md — SnowyS3

SnowyS3 is a single-node, S3-compatible object storage server and Vault-style CLI distributed as a single static binary (`snowy`, `CGO_ENABLED=0`) backed by pure-Go SQLite.

## Commands (`mise`)

`mise` manages both toolchain versions and all developer tasks (`mise tasks` lists all tasks; do not add `justfile`s or `Makefile`s):

- `mise run check` — Run formatting check, `go vet`, `golangci-lint`, strict OpenSpec validation, race tests, and binary build
- `mise run lint` — Run `golangci-lint run`
- `mise run hooks:install` — Install Lefthook pre-commit Git hooks (`lefthook.yml`)
- `mise run test` — Run all unit, property, feature, integration, and CLI tests (`go test -race ./...`)
- `mise run build` — Build static binary into `target/snowy`
- `mise run dev` — Run `snowy serve --dev` in ephemeral mode
- `mise run fmt` — Format Go source files
- `mise run spec:validate` — Run `openspec validate --all --strict`
- `mise run docs:build` — Build Hugo documentation site (`site/`)

## Repository Map

- `openspec/` — **Source of truth for system behavior** (`openspec/specs/` holds canonical specifications; `openspec/changes/` tracks proposed deltas).
- `devlog/` — Architectural rationale (`devlog/adr/`), durable research spikes (`devlog/dig/`), and ephemeral scratch nits (`devlog/gap/`); links are strictly one-way (`devlog/` -> `openspec/`).
- `cmd/snowy/`, `internal/cli/` — Thin `main()` wrapper and testable Cobra CLI command tree (`serve`, `restore`, `completion`, Control-Plane resource commands, and `s3` commands).
- `internal/server/` — Single-port raw `http.Handler` boundary (`/snowy*` Control Plane & probes; `/` uncleaned raw streaming S3 data plane and virtual-hosted routing).
- `bootstrap/`, `routes/`, `handlers/`, `models/`, `jobs/`, `workflows/`, `commands/`, `services/`, `database/` — Laravel for Go (`go.laravel.com`) Control Plane.
- `tests/` — Control-Plane (`tests/feature/`), S3 integration (`tests/integration/`), and CLI (`tests/cli/`) test suites.

## Skills

Load the relevant skill under `.agents/skills/` before starting work:

- `openspec` (`openspec-explore`, `openspec-propose`, `openspec-apply-change`, `openspec-sync-specs`, `openspec-archive-change`) — Spec-driven workflow for planning, implementing, and syncing `openspec/specs/`.
- `devlog-openspec` — Recording lasting architectural decisions (`ADR`), durable research spikes (`DIG`), and lightweight out-of-scope nits (`GAP`) alongside OpenSpec and GitHub Issues.
- `snowy-laravel-embedding` — **Required** when touching `cmd/snowy/`, `internal/cli/`, `bootstrap/`, `internal/server/`, `tests/tests.go`, workers, or concurrent DB updates (`go.laravel.com` embedding rules & gotchas).
- `writing-laravel-go-apps` — Locating version-matched `go.laravel.com` docs (`.agents/skills/writing-laravel-go-apps/scripts/docs-path.sh`; **never guess APIs from Laravel PHP**), handler structure, and Go style.
- `database-and-models`, `validation-and-input`, `auth-and-authorization`, `queues-and-workflows`, `testing-laravel-go-apps`, `upgrading-laravel-go` — Subsystem guides for Laravel for Go.

## Workflow Guardrails

- Consult the relevant spec in `openspec/specs/` before changing behavior, and sync spec updates in the same PR (Conventional Commit PR titles; `release-please` owns `CHANGELOG.md` and release tags).
- Never smoke-test `snowy` CLI profile/login commands against the real home directory—always isolate `HOME` and `XDG_CONFIG_HOME` to a temp directory.
- Keep `README.md` and `site/content/docs/` concise and readable: write prose in plain English (reserve backticks for literal commands, flags, env vars, paths, and endpoints), avoid parenthetical flag dumps or internal Go symbol names in user guides, and put exhaustive flag/API catalogs in `site/content/docs/reference/`.
