# GitHub Copilot Review Instructions — SnowyS3

SnowyS3 is a single-node, S3-compatible object storage server and Vault-style CLI compiled as a single static Go 1.27 binary (`CGO_ENABLED=0`) backed by pure-Go SQLite (`modernc.org/sqlite`).

When reviewing pull requests:
- **Check alignment with `openspec/specs/`:** Canonical behavioral requirements live under `openspec/specs/*/spec.md`. Flag behavioral changes that contradict a spec or omit updating the matching spec.
- **Enforce `devlog/` and `openspec/` boundaries:** Follow `.agents/skills/devlog-openspec/SKILL.md`. Links are strictly one-way (`devlog/` -> `openspec/`, never `openspec/` -> `devlog/` and never into `devlog/gap/`), records use `YYYY-MM-DD-title.md` naming, and handled `devlog/gap/` files must be deleted rather than given status fields.
- **Respect Laravel for Go (`go.laravel.com`) idioms:** Control-plane code uses `go.laravel.com` (Go 1.27), NOT Laravel PHP or other Go routers. Review `.agents/skills/snowy-laravel-embedding/SKILL.md` before flagging `bootstrap/app.go` or `internal/server/server.go` patterns (such as `Env: config.NewEnv(nil)` or `middleware.TrustHosts` overrides).
- **Enforce security invariants:** S3 object keys and headers are untrusted input (prevent path traversal and symlink escapes; never log secrets or `Authorization` headers; use constant-time secret comparisons).
- **Maintain static, Node-free builds:** `snowy` must build with `CGO_ENABLED=0`, and `site/` uses Hugo + Hextra without Node.js dependencies.
