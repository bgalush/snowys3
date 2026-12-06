# Decouple Hugo Tooling from Root mise.toml and Clean site/.hugo_build.lock

## Observation

Root `mise.toml` pins `hugo-extended = "0.166.0"` under `[tools]`, causing `mise run check` on Go-only or offline environments without pre-installed Hugo to attempt downloading `hugo-extended` before running Go tasks (`fmt:check`, `vet`, `spec:validate`, `test`, `build`). Additionally, `site/go.mod` specifies `go 1.26` while root `go.mod` uses `go 1.27`, and `site/.hugo_build.lock` is present in the working tree despite being listed in `.gitignore`.

## Context

- `openspec/specs/ci-and-releases/spec.md` mandates that building `snowy` requires only the Go toolchain (no Hugo dependency).
- Moving `hugo-extended` into `site/mise.toml` (keeping root `mise.toml` Go-only), aligning `site/go.mod` to `go 1.27`, and removing `site/.hugo_build.lock` from the repository keeps `mise run check` reproducible and aligned with `.github/workflows/docs.yml`.
