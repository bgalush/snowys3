# Pin golangci-lint and govulncheck Versions in CI Workflow

## Observation

In `.github/workflows/ci.yml`, `golangci-lint` (`version: latest`) and `govulncheck@latest` are unpinned, allowing upstream tool releases to break PR builds unexpectedly.

## Context

- Pinning explicit versions in `.github/workflows/ci.yml` keeps PR checks deterministic and reproducible across branches.
