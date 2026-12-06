# Tasks

## 1. CLI Entrypoint, Config Catalog & Shell Completion

- [x] 1.1 Refactor `cmd/snowy/main.go` into `internal/cli` with `Execute(args, in, out, errOut) int`, implement full `SNOWY_SERVER_*` / `*_FILE` / `SNOWY_SERVER_DEV` config parsing and split-volume flags for `serve` and `restore`, and implement `snowy completion bash|zsh|fish`; verify unit precedence tests, `packaging/generate-completions.sh`, and initial `tests/cli/` `testscript` harness pass.
- [x] 1.2 Implement `profiles.yaml` (`0700`/`0600`), `SNOWY_SESSION_TOKEN`/`AWS_SESSION_TOKEN`, `--ca-cert`/`--insecure`, deterministic `table` + `snake_case` `-o json|yaml` formatters, and confirmation prompts (`-y` vs `--force`); verify with `tests/cli/` `.txtar` scripts isolating `HOME` and `XDG_CONFIG_HOME`.

## 2. Control-Plane CLI, `snowy s3` & Offline `restore`

- [x] 2.1 Implement remote Control-Plane client commands (`init`, `login`, `logout`, `whoami`, `status`, `user`, `bucket` + `scan`/`grant`/`ungrant`/`grants`, `key`, `token`, `backup`, `profile`) and offline `snowy restore` split-dir command; verify with `tests/cli/` `.txtar` tests against an in-process test server.
- [x] 2.2 Implement `snowy s3` (`ls`, `cp` including `-` streaming, `mv` via `RenameObject`, `stat`, `rm`, `presign`, dynamic tab completion) with `~/.aws/*` and IMDS disabled; verify with unit error-formatting tests and `tests/cli/` `.txtar` scripts.

## 3. Fuzz Targets & Public S3 Conformance CI Gates

- [x] 3.1 Add all required `FuzzXxx` targets (`SafePath`, SigV4, `aws-chunked`, `POST` policy, `Range`, copy/rename-source, S3 XML, trusted-proxy) with committed `testdata/fuzz/` seeds and update `.github/workflows/fuzz.yml` (`set -o pipefail` + crasher artifact upload); verify `go test -race ./...` replays all seeds.
- [x] 3.2 Add the PR Tigris S3 compatibility suite + committed pass-list ratchet (`SNOWY_SERVER_DEFAULT_BUCKET_TYPE=cas`) to `.github/workflows/ci.yml` and add a scheduled/pre-release Ceph `s3-tests` workflow across `cas` and `filetree` with a committed v1 exclusion manifest; verify local execution against `snowy serve --dev`.
