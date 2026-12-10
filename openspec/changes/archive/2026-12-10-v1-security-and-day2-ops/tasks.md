# Tasks

## 1. Safe-by-Default Public Access Block & Master Key Flag Rename
- [x] 1.1 Flip `--default-block-public-access` (`SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS`) default from `false` to `true` in `internal/cli/config.go` and update affected CLI tests, testscripts, and conformance scripts (`tests/conformance/run_tigris.sh`, `tests/conformance/run_ceph_s3tests.sh`).
- [x] 1.2 Rename `--secret-key`/`SNOWY_SERVER_SECRET_KEY` and `--previous-secret-keys`/`SNOWY_SERVER_PREVIOUS_SECRET_KEYS` to `--master-key`/`SNOWY_SERVER_MASTER_KEY` and `--previous-master-keys`/`SNOWY_SERVER_PREVIOUS_MASTER_KEYS` across `serve`, `rotate-key`, and `audit hash`.
- [x] 1.3 Add symmetric `--master-key-file`, `--previous-master-keys-file`, and `--bootstrap-admin-password-file` flags on `serve` (and `--master-key-file`/`--previous-master-keys-file` on `rotate-key`, `--master-key-file` on `audit hash`), remove dead `UnimplementedOverrides`, and update error messages and tests.

## 2. TLS Hot-Reload, HSTS & Rate Limiting
- [x] 2.1 Implement atomic `tlsCertHolder` (`tls.Config.GetCertificate`) and `Server.ReloadTLS()` in `internal/server/`, wire `SIGHUP` in `internal/cli/` to invoke both `ReopenAudit()` and `ReloadTLS()` without dropping TLS on error, and add real TLS reload tests.
- [x] 2.2 Add `HTTPConfig.HSTSMaxAge` and `--hsts-max-age` (`SNOWY_SERVER_HSTS_MAX_AGE`, default `31536000`, `0` disables) and emit `Strict-Transport-Security` ONLY over native TLS (`r.TLS != nil`), with tests covering TLS enabled, HSTS disabled, and plain HTTP.
- [x] 2.3 Add `go.laravel.com/rate` rate limiting (`429 Too Many Requests` + `Retry-After`) to `POST /snowy/api/v1/bootstrap` (by client IP) and `POST /encryption/rotate`, `POST /backups`, `POST /webhooks/{webhook}/test`, and `POST /buckets/{bucket}/scan` (per-actor + global after auth), update `internal/openapi/openapi.json`, and add dedicated rate-limit feature tests.

## 3. Shutdown Timeouts, `snowy healthcheck`, Packaging & Docs
- [x] 3.1 Expose `--shutdown-timeout` (`SNOWY_SERVER_SHUTDOWN_TIMEOUT`, default `10s`) and `--shutdown-backup-timeout` (`SNOWY_SERVER_SHUTDOWN_BACKUP_TIMEOUT`, default `10s`), bound `bgWG.Wait()` under the shutdown timeout budget in `internal/server/server.go`, and add unit tests.
- [x] 3.2 Implement `snowy healthcheck` (`--url`, `--probe`, `--timeout`, `--ca-cert`, `--insecure`, zero-flag `SNOWY_SERVER_LISTEN`/`SNOWY_SERVER_TLS_CERT` defaults) in `internal/cli/cmd_healthcheck.go` with unit + CLI tests.
- [x] 3.3 Update `Dockerfile.goreleaser` (`VOLUME /data` + `HEALTHCHECK`), `packaging/snowy.service` (`ExecReload`, `LimitNOFILE=65536`, `TimeoutStopSec=45s`), `packaging/snowy.env`, `site/content/docs/`, and `README.md`.

## 4. Verification & Spec Archive
- [x] 4.1 Run `mise run fmt:check`, `go vet ./...`, `GOMEMLIMIT=2GiB GOMAXPROCS=2 golangci-lint run --concurrency=2`, `openspec validate --all --strict`, targeted `-race` tests, full `GOMEMLIMIT=2GiB GOMAXPROCS=2 go test -p 2 ./...`, `mise run build`, and `mise run docs:build`.
- [x] 4.2 Sync canonical specs under `openspec/specs/`, archive `v1-security-and-day2-ops` into `openspec/changes/archive/`, and re-verify `openspec validate --all --strict`.
