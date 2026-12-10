## 1. OTel Metrics SDK & Unified `/snowy/metrics`

- [x] 1.1 Add `go.opentelemetry.io/otel/sdk/metric` and `go.opentelemetry.io/otel/exporters/prometheus` (and compatible `prometheus/client_golang`) to `go.mod` matching `otel v1.47.0`
- [x] 1.2 Split and rewrite `internal/metrics/` into `labels.go`, `instruments.go`, `exporter.go`, and `integrity_cache.go` using OTel Metrics SDK + Prometheus exporter with clean `snowy_*` naming, Go runtime metrics, bounded labels, bucket pruning, and TTL-cached SQLite bucket/integrity collection (`gocognit <= 35`)
- [x] 1.3 Unify `/snowy/metrics` Bearer auth, request-ID propagation, and audit helpers in `handlers/metrics/` and `middleware/` while preserving `--metrics-public` and `GET`/`HEAD`
- [x] 1.4 Update and expand `internal/metrics/metrics_test.go` and metrics handler/server tests (including cache TTL hit/invalidation and cardinality bounds)

## 2. Opt-In OTel Tracing (OTLP) Across Control Plane & S3

- [x] 2.1 Add OTel tracing config fields (`OTELEndpoint`, `OTELServiceName`, `OTELSampleRatio`, `OTELHeaders`, test `TracerProvider`) to `internal/config`, `bootstrap`, and `internal/cli` (`--otel-endpoint`, `--otel-service-name`, `--otel-sample-ratio`, `--otel-headers` / `*_FILE`)
- [x] 2.2 Wire opt-in `lcfg.Tracing` / `opts.TracerProvider` in `bootstrap/app.go` with zero overhead and zero env leakage when unconfigured
- [x] 2.3 Instrument S3 and Website HTTP boundary (`internal/s3` / `internal/server`) with W3C trace extraction and OTel spans carrying operation, bucket, status, and `request_id`
- [x] 2.4 Add unit and integration tests verifying Control-Plane + S3 + Website spans and JSON `slog` `trace_id`/`span_id` correlation

## 3. Diagnostic Logging, Stream Purity & Opt-In Access Logs

- [x] 3.1 Suppress unstructured startup banner in `internal/cli` under `--log-format=json` and format first-boot dev password / setup token notices cleanly in JSON mode
- [x] 3.2 Route `snowy restore` human summary to `stderr` whenever audit JSONL targets `stdout`
- [x] 3.3 Inject S3/Website/metrics `request_id` into `r.Context()` for `web.LogHandler`/`slog` and propagate `request_id` into `internal/notifications/dispatcher.go`
- [x] 3.4 Add targeted structured diagnostic `slog` logs across auth lockouts/failures, SSE decrypt/rotation failures, storage/SQLite retries/quotas/disk-floor/`dirty_scan`, website 5xx, background reapers, `ScanBucketWorkflow`, migrations, and shutdown drain timeouts
- [x] 3.5 Add opt-in `--access-log` (`SNOWY_SERVER_ACCESS_LOG`, default `false`) emitting structured HTTP access logs to `stderr`
- [x] 3.6 Add tests covering JSON stream purity, `snowy restore` stdout purity, `request_id` correlation, diagnostic logs, and `--access-log`

## 4. Audit Coverage Completeness & `/snowy/readyz` Contract

- [x] 4.1 Add `resource_type` and `resource_id` (`omitempty`) to `audit.Event` and populate them across all Control-Plane routes/mutations (`middleware/audit.go` and handlers)
- [x] 4.2 Add `--log-*` and `--audit-*` flags, structured logging, and `system_mutation` audit emission to offline `snowy rotate-key`
- [x] 4.3 Emit `system_mutation` audit events (with strict-mode `EmitIntent`) from `ReapExpiredMultipartUploads`, `ReapExpiredS3Credentials`, `ScanBucketWorkflow`, and startup declarative bootstrap
- [x] 4.4 Fix S3 `POST /{bucket}` strict-mode intent ordering & auth-failure audit, and audit S3 `OPTIONS` preflight & malformed/unrouted requests at `--audit-level=all`
- [x] 4.5 Cross-link `ControlPlane.CreateBackup` and `Backup.Create` via shared `request_id`/`run_id`, add strict-mode `EmitIntent` checks to `Backups`, `Scrubber`, `Watcher`, and `Restore`, and surface `EmitOutcome` failures
- [x] 4.6 Update `/snowy/readyz` to return `503 Service Unavailable` when shutting down/draining or when strict-mode audit quorum is unhealthy (keeping `/snowy/healthz` at `200 OK`)
- [x] 4.7 Add comprehensive tests for Control-Plane resource identity, offline `rotate-key` audit, background mutator audits, S3 `PostObject`/`OPTIONS`/malformed audits, backup cross-linking, strict background intents, and `/snowy/readyz` `503` contract

## 5. Verification, Spec Sync, Archive & PR

- [x] 5.1 Run `openspec validate --all --strict`, `mise run fmt:check`, `go vet`, memory-capped `golangci-lint` (standard + `.golangci-complexity.yml`), targeted `-race` tests, full non-race `go test -p 2 ./...`, and `mise run build`
- [x] 5.2 Sync canonical specs (`control-plane-and-observability`, `s3-protocol`, `cli-and-config`) and archive `v1-observability-and-audit` into `openspec/changes/archive/`
- [x] 5.3 Commit, push `feat/v1-phase4-observability-audit`, and open non-draft PR targeting `project_retrospective_v1`
