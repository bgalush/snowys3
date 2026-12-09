# Tasks: Admin-Managed Webhook Targets, Encrypted Secrets & Live Test Ping

- [x] Add Migration `0010` (`webhooks` table), register in `migrations.go`, and add upgrade/round-trip tests from `0009`
- [x] Implement `webhook.TargetARN`, `webhook.ValidTargetName`, and `webhook.SecretCodec` (`HKDF-SHA256` `"snowy-webhook-secret-v1"`, `--previous-secret-keys`, ephemeral `--dev` codec, production unkeyed rejection, plaintext `clear(...)`)
- [x] Integrate webhook secret re-wrapping (`rewrapped_webhooks`) into `sse.RotateDatabaseKeysWithOptions`, online `POST /snowy/api/v1/encryption/rotate`, and offline `snowy rotate-key`
- [x] Implement Control-Plane CRUD + `POST /snowy/api/v1/webhooks/{name}/test` (`s3:TestEvent` + CloudEvents + Standard Webhooks HMAC + Bearer auth), role-scoped catalog redaction, OpenAPI 3.1 parity, and `control` audit
- [x] Add `snowy webhook list|get|create|update|delete|test` CLI commands and update encryption rotation CLI outputs
- [x] Add unit, feature, live `httptest.NewServer` integration (signing, CloudEvents, SSRF/redirect/500 faults, online + offline key rotation), and isolated CLI tests
- [x] Update Hugo documentation, sync canonical OpenSpec specs, and archive `2026-12-08-webhook-targets`
