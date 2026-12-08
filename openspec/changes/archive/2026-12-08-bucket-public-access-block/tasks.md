# Tasks: Bucket Public Access Block (`?publicAccessBlock`) & Policy Status (`?policyStatus`)

- [x] Add additive Migration `0008` (`buckets.public_access_block_config`) and upgrade/round-trip migration tests from `0007`.
- [x] Implement `storage.PublicAccessBlock`, storage errors, and uniform `cas`/`filetree`/`memory` persistence and atomic `BlockPublicPolicy` enforcement.
- [x] Register `?publicAccessBlock` and `?policyStatus` in `internal/s3/`, implement strict XML codecs, handlers, RBAC, `BlockPublicPolicy`, and `RestrictPublicBuckets` enforcement in `s3auth.AuthorizeAnonymous`.
- [x] Add bounded Prometheus `S3Op*` labels and `control` audit classification (including `strict` mode) across S3 and Control Plane.
- [x] Add Control-Plane `GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/public-access-block`, OpenAPI 3.1 schemas, and `--default-block-public-access` wiring across CLI/server/bootstrap/services.
- [x] Add `snowy bucket public-access-block get|set|delete <bucket>` CLI commands.
- [x] Add unit, feature, integration, and isolated CLI tests, ratchet Ceph `s3-tests` exclusions, update Hugo docs, and sync canonical OpenSpec specs.
