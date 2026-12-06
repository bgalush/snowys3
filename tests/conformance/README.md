# S3 Conformance Suites

SnowyS3 verifies S3 protocol compatibility through two automated conformance gates:

1. **Tigris S3 API Compatibility Ratchet (PR CI — `.github/workflows/ci.yml`)**
   - Runner: `tests/conformance/run_tigris.sh`
   - Ratchet manifest: `tests/conformance/tigris_passlist.txt`
   - Runs on every pull request against `snowy serve --dev` with `SNOWY_SERVER_DEFAULT_BUCKET_TYPE=cas`. Any regression in a pass-listed operation fails CI.

2. **Ceph `s3-tests` Conformance Suite (Weekly + Manual — `.github/workflows/s3-tests.yml`)**
   - Runner: `tests/conformance/run_ceph_s3tests.sh`
   - Exclusion manifest: `tests/conformance/ceph_s3_tests_exclusions.txt`
   - Runs pinned `ceph/s3-tests` (`s3tests/functional`, commit `5b3987116eca0b4b8fa57d6b10f3db57bab196b6`) against both `cas` and `filetree` storage backends. Any unexcluded test failure (or zero-executed-tests filter error) fails the job.

## Running Locally

Build the static binary first:

```bash
CGO_ENABLED=0 go build -ldflags="-s -w" -o target/snowy ./cmd/snowy
```

### Tigris Compatibility Suite

```bash
./tests/conformance/run_tigris.sh
```

### Ceph `s3-tests` Suite

Run against `cas` or `filetree`:

```bash
STORAGE_BACKEND=cas ./tests/conformance/run_ceph_s3tests.sh
STORAGE_BACKEND=filetree ./tests/conformance/run_ceph_s3tests.sh
```

Useful local flags and overrides:

- `--bootstrap-only` — boots `snowy serve --dev`, mints `main` and `alt` credentials via the `snowy` CLI, verifies the default bucket backend override, generates and validates `s3tests.conf`, and parses the exclusion manifest without requiring network access.
- `--print-exclusions` — validates `ceph_s3_tests_exclusions.txt` and prints the generated `pytest -k` expression.
- `CEPH_S3TESTS_DIR=/path/to/s3-tests` — reuse an existing local clone instead of fetching from GitHub.
- `SNOWY_BIN=/path/to/snowy` — override the `snowy` binary path.

## Maintaining Exclusions & Pass-Lists

- **`tigris_passlist.txt`** is a monotonic pass-list ratchet: only add newly passing operations (sorted alphabetically); never remove passing operations to hide regressions.
- **`ceph_s3_tests_exclusions.txt`** documents out-of-scope `v0.1.0` S3 features (versioning, multi-grantee ACLs, full IAM/STS policies, tagging, lifecycle, object lock, SSE/KMS, website, logging, notifications, replication, Glacier/restore, S3 Select, SigV2, and Ceph RGW-specific extensions). Each section carries a comment explaining why the group is excluded. Remove patterns as SnowyS3 implements additional subresources.
