# Tasks

## 1. Layout, SQLite Pool & Schema Foundation

- [x] 1.1 Fix `bootstrap/app.go` and `cmd/snowy/main.go` to resolve `DataDir`/`DBDir`/`CASDir`/`BucketsDir`/`BackupDir` via `filepath.Abs`, create `db/` at `<DBDir>/snowy.sqlite`, enforce `<DBDir>/snowy.lock` advisory locking, and wire SQLite writer-gate + pool configuration; verify with unit tests for relative `./data` and split-volume paths.
- [x] 1.2 Add storage migrations (`buckets`, `objects`, `object_segments` with `blob_offset`, `blobs`, `multipart_uploads`, `multipart_parts`) and OS build-tagged `syncDir`/`removeReadOnly`/`freeSpace` helpers; verify migration round-trips and `go test -race ./...`.

## 2. Storage Backends (`memory`, `cas`, `filetree`) & `rapid` Model Tests

- [x] 2.1 Implement `MemoryBackend` (hard `memory_max_bytes` rejection, zero disk writes, zero-copy segments) and `CasBackend` (`digestLock`, `0444` blobs, zero-byte empty blob, multipart `EntityTooSmall`/`1..10000`, `UploadPartCopy`, eager unlink, and corrupted-blob healing); verify with unit tests and `pgregory.net/rapid` state-machine tests asserting zero leaked blobs and byte-for-byte parity.
- [x] 2.2 Implement `SafePath` + `os.Root` `FiletreeBackend` (`.snowy-staging`, `EISDIR`/`ENOTDIR` `409 Conflict`, per-key conditional locking, multipart concatenation, `RenameObject` rollback); verify with `FuzzSafePath` (committed seeds), `rapid` stateful tests, and `tests/integration/` (`aws-sdk-go-v2`).

## 3. Quotas, Checksums, Background Maintenance & Recovery

- [x] 3.1 Implement in-flight quota/cap reservation manager (overwrite/`RenameObject` `max_objects` edge cases, split-volume `disk_min_free_bytes`, `disk_max_bytes`) and single-pass `Content-MD5`/additional-checksum/`aws-chunked` verification; verify with concurrent `QuotaExceeded` and `tests/integration/` checksum mismatch tests.
- [ ] 3.2 Implement crash-orphan sweeper (active-staging + boot watermark), multipart TTL reaper, throttled bit-rot scrubber (`corrupted_at` -> `500`), chunked `StartOnce` `filetree` scan workflow + `--watch`, `.tmp`-staged `VACUUM INTO` online/shutdown backups, and split-volume `snowy restore`; verify with `tests/feature/` (`client.Travel`), `tests/integration/`, and `tests/cli/` `.txtar` recovery tests.
