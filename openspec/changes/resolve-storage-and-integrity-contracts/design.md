# Design

## Context

See `proposal.md` for motivation. Inspection of `bootstrap/app.go` and `go.laravel.com@v0.2.0`'s `db/sqlite/sqlite.go` revealed that passing relative `./data` as both `App.BasePath` and `Database.URL` causes `sqlite.Open` to double-join `./data/data/snowy.sqlite` instead of `<abs_data_dir>/db/snowy.sqlite`, and file-backed SQLite opens with `MaxOpenConns = 10` on a single pool.

## Goals / Non-Goals

**Goals:**
- Canonicalize all split-volume directories via `filepath.Abs` before initializing `*laravel.App` and coordinate process exclusivity via `<DBDir>/snowy.lock`.
- Prevent SQLite `SQLITE_BUSY` / reader starvation under concurrent S3 writes, `queue:work`, and `Range GET`s while keeping `db.From(ctx)` compatibility with `laraveltest.RefreshDatabase`.
- Make CAS dedup/unlink/healing, `filetree` `os.Root` containment + conditional writes, and quota reservations race-free and cross-platform (`linux`/`darwin`/`windows`).

**Non-Goals:**
- Implementing post-1.0 object versioning or blob encryption (`encv1:`): schemas only carry `version_id = 'null'`, `is_latest = true`, and `encoding = 'raw'` seams.

## Decisions

1. **Metadata-Only `db.From(ctx)` Transactions + Writer Gate:** Keep all hashing, staging I/O, `fsync`, and HTTP streaming outside `db.Transaction`. Serialize storage-plane writes in-process paired with `db.TransactionWithAttempts(ctx, 3, ...)` and close `*sql.Rows` before `BlobStore.OpenRange` streams payloads.
2. **Per-Digest Lock (`digestLock`) & Active-Staging Registry:** Guard CAS staging rename + `blobs` insert/heal and eager-unlink recount + `blobs` delete + unlink with `digestLock(sha256)`. Track active temp files in memory + boot watermark so the orphan sweeper never deletes in-flight uploads; clear `0444` read-only bit before Windows removal.
3. **`os.Root` + Per-Key Lock on `filetree`:** Open each `filetree` bucket via Go 1.27 `os.OpenRoot` after `SafePath` validation; hold per-`(bucket, key)` locks around conditional `If-Match`/`If-None-Match` and `RenameObject` across disk rename and SQLite commit.
4. **Add `blob_offset` on `object_segments`:** Supports zero-copy `UploadPartCopy` range slices as well as whole-part segments without re-copying bytes.

## Risks / Trade-offs

- **Risk:** `filetree` `os.Rename` succeeds before a rare SQLite failure on `RenameObject` → **Mitigation:** Reverse `os.Rename` under the per-key lock or log/flag bucket for scan reconciliation.
- **Risk:** Windows `0444` / `dir.Sync()` differences → **Mitigation:** Isolate `syncDir`, `removeReadOnly`, and `freeSpace` behind `_unix.go` / `_windows.go` build tags and test in cross-platform CI.
