package cas

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

const (
	orphanBlobRowBatchSize = 256
	scrubReadChunkSize     = 64 * 1024
)

// OrphanSweepResult summarizes crash-orphan artifacts removed from CAS storage.
type OrphanSweepResult struct {
	StagingFilesRemoved int
	BlobRowsRemoved     int
	BlobFilesRemoved    int
	RemovedBlobHashes   []string
}

// ScrubOutcome classifies the integrity verification outcome for a CAS blob.
type ScrubOutcome string

const (
	ScrubOutcomeValid        ScrubOutcome = "valid"
	ScrubOutcomeCorrupted    ScrubOutcome = "corrupted"
	ScrubOutcomeMissing      ScrubOutcome = "missing"
	ScrubOutcomeSkipped      ScrubOutcome = "skipped"
	ScrubOutcomeUnverifiable ScrubOutcome = "unverifiable"
)

// ScrubBlobCandidate describes a CAS blob row selected for background scrubbing.
type ScrubBlobCandidate struct {
	ID                int64      `db:"id"`
	SHA256            string     `db:"sha256"`
	Size              int64      `db:"size"`
	StoredSize        int64      `db:"stored_size"`
	Encoding          string     `db:"encoding"`
	StorageKey        string     `db:"storage_key"`
	WrappedDEK        *string    `db:"wrapped_dek"`
	ChunkSize         int        `db:"chunk_size"`
	NoncePrefix       *string    `db:"nonce_prefix"`
	SSECustomerKeyMD5 *string    `db:"sse_customer_key_md5"`
	CorruptedAt       *time.Time `db:"corrupted_at"`
	LastVerifiedAt    *time.Time `db:"last_verified_at"`
	UpdatedAt         time.Time  `db:"updated_at"`
}

// ScrubBlobResult reports the verification outcome and bytes hashed for a CAS blob.
type ScrubBlobResult struct {
	BlobID       int64
	SHA256       string
	BytesRead    int64
	Outcome      ScrubOutcome
	ActualSHA256 string
	Reason       string
	Healed       bool
}

// tryBeginOrphanUnlink prevents concurrent reader pins while an unreferenced disk
// blob file (with no SQLite blobs row) is being unlinked.
// Lock ordering: digestLock -> WriterGate -> blobPinRegistry.mu.
func (p *blobPinRegistry) tryBeginOrphanUnlink(sha string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.counts[sha] > 0 || p.unlinking[sha] {
		return false
	}
	p.unlinking[sha] = true
	return true
}

// SweepOrphans cleans zero-reference CAS blob rows, pre-boot staging temp files
// (skipping active StagingRegistry entries and files newer than BootWatermark),
// and unreferenced CAS blob files on disk older than BootWatermark.
func (b *Backend) SweepOrphans(ctx context.Context) (OrphanSweepResult, error) {
	return b.SweepOrphansBefore(ctx, b.BootWatermark())
}

// SweepOrphansBefore performs a CAS crash-orphan sweep using watermark as the
// pre-boot cutoff timestamp for staging files and unreferenced disk blobs.
func (b *Backend) SweepOrphansBefore(ctx context.Context, watermark time.Time) (OrphanSweepResult, error) {
	var res OrphanSweepResult
	if err := ctx.Err(); err != nil {
		return res, err
	}

	rowsRemoved, rowHashes, err := b.sweepUnreferencedBlobRows(ctx)
	res.BlobRowsRemoved = rowsRemoved
	res.RemovedBlobHashes = append(res.RemovedBlobHashes, rowHashes...)
	if err != nil {
		return res, err
	}

	stagingRemoved, err := b.sweepStagingOrphans(ctx, watermark)
	res.StagingFilesRemoved = stagingRemoved
	if err != nil {
		return res, err
	}

	filesRemoved, fileHashes, err := b.sweepUnreferencedBlobFiles(ctx, watermark)
	res.BlobFilesRemoved = filesRemoved
	res.RemovedBlobHashes = appendUniqueStrings(res.RemovedBlobHashes, fileHashes)
	if err != nil {
		return res, err
	}

	return res, nil
}

func appendUniqueStrings(dst, src []string) []string {
	if len(src) == 0 {
		return dst
	}
	seen := make(map[string]struct{}, len(dst)+len(src))
	for _, s := range dst {
		seen[s] = struct{}{}
	}
	for _, s := range src {
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		dst = append(dst, s)
	}
	return dst
}

func (b *Backend) sweepUnreferencedBlobRows(ctx context.Context) (int, []string, error) {
	removed := 0
	var hashes []string
	var lastID int64

	for {
		if err := ctx.Err(); err != nil {
			return removed, hashes, err
		}

		refs, err := db.Select[blobRef](ctx, `
			SELECT b.id, b.sha256, b.storage_key
			FROM blobs b
			WHERE b.id > ?
			  AND NOT EXISTS (SELECT 1 FROM object_segments os WHERE os.blob_id = b.id)
			  AND NOT EXISTS (SELECT 1 FROM multipart_parts mp WHERE mp.blob_id = b.id)
			  AND NOT EXISTS (SELECT 1 FROM multipart_part_segments mps WHERE mps.blob_id = b.id)
			ORDER BY b.id ASC
			LIMIT ?
		`, lastID, orphanBlobRowBatchSize)
		if err != nil {
			return removed, hashes, fmt.Errorf("query unreferenced blob rows: %w", err)
		}
		if len(refs) == 0 {
			return removed, hashes, nil
		}

		for _, ref := range refs {
			if err := ctx.Err(); err != nil {
				return removed, hashes, err
			}
			lastID = ref.ID
			deleted, err := b.sweepSingleBlobRow(ctx, ref)
			if err != nil {
				return removed, hashes, err
			}
			if deleted {
				removed++
				hashes = append(hashes, ref.SHA256)
			}
		}

		if len(refs) < orphanBlobRowBatchSize {
			return removed, hashes, nil
		}
	}
}

func (b *Backend) sweepSingleBlobRow(ctx context.Context, ref blobRef) (bool, error) {
	unlock := b.digestLock.Lock(ref.SHA256)
	defer unlock()

	var beganUnlink bool
	defer func() {
		if beganUnlink {
			b.pins.FinishUnlink(ref.SHA256)
		}
	}()

	deleted, err := sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (bool, error) {
		inUse, err := db.SelectOne[int](txCtx, `
			SELECT (
				EXISTS(SELECT 1 FROM object_segments WHERE blob_id = ?) OR
				EXISTS(SELECT 1 FROM multipart_part_segments WHERE blob_id = ?) OR
				EXISTS(SELECT 1 FROM multipart_parts WHERE blob_id = ?)
			)
		`, ref.ID, ref.ID, ref.ID)
		if err != nil {
			return false, err
		}
		if inUse != 0 {
			return false, nil
		}
		if !b.pins.TryBeginUnlink(ref) {
			return false, nil
		}
		beganUnlink = true

		res, err := db.Exec(txCtx, "DELETE FROM blobs WHERE id = ?", ref.ID)
		if err != nil {
			return false, err
		}
		affected, _ := res.RowsAffected()
		return affected > 0, nil
	})
	if err != nil {
		return false, err
	}
	if !deleted {
		return false, nil
	}

	blobPath, err := b.blobPathFromStorageKey(ref.StorageKey)
	if err != nil {
		return true, err
	}
	if err := layout.RemoveReadOnly(blobPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return true, fmt.Errorf("remove swept blob %s: %w", ref.SHA256, err)
	}
	return true, nil
}

func (b *Backend) sweepStagingOrphans(ctx context.Context, watermark time.Time) (int, error) {
	if watermark.IsZero() {
		return 0, nil
	}

	stagingDir := b.dirs.CASStagingDir()
	entries, err := os.ReadDir(stagingDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("read cas staging dir: %w", err)
	}

	removed := 0
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return removed, err
		}
		deleted, err := b.sweepStagingEntry(stagingDir, entry.Name(), watermark)
		if err != nil {
			return removed, err
		}
		if deleted {
			removed++
		}
	}

	return removed, nil
}

func (b *Backend) sweepStagingEntry(stagingDir, name string, watermark time.Time) (bool, error) {
	if !isSafeSingleEntryName(name) {
		return false, nil
	}

	fullPath := filepath.Join(stagingDir, name)
	if b.staging.IsActive(fullPath) {
		return false, nil
	}

	info, err := os.Lstat(fullPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat cas staging entry %q: %w", name, err)
	}
	if info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !info.ModTime().Before(watermark) {
		return false, nil
	}
	if b.staging.IsActive(fullPath) {
		return false, nil
	}

	if err := layout.RemoveReadOnly(fullPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("remove cas staging orphan %q: %w", name, err)
	}
	return true, nil
}

func (b *Backend) sweepUnreferencedBlobFiles(ctx context.Context, watermark time.Time) (int, []string, error) {
	if watermark.IsZero() {
		return 0, nil, nil
	}

	blobsDir := b.dirs.CASBlobsDir()
	shards, err := os.ReadDir(blobsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil, nil
		}
		return 0, nil, fmt.Errorf("read cas blobs dir: %w", err)
	}

	removed := 0
	var hashes []string
	for _, shard := range shards {
		if err := ctx.Err(); err != nil {
			return removed, hashes, err
		}
		shardName := shard.Name()
		if !isLowerHexOfLen(shardName, 2) {
			continue
		}
		shardPath := filepath.Join(blobsDir, shardName)
		shardInfo, err := os.Lstat(shardPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return removed, hashes, fmt.Errorf("stat cas shard dir %q: %w", shardName, err)
		}
		if !shardInfo.IsDir() || shardInfo.Mode()&os.ModeSymlink != 0 {
			continue
		}

		n, shardHashes, err := b.sweepBlobShardDir(ctx, shardPath, shardName, watermark)
		removed += n
		hashes = append(hashes, shardHashes...)
		if err != nil {
			return removed, hashes, err
		}
	}

	return removed, hashes, nil
}

func (b *Backend) sweepBlobShardDir(ctx context.Context, shardPath, shardName string, watermark time.Time) (int, []string, error) {
	entries, err := os.ReadDir(shardPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil, nil
		}
		return 0, nil, fmt.Errorf("read cas shard dir %q: %w", shardName, err)
	}

	removed := 0
	var hashes []string
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return removed, hashes, err
		}
		deleted, err := b.sweepBlobShardEntry(ctx, shardPath, shardName, entry.Name(), watermark)
		if err != nil {
			return removed, hashes, err
		}
		if deleted {
			removed++
			hashes = append(hashes, entry.Name())
		}
	}

	return removed, hashes, nil
}

func (b *Backend) sweepBlobShardEntry(ctx context.Context, shardPath, shardName, fileName string, watermark time.Time) (bool, error) {
	if !isLowerHexOfLen(fileName, 64) || !strings.HasPrefix(fileName, shardName) {
		return false, nil
	}

	blobPath := filepath.Join(shardPath, fileName)
	info, err := os.Lstat(blobPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat cas blob %s: %w", fileName, err)
	}
	if info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !info.ModTime().Before(watermark) {
		return false, nil
	}

	// Fast lock-free pre-check skips live blobs without acquiring digestLock or WriterGate.
	exists, err := db.SelectOne[int](ctx, "SELECT EXISTS(SELECT 1 FROM blobs WHERE sha256 = ?)", fileName)
	if err != nil {
		return false, fmt.Errorf("check blob row %s: %w", fileName, err)
	}
	if exists != 0 {
		return false, nil
	}

	return b.removeOrphanBlobFileLocked(ctx, fileName, blobPath, watermark)
}

func (b *Backend) removeOrphanBlobFileLocked(ctx context.Context, sha256Hex, blobPath string, watermark time.Time) (bool, error) {
	unlock := b.digestLock.Lock(sha256Hex)
	defer unlock()

	canUnlink, err := sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (bool, error) {
		exists, err := db.SelectOne[int](txCtx, "SELECT EXISTS(SELECT 1 FROM blobs WHERE sha256 = ?)", sha256Hex)
		if err != nil {
			return false, err
		}
		if exists != 0 {
			return false, nil
		}
		return b.pins.tryBeginOrphanUnlink(sha256Hex), nil
	})
	if err != nil {
		return false, fmt.Errorf("verify orphan blob %s: %w", sha256Hex, err)
	}
	if !canUnlink {
		return false, nil
	}
	defer b.pins.FinishUnlink(sha256Hex)

	info, err := os.Lstat(blobPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("re-stat orphan blob %s: %w", sha256Hex, err)
	}
	if info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !info.ModTime().Before(watermark) {
		return false, nil
	}

	if err := layout.RemoveReadOnly(blobPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("remove orphan blob file %s: %w", sha256Hex, err)
	}
	return true, nil
}

// ListBlobsForScrub returns a page of CAS blobs ordered by oldest last_verified_at
// (NULLS FIRST, then ID ASC), constrained to rows verified at or before verifiedAtOrBefore.
func (b *Backend) ListBlobsForScrub(
	ctx context.Context,
	verifiedAtOrBefore time.Time,
	cursorLastVerified *time.Time,
	cursorID int64,
	hasCursor bool,
	limit int,
) ([]ScrubBlobCandidate, error) {
	if limit <= 0 {
		return nil, nil
	}

	var (
		sb   strings.Builder
		args []any
	)
	sb.WriteString(`
		SELECT id, sha256, size, stored_size, encoding, storage_key,
		       wrapped_dek, chunk_size, nonce_prefix, sse_customer_key_md5,
		       corrupted_at, last_verified_at, updated_at
		FROM blobs
		WHERE (last_verified_at IS NULL OR last_verified_at <= ?)
	`)
	args = append(args, verifiedAtOrBefore.UTC())

	if hasCursor {
		if cursorLastVerified == nil {
			sb.WriteString(" AND ((last_verified_at IS NULL AND id > ?) OR last_verified_at IS NOT NULL)")
			args = append(args, cursorID)
		} else {
			ts := cursorLastVerified.UTC()
			sb.WriteString(" AND (last_verified_at > ? OR (last_verified_at = ? AND id > ?))")
			args = append(args, ts, ts, cursorID)
		}
	}

	sb.WriteString(" ORDER BY (last_verified_at IS NOT NULL) ASC, last_verified_at ASC, id ASC LIMIT ?")
	args = append(args, limit)

	return db.Select[ScrubBlobCandidate](ctx, sb.String(), args...)
}

// VerifyBlobForScrub hashes a CAS blob on disk outside WriterGate and digestLock,
// optionally pacing chunk reads via pace, and records the verification outcome in SQLite.
func (b *Backend) VerifyBlobForScrub(
	ctx context.Context,
	cand ScrubBlobCandidate,
	pace func(ctx context.Context, n int64) error,
) (ScrubBlobResult, error) {
	res := ScrubBlobResult{
		BlobID: cand.ID,
		SHA256: cand.SHA256,
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	if cand.Encoding != "" && cand.Encoding != sse.EncodingRaw && cand.Encoding != sse.EncodingAES256GCMv1 {
		res.Outcome = ScrubOutcomeSkipped
		res.Reason = "unsupported blob encoding"
		return res, nil
	}

	if cand.UpdatedAt.IsZero() {
		snap, found, snapErr := selectBlobScrubVersion(ctx, cand.ID, cand.SHA256)
		if snapErr != nil {
			return res, fmt.Errorf("load blob %d version before scrub: %w", cand.ID, snapErr)
		}
		if !found {
			res.Outcome = ScrubOutcomeSkipped
			res.Reason = "blob removed before scrub"
			return res, nil
		}
		cand.UpdatedAt = snap.UpdatedAt
		cand.CorruptedAt = snap.CorruptedAt
	}

	relSlash, err := normalizeStorageKeyRel(cand.StorageKey)
	if err != nil {
		return b.recordBlobVerification(ctx, cand, res, ScrubOutcomeCorrupted, "invalid blob storage key")
	}

	if cand.Encoding == sse.EncodingAES256GCMv1 {
		return b.verifyEncryptedBlobForScrub(ctx, cand, res, relSlash, pace)
	}

	pinned, ok := b.pins.Pin([]string{cand.SHA256})
	if !ok {
		res.Outcome = ScrubOutcomeSkipped
		res.Reason = "blob unlinking concurrently"
		return res, nil
	}

	bytesRead, actualSHA, missing, invalidType, hashErr := b.hashBlobUnderRoot(ctx, relSlash, pace)
	b.unpinBlobs(ctx, pinned)
	res.BytesRead = bytesRead
	res.ActualSHA256 = actualSHA

	if hashErr != nil {
		return res, hashErr
	}
	if missing {
		return b.recordBlobVerification(ctx, cand, res, ScrubOutcomeMissing, "blob file missing on disk")
	}
	if invalidType {
		return b.recordBlobVerification(ctx, cand, res, ScrubOutcomeCorrupted, "blob path is not a regular file")
	}
	if bytesRead != cand.Size {
		return b.recordBlobVerification(
			ctx,
			cand,
			res,
			ScrubOutcomeCorrupted,
			fmt.Sprintf("blob size mismatch: disk=%d db=%d", bytesRead, cand.Size),
		)
	}
	if actualSHA != cand.SHA256 {
		return b.recordBlobVerification(ctx, cand, res, ScrubOutcomeCorrupted, "blob sha256 mismatch")
	}

	return b.recordBlobVerification(ctx, cand, res, ScrubOutcomeValid, "")
}

func (b *Backend) verifyEncryptedBlobForScrub(
	ctx context.Context,
	cand ScrubBlobCandidate,
	res ScrubBlobResult,
	relSlash string,
	pace func(ctx context.Context, n int64) error,
) (ScrubBlobResult, error) {
	if cand.ChunkSize <= 0 || cand.NoncePrefix == nil {
		return b.recordBlobVerification(ctx, cand, res, ScrubOutcomeCorrupted, "encrypted blob missing chunk_size or nonce_prefix")
	}
	noncePrefix, err := sse.DecodeNoncePrefix(*cand.NoncePrefix)
	if err != nil {
		return b.recordBlobVerification(ctx, cand, res, ScrubOutcomeCorrupted, "encrypted blob invalid nonce_prefix")
	}
	expectedDiskSize := sse.EncryptedSize(cand.Size, cand.ChunkSize)
	if cand.StoredSize != expectedDiskSize {
		return b.recordBlobVerification(
			ctx,
			cand,
			res,
			ScrubOutcomeCorrupted,
			fmt.Sprintf("encrypted blob stored_size mismatch: db=%d expected=%d", cand.StoredSize, expectedDiskSize),
		)
	}

	hasWrappedDEK := cand.WrappedDEK != nil && strings.TrimSpace(*cand.WrappedDEK) != ""
	hasCustomerMD5 := cand.SSECustomerKeyMD5 != nil && strings.TrimSpace(*cand.SSECustomerKeyMD5) != ""
	if hasWrappedDEK == hasCustomerMD5 {
		if hasWrappedDEK {
			return b.recordBlobVerification(ctx, cand, res, ScrubOutcomeCorrupted, "encrypted blob has conflicting SSE-S3 and SSE-C metadata")
		}
		return b.recordBlobVerification(ctx, cand, res, ScrubOutcomeCorrupted, "encrypted blob missing wrapped_dek and sse_customer_key_md5")
	}

	var dek []byte
	var unverifiableReason string
	if hasWrappedDEK {
		if b.keyRing == nil || !b.keyRing.CanEncrypt() {
			unverifiableReason = "secret key not configured for SSE-S3 verification"
		} else {
			var unwrapErr error
			dek, _, unwrapErr = b.keyRing.UnwrapDEK(*cand.WrappedDEK, noncePrefix)
			if unwrapErr != nil {
				if errors.Is(unwrapErr, sse.ErrInvalidWrappedDEK) {
					return b.recordBlobVerification(ctx, cand, res, ScrubOutcomeCorrupted, "wrapped DEK format invalid")
				}
				// DEK unwrap failed with the currently configured master keys (likely missing or
				// mistyped --secret-key / --previous-secret-keys). Verify on-disk ciphertext integrity
				// without recording durable blobs.corrupted_at unless the ciphertext itself is missing/corrupt.
				unverifiableReason = "wrapped DEK could not be unwrapped with configured secret keys; verify --secret-key and --previous-secret-keys"
			} else {
				defer clear(dek)
			}
		}
	}

	pinned, ok := b.pins.Pin([]string{cand.SHA256})
	if !ok {
		res.Outcome = ScrubOutcomeSkipped
		res.Reason = "blob unlinking concurrently"
		return res, nil
	}

	bytesRead, actualSHA, missing, invalidType, decryptErr, ioErr := b.verifyEncryptedBlobUnderRoot(
		ctx, relSlash, cand.Size, cand.StoredSize, dek, noncePrefix, cand.ChunkSize, pace,
	)
	b.unpinBlobs(ctx, pinned)
	res.BytesRead = bytesRead
	res.ActualSHA256 = actualSHA

	if ioErr != nil {
		return res, ioErr
	}
	if missing {
		return b.recordBlobVerification(ctx, cand, res, ScrubOutcomeMissing, "blob file missing on disk")
	}
	if invalidType {
		return b.recordBlobVerification(ctx, cand, res, ScrubOutcomeCorrupted, "blob path is not a regular file")
	}
	if decryptErr != nil {
		return b.recordBlobVerification(ctx, cand, res, ScrubOutcomeCorrupted, "encrypted chunk authentication failed")
	}
	if bytesRead != cand.StoredSize {
		return b.recordBlobVerification(
			ctx,
			cand,
			res,
			ScrubOutcomeCorrupted,
			fmt.Sprintf("encrypted blob size mismatch: disk=%d db=%d", bytesRead, cand.StoredSize),
		)
	}
	if actualSHA != cand.SHA256 {
		return b.recordBlobVerification(ctx, cand, res, ScrubOutcomeCorrupted, "encrypted blob ciphertext sha256 mismatch")
	}
	if unverifiableReason != "" {
		res.Outcome = ScrubOutcomeUnverifiable
		res.Reason = unverifiableReason
		return res, nil
	}

	return b.recordBlobVerification(ctx, cand, res, ScrubOutcomeValid, "")
}

type pacedHashReader struct {
	ctx       context.Context
	r         io.Reader
	h         io.Writer
	pace      func(ctx context.Context, n int64) error
	bytesRead int64
}

func (p *pacedHashReader) Read(buf []byte) (int, error) {
	if err := p.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := p.r.Read(buf)
	if n > 0 {
		_, _ = p.h.Write(buf[:n])
		p.bytesRead += int64(n)
		if p.pace != nil {
			if paceErr := p.pace(p.ctx, int64(n)); paceErr != nil {
				// Return 0 bytes on pace failure so io.ReadFull never discards
				// the error when a single Read filled the entire requested buffer.
				return 0, paceErr
			}
		}
	}
	return n, err
}

func (b *Backend) verifyEncryptedBlobUnderRoot(
	ctx context.Context,
	relSlash string,
	plaintextSize, ciphertextSize int64,
	dek, noncePrefix []byte,
	chunkSize int,
	pace func(ctx context.Context, n int64) error,
) (bytesRead int64, actualSHA string, missing bool, invalidType bool, decryptErr error, ioErr error) {
	root, err := os.OpenRoot(b.dirs.CASBlobsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, "", true, false, nil, nil
		}
		return 0, "", false, false, nil, fmt.Errorf("open cas blobs root: %w", err)
	}
	defer func() { _ = root.Close() }()

	linfo, err := root.Lstat(relSlash)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, "", true, false, nil, nil
		}
		return 0, "", false, false, nil, fmt.Errorf("lstat cas blob: %w", err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return 0, "", false, true, nil, nil
	}

	f, err := root.Open(relSlash)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, "", true, false, nil, nil
		}
		return 0, "", false, false, nil, fmt.Errorf("open cas blob: %w", err)
	}
	defer func() { _ = f.Close() }()
	tightenBlobModeIfNeeded(f, linfo)

	if len(dek) == 0 {
		// SSE-C or unverifiable SSE-S3 blob (no DEK available): verify ciphertext SHA-256 without decryption.
		n, digestHex, hashErr := hashReaderPaced(ctx, f, pace)
		if hashErr != nil {
			return n, "", false, false, nil, hashErr
		}
		return n, digestHex, false, false, nil, nil
	}

	// SSE-S3 blob: single-pass ciphertext SHA-256 + full AES-256-GCM chunk authentication.
	h := sha256.New()
	pr := &pacedHashReader{ctx: ctx, r: f, h: h, pace: pace}
	if err := sse.VerifyEncryptedStream(pr, plaintextSize, ciphertextSize, dek, noncePrefix, chunkSize); err != nil {
		if ctx.Err() != nil {
			return pr.bytesRead, "", false, false, nil, ctx.Err()
		}
		if errors.Is(err, sse.ErrDecryptFailed) || errors.Is(err, sse.ErrCiphertextSizeMismatch) {
			return pr.bytesRead, "", false, false, err, nil
		}
		return pr.bytesRead, "", false, false, nil, err
	}
	return pr.bytesRead, hex.EncodeToString(h.Sum(nil)), false, false, nil, nil
}

func (b *Backend) hashBlobUnderRoot(
	ctx context.Context,
	relSlash string,
	pace func(ctx context.Context, n int64) error,
) (bytesRead int64, actualSHA string, missing bool, invalidType bool, err error) {
	root, err := os.OpenRoot(b.dirs.CASBlobsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, "", true, false, nil
		}
		return 0, "", false, false, fmt.Errorf("open cas blobs root: %w", err)
	}
	defer func() { _ = root.Close() }()

	linfo, err := root.Lstat(relSlash)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, "", true, false, nil
		}
		return 0, "", false, false, fmt.Errorf("lstat cas blob: %w", err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return 0, "", false, true, nil
	}

	f, err := root.Open(relSlash)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, "", true, false, nil
		}
		return 0, "", false, false, fmt.Errorf("open cas blob: %w", err)
	}
	defer func() { _ = f.Close() }()
	tightenBlobModeIfNeeded(f, linfo)

	n, digestHex, err := hashReaderPaced(ctx, f, pace)
	if err != nil {
		return n, "", false, false, err
	}
	return n, digestHex, false, false, nil
}

func tightenBlobModeIfNeeded(f *os.File, info os.FileInfo) {
	if runtime.GOOS == "windows" || info == nil || info.Mode().Perm() == blobFileMode {
		return
	}
	_ = f.Chmod(blobFileMode)
}

type blobScrubVersion struct {
	CorruptedAt *time.Time `db:"corrupted_at"`
	UpdatedAt   time.Time  `db:"updated_at"`
}

func selectBlobScrubVersion(ctx context.Context, id int64, sha string) (blobScrubVersion, bool, error) {
	v, err := db.SelectOne[blobScrubVersion](ctx, `
		SELECT corrupted_at, updated_at
		FROM blobs
		WHERE id = ? AND sha256 = ?
	`, id, sha)
	if err != nil {
		if db.IsNotFound(err) {
			return blobScrubVersion{}, false, nil
		}
		return blobScrubVersion{}, false, err
	}
	return v, true, nil
}

func (b *Backend) recordBlobVerification(
	ctx context.Context,
	cand ScrubBlobCandidate,
	res ScrubBlobResult,
	outcome ScrubOutcome,
	reason string,
) (ScrubBlobResult, error) {
	now := casNowUTC(ctx)
	preUpdatedAt := cand.UpdatedAt.UTC()

	type writeResult struct {
		updated    bool
		skipReason string
		wasCorrupt bool
	}

	wr, err := sqlitex.WriteValue(ctx, b.gate, func(txCtx context.Context) (writeResult, error) {
		cur, found, loadErr := selectBlobScrubVersion(txCtx, cand.ID, cand.SHA256)
		if loadErr != nil {
			return writeResult{}, loadErr
		}
		if !found {
			return writeResult{skipReason: "blob removed concurrently"}, nil
		}
		if !cur.UpdatedAt.UTC().Equal(preUpdatedAt) {
			return writeResult{skipReason: "blob updated concurrently"}, nil
		}
		if cand.CorruptedAt != nil && cur.CorruptedAt == nil {
			return writeResult{skipReason: "blob healed concurrently"}, nil
		}

		var execErr error
		if outcome == ScrubOutcomeValid {
			_, execErr = db.Exec(txCtx, `
				UPDATE blobs
				SET last_verified_at = ?, corrupted_at = NULL, updated_at = ?
				WHERE id = ? AND sha256 = ?
			`, now, now, cand.ID, cand.SHA256)
		} else {
			_, execErr = db.Exec(txCtx, `
				UPDATE blobs
				SET corrupted_at = COALESCE(corrupted_at, ?), last_verified_at = ?, updated_at = ?
				WHERE id = ? AND sha256 = ?
			`, now, now, now, cand.ID, cand.SHA256)
		}
		if execErr != nil {
			return writeResult{}, execErr
		}
		return writeResult{
			updated:    true,
			wasCorrupt: cur.CorruptedAt != nil,
		}, nil
	})
	if err != nil {
		return res, fmt.Errorf("update blob %d verification state: %w", cand.ID, err)
	}
	if !wr.updated {
		res.Outcome = ScrubOutcomeSkipped
		res.Reason = wr.skipReason
		return res, nil
	}

	res.Outcome = outcome
	res.Reason = reason
	if outcome == ScrubOutcomeValid && wr.wasCorrupt {
		res.Healed = true
	}
	return res, nil
}

func hashReaderPaced(
	ctx context.Context,
	r io.Reader,
	pace func(ctx context.Context, n int64) error,
) (int64, string, error) {
	h := sha256.New()
	buf := make([]byte, scrubReadChunkSize)
	var total int64

	for {
		if err := ctx.Err(); err != nil {
			return total, "", err
		}
		n, readErr := r.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
			total += int64(n)
			if pace != nil {
				if err := pace(ctx, int64(n)); err != nil {
					return total, "", err
				}
			}
		}
		if errors.Is(readErr, io.EOF) {
			return total, hex.EncodeToString(h.Sum(nil)), nil
		}
		if readErr != nil {
			return total, "", readErr
		}
	}
}

func normalizeStorageKeyRel(storageKey string) (string, error) {
	trimmed := strings.TrimSpace(storageKey)
	if trimmed == "" || strings.HasPrefix(trimmed, "/") || strings.ContainsRune(trimmed, '\\') {
		return "", errors.New("invalid storage key")
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", errors.New("escaping storage key")
	}
	return cleaned, nil
}

func isSafeSingleEntryName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\")
}

func isLowerHexOfLen(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isHex := c >= 'a' && c <= 'f'
		if !isDigit && !isHex {
			return false
		}
	}
	return true
}

func casNowUTC(ctx context.Context) (t time.Time) {
	defer func() {
		if recover() != nil {
			t = time.Now().UTC()
		}
	}()
	return date.Now(ctx).UTC()
}
