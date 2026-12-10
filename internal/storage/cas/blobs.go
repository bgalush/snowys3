package cas

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- S3 ETag specification requires MD5
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

type stagedBlob struct {
	tmpPath              string
	sha256Hex            string
	md5Hex               string
	storageKey           string
	shardDir             string
	blobPath             string
	size                 int64
	storedSize           int64
	encoding             string
	wrappedDEK           *string
	chunkSize            int
	noncePrefix          *string
	sseCustomerKeyMD5    *string
	sseAlg               storage.SSEAlgorithm
	sseCustomerAlg       storage.SSEAlgorithm
	sseCustomerKeyMD5Val string
	checksum             storage.ChecksumValues
	untrack              func()
	removed              bool
}

func (s *stagedBlob) cleanup() {
	if !s.removed && s.tmpPath != "" {
		_ = os.Remove(s.tmpPath)
		s.removed = true
	}
	if s.untrack != nil {
		s.untrack()
	}
}

func (b *Backend) stagePayload(
	body io.Reader,
	declaredLen int64,
	res *quota.Reservation,
	validator *storage.ChecksumValidator,
	resolvedSSE storage.ResolvedSSE,
) (stagedBlob, error) {
	if body == nil {
		body = bytes.NewReader(nil)
	}
	if err := os.MkdirAll(b.dirs.CASStagingDir(), layout.DirMode); err != nil {
		return stagedBlob{}, fmt.Errorf("ensure cas staging dir: %w", err)
	}

	tmpPath := filepath.Join(b.dirs.CASStagingDir(), "put-"+uuid.NewString()+".tmp")
	untrack := b.staging.Track(tmpPath)

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, layout.FileMode) //nolint:gosec // G304: generated UUID staging path inside CASStagingDir
	if err != nil {
		untrack()
		return stagedBlob{}, fmt.Errorf("create staging file: %w", err)
	}

	removeOnErr := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		untrack()
	}

	if resolvedSSE.Mode != storage.SSEModeNone {
		return b.stageEncryptedPayload(f, tmpPath, untrack, removeOnErr, body, declaredLen, res, validator, resolvedSSE)
	}

	shaH := sha256.New()
	md5H := md5.New() // #nosec G401 -- S3 ETag specification requires MD5
	writers := []io.Writer{f, shaH, md5H}
	if w := validator.Writer(); w != nil {
		writers = append(writers, w)
	}
	mw := io.MultiWriter(writers...)

	written, err := io.Copy(mw, res.BoundedReader(body))
	if err != nil {
		removeOnErr()
		return stagedBlob{}, err
	}
	if declaredLen >= 0 && written != declaredLen {
		removeOnErr()
		return stagedBlob{}, fmt.Errorf("%w: content length mismatch (declared %d, got %d)", storage.ErrInvalidArgument, declaredLen, written)
	}

	shaSum := shaH.Sum(nil)
	md5Sum := md5H.Sum(nil)
	checksumVals, err := validator.Verify(md5Sum, shaSum)
	if err != nil {
		removeOnErr()
		return stagedBlob{}, err
	}

	if !b.devMode {
		if err := f.Sync(); err != nil {
			removeOnErr()
			return stagedBlob{}, fmt.Errorf("sync staging file: %w", err)
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		untrack()
		return stagedBlob{}, fmt.Errorf("close staging file: %w", err)
	}

	sha256Hex := hex.EncodeToString(shaSum)
	md5Hex := hex.EncodeToString(md5Sum)
	prefix := sha256Hex[:2]
	shardDir := filepath.Join(b.dirs.CASBlobsDir(), prefix)

	return stagedBlob{
		tmpPath:    tmpPath,
		sha256Hex:  sha256Hex,
		md5Hex:     md5Hex,
		storageKey: prefix + "/" + sha256Hex,
		shardDir:   shardDir,
		blobPath:   filepath.Join(shardDir, sha256Hex),
		size:       written,
		storedSize: written,
		encoding:   sse.EncodingRaw,
		checksum:   checksumVals,
		untrack:    untrack,
	}, nil
}

func (b *Backend) stageEncryptedPayload(
	f *os.File,
	tmpPath string,
	untrack func(),
	removeOnErr func(),
	body io.Reader,
	declaredLen int64,
	res *quota.Reservation,
	validator *storage.ChecksumValidator,
	resolvedSSE storage.ResolvedSSE,
) (stagedBlob, error) {
	var (
		encKey  []byte
		isSSES3 = resolvedSSE.Mode == storage.SSEModeSSES3
	)
	if isSSES3 {
		if !b.keyRing.CanEncrypt() {
			removeOnErr()
			return stagedBlob{}, storage.ErrSSENotConfigured
		}
		dek, err := sse.GenerateDEK()
		if err != nil {
			removeOnErr()
			return stagedBlob{}, err
		}
		defer clear(dek)
		encKey = dek
	} else {
		encKey = make([]byte, len(resolvedSSE.CustomerKey))
		copy(encKey, resolvedSSE.CustomerKey)
		defer clear(encKey)
	}

	noncePrefix, err := sse.GenerateNoncePrefix()
	if err != nil {
		removeOnErr()
		return stagedBlob{}, err
	}
	noncePrefixB64, err := sse.EncodeNoncePrefix(noncePrefix)
	if err != nil {
		removeOnErr()
		return stagedBlob{}, err
	}

	plainSHAH := sha256.New()
	md5H := md5.New() // #nosec G401 -- S3 ETag specification requires MD5
	plainWriters := []io.Writer{plainSHAH, md5H}
	if w := validator.Writer(); w != nil {
		plainWriters = append(plainWriters, w)
	}
	plainTee := io.TeeReader(res.BoundedReader(body), io.MultiWriter(plainWriters...))

	cipherSHAH := sha256.New()
	cipherDst := io.MultiWriter(&physicalQuotaWriter{dst: f, res: res}, cipherSHAH)

	plainSize, cipherSize, err := sse.EncryptStream(cipherDst, plainTee, encKey, noncePrefix, sse.DefaultChunkSize)
	if err != nil {
		removeOnErr()
		return stagedBlob{}, err
	}
	if declaredLen >= 0 && plainSize != declaredLen {
		removeOnErr()
		return stagedBlob{}, fmt.Errorf("%w: content length mismatch (declared %d, got %d)", storage.ErrInvalidArgument, declaredLen, plainSize)
	}

	plainSHASum := plainSHAH.Sum(nil)
	md5Sum := md5H.Sum(nil)
	checksumVals, err := validator.Verify(md5Sum, plainSHASum)
	if err != nil {
		removeOnErr()
		return stagedBlob{}, err
	}

	if !b.devMode {
		if err := f.Sync(); err != nil {
			removeOnErr()
			return stagedBlob{}, fmt.Errorf("sync staging file: %w", err)
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		untrack()
		return stagedBlob{}, fmt.Errorf("close staging file: %w", err)
	}

	cipherSHA256Hex := hex.EncodeToString(cipherSHAH.Sum(nil))
	md5Hex := hex.EncodeToString(md5Sum)
	prefix := cipherSHA256Hex[:2]
	shardDir := filepath.Join(b.dirs.CASBlobsDir(), prefix)

	out := stagedBlob{
		tmpPath:    tmpPath,
		sha256Hex:  cipherSHA256Hex,
		md5Hex:     md5Hex,
		storageKey: prefix + "/" + cipherSHA256Hex,
		shardDir:   shardDir,
		blobPath:   filepath.Join(shardDir, cipherSHA256Hex),
		size:       plainSize,
		storedSize: cipherSize,
		encoding:   sse.EncodingRaw,
		checksum:   checksumVals,
		untrack:    untrack,
	}
	if isSSES3 {
		out.sseAlg = resolvedSSE.Algorithm
	} else {
		out.sseCustomerAlg = resolvedSSE.Algorithm
		out.sseCustomerKeyMD5Val = resolvedSSE.CustomerKeyMD5
	}

	// Non-empty encrypted payloads use aes256gcm-v1 keyed by sha256(ciphertext);
	// 0-byte encrypted payloads reference the canonical 0-byte blob with SSE metadata on objects.
	if plainSize > 0 {
		out.encoding = sse.EncodingAES256GCMv1
		out.chunkSize = sse.DefaultChunkSize
		out.noncePrefix = &noncePrefixB64
		if isSSES3 {
			wrapped, wrapErr := b.keyRing.WrapDEK(encKey, noncePrefix)
			if wrapErr != nil {
				out.cleanup()
				return stagedBlob{}, wrapErr
			}
			out.wrappedDEK = &wrapped
		} else {
			md5Copy := resolvedSSE.CustomerKeyMD5
			out.sseCustomerKeyMD5 = &md5Copy
		}
	}

	return out, nil
}

func encryptedPhysicalLength(contentLength int64, resolvedSSE storage.ResolvedSSE) int64 {
	if resolvedSSE.Mode == storage.SSEModeNone || contentLength <= 0 {
		return contentLength
	}
	enc := sse.EncryptedSize(contentLength, sse.DefaultChunkSize)
	if enc < contentLength {
		return math.MaxInt64
	}
	return enc
}

// physicalQuotaWriter ensures unknown-length encrypted streams reserve per-chunk GCM
// authentication tag overhead against physical disk caps and free-space floors before
// ciphertext bytes are written to disk.
type physicalQuotaWriter struct {
	dst     io.Writer
	res     *quota.Reservation
	written int64
}

func (w *physicalQuotaWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	target := w.written + int64(len(p))
	if excess := target - w.res.ReservedBytes(); excess > 0 {
		if err := w.res.ConsumePhysical(excess); err != nil {
			return 0, err
		}
	}
	n, err := w.dst.Write(p)
	w.written += int64(n)
	return n, err
}

func (b *Backend) ensureBlobOnDiskLocked(ctx context.Context, staged *stagedBlob) (bool, error) {
	type existingBlobStatus struct {
		CorruptedAt *time.Time `db:"corrupted_at"`
		Size        int64      `db:"size"`
		StoredSize  int64      `db:"stored_size"`
	}

	existing, err := db.SelectOne[existingBlobStatus](ctx, "SELECT corrupted_at, size, stored_size FROM blobs WHERE sha256 = ?", staged.sha256Hex)
	needWrite := false
	switch {
	case db.IsNotFound(err):
		needWrite = true
	case err != nil:
		return false, err
	case existing.CorruptedAt != nil || existing.Size != staged.size || existing.StoredSize != staged.storedSize:
		needWrite = true
	default:
		info, statErr := os.Stat(staged.blobPath)
		if statErr != nil || info.Size() != staged.storedSize {
			needWrite = true
		}
	}

	if !needWrite {
		_ = os.Remove(staged.tmpPath)
		staged.removed = true
		return false, nil
	}

	if err := os.MkdirAll(staged.shardDir, layout.DirMode); err != nil {
		return false, fmt.Errorf("create blob shard dir %s: %w", staged.shardDir, err)
	}
	// Clear read-only mode if healing an existing corrupted blob file before rename.
	if err := os.Chmod(staged.blobPath, layout.FileMode); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("clear read-only mode on %s: %w", staged.blobPath, err)
	}
	if err := os.Rename(staged.tmpPath, staged.blobPath); err != nil {
		return false, fmt.Errorf("promote staging blob %s: %w", staged.sha256Hex, err)
	}
	staged.removed = true

	if err := os.Chmod(staged.blobPath, blobFileMode); err != nil {
		return true, fmt.Errorf("chmod blob %s: %w", staged.sha256Hex, err)
	}
	if !b.devMode {
		if err := layout.SyncDir(staged.shardDir); err != nil {
			return true, fmt.Errorf("sync blob shard dir %s: %w", staged.shardDir, err)
		}
	}
	return true, nil
}

func (b *Backend) cleanupUncommittedBlobLocked(ctx context.Context, sha256Hex, blobPath string) {
	exists, err := db.SelectOne[int](ctx, "SELECT EXISTS(SELECT 1 FROM blobs WHERE sha256 = ?)", sha256Hex)
	if err != nil || exists != 0 {
		return
	}
	_ = layout.RemoveReadOnly(blobPath)
}

func (b *Backend) eagerUnlinkBlobs(ctx context.Context, refs []blobRef) error {
	if len(refs) == 0 {
		return nil
	}
	seen := make(map[int64]struct{}, len(refs))
	for _, ref := range refs {
		if ref.ID == 0 {
			continue
		}
		if _, ok := seen[ref.ID]; ok {
			continue
		}
		seen[ref.ID] = struct{}{}

		if err := b.eagerUnlinkSingleBlob(ctx, ref); err != nil {
			return err
		}
	}
	return nil
}

func (b *Backend) pinAndVerifySlices(ctx context.Context, slices []segmentSlice) ([]string, error) {
	shas := make([]string, 0, len(slices))
	for _, sl := range slices {
		shas = append(shas, sl.blob.SHA256)
	}
	pinned, ok := b.pins.Pin(shas)
	if !ok {
		return nil, fmt.Errorf("%w: source blob unlinked concurrently", storage.ErrCorruptedObject)
	}

	verified := make(map[string]struct{}, len(pinned))
	for _, sl := range slices {
		if _, done := verified[sl.blob.SHA256]; done {
			continue
		}
		blobPath, err := b.blobPathFromStorageKey(sl.blob.StorageKey)
		if err != nil {
			b.unpinBlobs(ctx, pinned)
			return nil, err
		}
		if _, err := os.Stat(blobPath); err != nil {
			b.unpinBlobs(ctx, pinned)
			if errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("%w: missing blob %s", storage.ErrCorruptedObject, sl.blob.SHA256)
			}
			return nil, fmt.Errorf("stat blob %s: %w", sl.blob.SHA256, err)
		}
		verified[sl.blob.SHA256] = struct{}{}
	}
	return pinned, nil
}

func (b *Backend) unpinBlobs(ctx context.Context, uniqueSHAs []string) {
	toUnlink := b.pins.Unpin(uniqueSHAs)
	if len(toUnlink) > 0 {
		_ = b.eagerUnlinkBlobs(context.WithoutCancel(ctx), toUnlink)
	}
}

func (b *Backend) eagerUnlinkSingleBlob(ctx context.Context, ref blobRef) error {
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
		return err
	}
	if !deleted {
		return nil
	}

	blobPath, err := b.blobPathFromStorageKey(ref.StorageKey)
	if err != nil {
		return err
	}
	if err := layout.RemoveReadOnly(blobPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove unreferenced blob %s: %w", ref.SHA256, err)
	}
	return nil
}
