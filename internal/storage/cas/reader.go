package cas

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
)

type segmentSlice struct {
	blob       storage.Blob
	blobOffset int64
	length     int64
}

type segmentWithBlob struct {
	storage.ObjectSegment
	Blob storage.Blob
}

// OpenRange opens an immutable CAS blob on disk without acquiring any SQLite or digest locks
// and returns a bounded ReadCloser over [offset, offset+length). For aes256gcm-v1 blobs,
// it performs O(1) seekable AES-256-GCM decryption over only the overlapping 64 KiB chunk(s).
func (b *Backend) OpenRange(ctx context.Context, blob storage.Blob, offset, length int64) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if blob.CorruptedAt != nil {
		return nil, fmt.Errorf("%w: blob %s is flagged corrupted", storage.ErrCorruptedObject, blob.SHA256)
	}
	if offset < 0 || length < 0 || offset > blob.Size || length > blob.Size-offset {
		return nil, storage.ErrInvalidRange
	}

	if blob.Encoding == storage.BlobEncodingAES256GCMV1 {
		return b.openEncryptedRange(blob, offset, length)
	}
	if blob.Encoding != "" && blob.Encoding != storage.BlobEncodingRaw {
		return nil, fmt.Errorf("%w: unsupported blob encoding %q", storage.ErrCorruptedObject, blob.Encoding)
	}

	blobPath, err := b.blobPathFromStorageKey(blob.StorageKey)
	if err != nil {
		return nil, err
	}

	f, err := os.Open(blobPath) //nolint:gosec // G304: path validated inside CASBlobsDir
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: missing blob %s", storage.ErrCorruptedObject, blob.SHA256)
		}
		return nil, fmt.Errorf("open blob %s: %w", blob.SHA256, err)
	}

	if length == 0 {
		_ = f.Close()
		return io.NopCloser(bytes.NewReader(nil)), nil
	}

	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("seek blob %s: %w", blob.SHA256, err)
		}
	}

	return &rangeReadCloser{
		f:         f,
		remaining: length,
		sha256:    blob.SHA256,
	}, nil
}

func (b *Backend) openEncryptedRange(blob storage.Blob, offset, length int64) (io.ReadCloser, error) {
	if blob.NoncePrefix == nil {
		return nil, fmt.Errorf("%w: encrypted blob %s missing nonce_prefix", storage.ErrCorruptedObject, blob.SHA256)
	}
	noncePrefix, err := sse.DecodeNoncePrefix(*blob.NoncePrefix)
	if err != nil {
		return nil, fmt.Errorf("%w: encrypted blob %s invalid nonce_prefix: %w", storage.ErrCorruptedObject, blob.SHA256, err)
	}
	chunkSize := blob.ChunkSize
	if chunkSize <= 0 {
		return nil, fmt.Errorf("%w: encrypted blob %s invalid chunk_size %d", storage.ErrCorruptedObject, blob.SHA256, chunkSize)
	}

	hasWrappedDEK := blob.WrappedDEK != nil && strings.TrimSpace(*blob.WrappedDEK) != ""
	hasCustomerMD5 := blob.SSECustomerKeyMD5 != nil && strings.TrimSpace(*blob.SSECustomerKeyMD5) != ""
	if hasWrappedDEK == hasCustomerMD5 {
		if hasWrappedDEK {
			return nil, fmt.Errorf("%w: encrypted blob %s has conflicting SSE-S3 and SSE-C metadata", storage.ErrCorruptedObject, blob.SHA256)
		}
		return nil, fmt.Errorf("%w: encrypted blob %s missing wrapped_dek and sse_customer_key_md5", storage.ErrCorruptedObject, blob.SHA256)
	}

	var key []byte
	if hasWrappedDEK {
		if b.keyRing == nil || !b.keyRing.CanEncrypt() {
			if b.logger != nil {
				b.logger.Error("live SSE-S3 decrypt failed: secret key not configured", "blob_id", blob.ID, "blob_sha256", blob.SHA256)
			}
			return nil, fmt.Errorf("%w: SSE-S3 secret key is not configured", storage.ErrCorruptedObject)
		}
		dek, _, unwrapErr := b.keyRing.UnwrapDEK(*blob.WrappedDEK, noncePrefix)
		if unwrapErr != nil {
			if b.logger != nil {
				b.logger.Error("live SSE-S3 DEK unwrap failed", "blob_id", blob.ID, "blob_sha256", blob.SHA256, "error", unwrapErr)
			}
			return nil, fmt.Errorf("%w: unwrap DEK for blob %s: %w", storage.ErrCorruptedObject, blob.SHA256, unwrapErr)
		}
		defer clear(dek)
		key = dek
	} else {
		if len(blob.SSECustomerKey) == 0 {
			return nil, storage.ErrSSECustomerKeyMissing
		}
		canonicalMD5, valErr := storage.ValidateCustomerKeyMaterial(sse.AlgorithmAES256, blob.SSECustomerKey, "")
		if valErr != nil {
			return nil, storage.ErrSSECustomerKeyMismatch
		}
		if !sse.VerifyCustomerKeyMD5(*blob.SSECustomerKeyMD5, canonicalMD5) {
			return nil, storage.ErrSSECustomerKeyMismatch
		}
		key = make([]byte, len(blob.SSECustomerKey))
		copy(key, blob.SSECustomerKey)
		defer clear(key)
	}

	blobPath, err := b.blobPathFromStorageKey(blob.StorageKey)
	if err != nil {
		return nil, err
	}

	f, err := os.Open(blobPath) //nolint:gosec // G304: path validated inside CASBlobsDir
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: missing blob %s", storage.ErrCorruptedObject, blob.SHA256)
		}
		return nil, fmt.Errorf("open blob %s: %w", blob.SHA256, err)
	}

	if length == 0 {
		_ = f.Close()
		return io.NopCloser(bytes.NewReader(nil)), nil
	}

	rr, err := sse.NewRangeReader(f, blob.Size, blob.StoredSize, key, noncePrefix, chunkSize, offset, length)
	if err != nil {
		_ = f.Close()
		if errors.Is(err, sse.ErrInvalidRange) {
			return nil, storage.ErrInvalidRange
		}
		return nil, fmt.Errorf("%w: open encrypted blob %s: %w", storage.ErrCorruptedObject, blob.SHA256, err)
	}

	return &encryptedRangeReadCloser{
		f:      f,
		rr:     rr,
		sha256: blob.SHA256,
	}, nil
}

type encryptedRangeReadCloser struct {
	f      *os.File
	rr     io.ReadCloser
	sha256 string
	closed bool
}

func (r *encryptedRangeReadCloser) Read(p []byte) (int, error) {
	if r.closed {
		return 0, fs.ErrClosed
	}
	n, err := r.rr.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		if errors.Is(err, sse.ErrDecryptFailed) {
			return n, fmt.Errorf("%w: decrypt blob %s: %w", storage.ErrCorruptedObject, r.sha256, err)
		}
	}
	return n, err
}

func (r *encryptedRangeReadCloser) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	rrErr := r.rr.Close()
	fErr := r.f.Close()
	return errors.Join(rrErr, fErr)
}

func (b *Backend) blobPathFromStorageKey(storageKey string) (string, error) {
	rel := filepath.FromSlash(strings.TrimSpace(storageKey))
	if rel == "" || filepath.IsAbs(rel) {
		return "", fmt.Errorf("%w: invalid blob storage key %q", storage.ErrCorruptedObject, storageKey)
	}
	cleanRel := filepath.Clean(rel)
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: escaping blob storage key %q", storage.ErrCorruptedObject, storageKey)
	}
	return filepath.Join(b.dirs.CASBlobsDir(), cleanRel), nil
}

type rangeReadCloser struct {
	f         *os.File
	remaining int64
	sha256    string
	closed    bool
}

func (r *rangeReadCloser) Read(p []byte) (int, error) {
	if r.closed {
		return 0, fs.ErrClosed
	}
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}

	n, err := r.f.Read(p)
	r.remaining -= int64(n)
	if err == io.EOF && r.remaining > 0 {
		return n, fmt.Errorf("%w: truncated blob %s", storage.ErrCorruptedObject, r.sha256)
	}
	return n, err
}

func (r *rangeReadCloser) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	return r.f.Close()
}

type multiSegmentReader struct {
	ctx         context.Context
	store       *Backend
	slices      []segmentSlice
	pinnedSHAs  []string
	customerKey []byte
	idx         int
	cur         io.ReadCloser
	closed      bool
}

func newMultiSegmentReader(ctx context.Context, store *Backend, slices []segmentSlice, customerKey []byte) (io.ReadCloser, error) {
	if len(slices) == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	pinned, err := store.pinAndVerifySlices(ctx, slices)
	if err != nil {
		return nil, err
	}
	var clonedKey []byte
	if len(customerKey) > 0 {
		clonedKey = make([]byte, len(customerKey))
		copy(clonedKey, customerKey)
	}
	firstBlob := slices[0].blob
	firstBlob.SSECustomerKey = clonedKey
	first, err := store.OpenRange(ctx, firstBlob, slices[0].blobOffset, slices[0].length)
	if err != nil {
		clear(clonedKey)
		store.unpinBlobs(ctx, pinned)
		return nil, err
	}
	return &multiSegmentReader{
		ctx:         ctx,
		store:       store,
		slices:      slices,
		pinnedSHAs:  pinned,
		customerKey: clonedKey,
		cur:         first,
	}, nil
}

func (r *multiSegmentReader) releaseResources() {
	if len(r.customerKey) > 0 {
		clear(r.customerKey)
		r.customerKey = nil
	}
	if len(r.pinnedSHAs) == 0 {
		return
	}
	pins := r.pinnedSHAs
	r.pinnedSHAs = nil
	r.store.unpinBlobs(r.ctx, pins)
}

func (r *multiSegmentReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, fs.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}

	for {
		if r.cur == nil {
			if r.idx >= len(r.slices) {
				r.releaseResources()
				return 0, io.EOF
			}
			s := r.slices[r.idx]
			blob := s.blob
			blob.SSECustomerKey = r.customerKey
			rc, err := r.store.OpenRange(r.ctx, blob, s.blobOffset, s.length)
			if err != nil {
				return 0, err
			}
			r.cur = rc
		}

		n, err := r.cur.Read(p)
		if err == io.EOF {
			closeErr := r.cur.Close()
			r.cur = nil
			r.idx++
			if r.idx >= len(r.slices) {
				r.releaseResources()
			}
			if closeErr != nil {
				return n, closeErr
			}
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (r *multiSegmentReader) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	var err error
	if r.cur != nil {
		err = r.cur.Close()
		r.cur = nil
	}
	r.releaseResources()
	return err
}

func sliceSegmentsForRange(segments []segmentWithBlob, rangeStart, rangeLen int64) []segmentSlice {
	if rangeLen == 0 {
		if len(segments) > 0 {
			return []segmentSlice{{
				blob:       segments[0].Blob,
				blobOffset: segments[0].BlobOffset,
				length:     0,
			}}
		}
		return nil
	}

	rangeEnd := rangeStart + rangeLen
	slices := make([]segmentSlice, 0, len(segments))
	for _, seg := range segments {
		if seg.Size <= 0 {
			continue
		}
		segStart := seg.ByteOffset
		segEnd := seg.ByteOffset + seg.Size
		overlapStart := max(segStart, rangeStart)
		overlapEnd := min(segEnd, rangeEnd)
		if overlapStart >= overlapEnd {
			continue
		}
		slices = append(slices, segmentSlice{
			blob:       seg.Blob,
			blobOffset: seg.BlobOffset + (overlapStart - segStart),
			length:     overlapEnd - overlapStart,
		})
	}
	return slices
}
