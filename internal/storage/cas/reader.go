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
// and returns a bounded ReadCloser over [offset, offset+length).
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
	ctx        context.Context
	store      *Backend
	slices     []segmentSlice
	pinnedSHAs []string
	idx        int
	cur        io.ReadCloser
	closed     bool
}

func newMultiSegmentReader(ctx context.Context, store *Backend, slices []segmentSlice) (io.ReadCloser, error) {
	if len(slices) == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	pinned, err := store.pinAndVerifySlices(ctx, slices)
	if err != nil {
		return nil, err
	}
	first, err := store.OpenRange(ctx, slices[0].blob, slices[0].blobOffset, slices[0].length)
	if err != nil {
		store.unpinBlobs(ctx, pinned)
		return nil, err
	}
	return &multiSegmentReader{
		ctx:        ctx,
		store:      store,
		slices:     slices,
		pinnedSHAs: pinned,
		cur:        first,
	}, nil
}

func (r *multiSegmentReader) releasePins() {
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
				r.releasePins()
				return 0, io.EOF
			}
			s := r.slices[r.idx]
			rc, err := r.store.OpenRange(r.ctx, s.blob, s.blobOffset, s.length)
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
				r.releasePins()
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
	r.releasePins()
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
