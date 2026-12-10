package memory

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

func memObjectSSEMode(obj storage.Object) storage.SSEMode {
	if obj.SSECustomerAlgorithm != storage.SSEAlgorithmNone {
		return storage.SSEModeSSEC
	}
	if obj.SSEAlgorithm != storage.SSEAlgorithmNone {
		return storage.SSEModeSSES3
	}
	return storage.SSEModeNone
}

func memUploadSSEMode(u storage.MultipartUpload) storage.SSEMode {
	if u.SSECustomerAlgorithm != storage.SSEAlgorithmNone {
		return storage.SSEModeSSEC
	}
	if u.SSEAlgorithm != storage.SSEAlgorithmNone {
		return storage.SSEModeSSES3
	}
	return storage.SSEModeNone
}

func canMemZeroCopySSE(srcMode, dstMode storage.SSEMode) bool {
	return (srcMode == storage.SSEModeNone && dstMode == storage.SSEModeNone) ||
		(srcMode == storage.SSEModeSSES3 && dstMode == storage.SSEModeSSES3)
}

func (b *Backend) validateObjectReadSSE(mo *memObject, custAlg storage.SSEAlgorithm, custKey []byte, custKeyMD5 string) error {
	if err := storage.ValidateReadSSECustomer(mo.obj.SSECustomerAlgorithm, mo.obj.SSECustomerKeyMD5, custAlg, custKey, custKeyMD5); err != nil {
		return err
	}
	if mo.obj.SSEAlgorithm != storage.SSEAlgorithmNone && !b.CanEncrypt() {
		// Only canonical 0-byte SSE-S3 objects (which reference the unencrypted 0-byte
		// raw blob with no wrappedDEK) remain readable without the master keyring.
		// Non-empty SSE-S3 objects must fail closed even if blob metadata is corrupt.
		if mo.obj.Size != 0 {
			return fmt.Errorf("%w: SSE-S3 secret key is not configured", storage.ErrCorruptedObject)
		}
		for _, seg := range mo.segments {
			if seg.size != 0 || (seg.blob != nil && (seg.blob.wrappedDEK != "" || seg.blob.encoding != storage.BlobEncodingRaw || seg.blob.size != 0)) {
				return fmt.Errorf("%w: SSE-S3 secret key is not configured", storage.ErrCorruptedObject)
			}
		}
	}
	return nil
}

type preparedMemBlob struct {
	sha256            string
	data              []byte
	size              int64
	storedSize        int64
	encoding          storage.BlobEncoding
	wrappedDEK        string
	chunkSize         int
	noncePrefix       []byte
	blobCustomerMD5   string
	sseAlg            storage.SSEAlgorithm
	sseCustomerAlg    storage.SSEAlgorithm
	sseCustomerKeyMD5 string
}

func (b *Backend) buildPreparedMemBlob(plain []byte, plainSHA256 []byte, resolvedSSE storage.ResolvedSSE) (preparedMemBlob, error) {
	plainSize := int64(len(plain))
	out := preparedMemBlob{
		sha256:     hex.EncodeToString(plainSHA256),
		data:       plain,
		size:       plainSize,
		storedSize: plainSize,
		encoding:   storage.BlobEncodingRaw,
	}
	if resolvedSSE.Mode == storage.SSEModeNone {
		return out, nil
	}

	isSSES3 := resolvedSSE.Mode == storage.SSEModeSSES3
	if isSSES3 {
		out.sseAlg = resolvedSSE.Algorithm
	} else {
		out.sseCustomerAlg = resolvedSSE.Algorithm
		out.sseCustomerKeyMD5 = resolvedSSE.CustomerKeyMD5
	}
	if plainSize == 0 {
		return out, nil
	}

	var encKey []byte
	if isSSES3 {
		if !b.CanEncrypt() {
			return preparedMemBlob{}, storage.ErrSSENotConfigured
		}
		dek, err := sse.GenerateDEK()
		if err != nil {
			return preparedMemBlob{}, err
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
		return preparedMemBlob{}, err
	}

	var cipherBuf bytes.Buffer
	cipherBuf.Grow(int(sse.EncryptedSize(plainSize, sse.DefaultChunkSize)))
	_, cipherSize, err := sse.EncryptStream(&cipherBuf, bytes.NewReader(plain), encKey, noncePrefix, sse.DefaultChunkSize)
	clear(plain)
	if err != nil {
		return preparedMemBlob{}, err
	}
	cipherBytes := cipherBuf.Bytes()
	cipherSHA := sha256.Sum256(cipherBytes)

	out.sha256 = hex.EncodeToString(cipherSHA[:])
	out.data = cipherBytes
	out.storedSize = cipherSize
	out.encoding = storage.BlobEncodingAES256GCMV1
	out.chunkSize = sse.DefaultChunkSize
	out.noncePrefix = noncePrefix
	if isSSES3 {
		wrapped, wrapErr := b.keyRing.WrapDEK(encKey, noncePrefix)
		if wrapErr != nil {
			return preparedMemBlob{}, wrapErr
		}
		out.wrappedDEK = wrapped
	} else {
		out.blobCustomerMD5 = resolvedSSE.CustomerKeyMD5
	}
	return out, nil
}

func (b *Backend) acquirePreparedBlobLocked(p preparedMemBlob) *memBlob {
	if existing, ok := b.blobs[p.sha256]; ok {
		existing.refCount++
		return existing
	}
	nb := &memBlob{
		sha256:            p.sha256,
		data:              p.data,
		size:              p.size,
		storedSize:        p.storedSize,
		encoding:          p.encoding,
		wrappedDEK:        p.wrappedDEK,
		chunkSize:         p.chunkSize,
		noncePrefix:       p.noncePrefix,
		sseCustomerKeyMD5: p.blobCustomerMD5,
		refCount:          1,
	}
	b.blobs[p.sha256] = nb
	b.globalMemUsed += p.storedSize
	return nb
}

func encryptedMemPhysicalLength(contentLength int64, resolvedSSE storage.ResolvedSSE) int64 {
	if resolvedSSE.Mode == storage.SSEModeNone || contentLength <= 0 {
		return contentLength
	}
	enc := sse.EncryptedSize(contentLength, sse.DefaultChunkSize)
	if enc < contentLength {
		return math.MaxInt64
	}
	return enc
}

func reserveMemEncryptedOverhead(res *quota.Reservation, declaredLen, plainLen int64, resolvedSSE storage.ResolvedSSE) error {
	if declaredLen >= 0 || resolvedSSE.Mode == storage.SSEModeNone || plainLen <= 0 {
		return nil
	}
	cipherLen := encryptedMemPhysicalLength(plainLen, resolvedSSE)
	if excess := cipherLen - res.ReservedBytes(); excess > 0 {
		return res.ConsumePhysical(excess)
	}
	return nil
}

func (b *Backend) acquireBlobLocked(shaHex string, data []byte, size int64) *memBlob {
	if existing, ok := b.blobs[shaHex]; ok {
		existing.refCount++
		return existing
	}
	nb := &memBlob{
		sha256:     shaHex,
		data:       data,
		size:       size,
		storedSize: size,
		encoding:   storage.BlobEncodingRaw,
		refCount:   1,
	}
	b.blobs[shaHex] = nb
	b.globalMemUsed += size
	return nb
}

func (b *Backend) releaseSegmentsLocked(segs []memSegment) {
	for _, seg := range segs {
		seg.blob.refCount--
		if seg.blob.refCount == 0 {
			delete(b.blobs, seg.blob.sha256)
			b.globalMemUsed -= seg.blob.storedSize
		}
	}
}

func sliceSegments(segs []memSegment, rangeStart, rangeLen int64) []memSegment {
	if rangeLen <= 0 {
		return nil
	}
	rangeEnd := rangeStart + rangeLen
	var out []memSegment
	var curOffset int64

	for _, seg := range segs {
		segEnd := curOffset + seg.size
		if seg.size > 0 && segEnd > rangeStart && curOffset < rangeEnd {
			ovStart := max(rangeStart, curOffset)
			ovEnd := min(rangeEnd, segEnd)
			out = append(out, memSegment{
				blob:       seg.blob,
				blobOffset: seg.blobOffset + (ovStart - curOffset),
				size:       ovEnd - ovStart,
			})
		}
		curOffset = segEnd
		if curOffset >= rangeEnd {
			break
		}
	}
	return out
}

func (b *Backend) computeSegmentsChecksum(alg storage.ChecksumAlgorithm, segs []memSegment) (string, error) {
	h, err := storage.NewChecksumHash(alg)
	if err != nil {
		return "", err
	}
	rc := b.newMemReader(segs, nil)
	defer func() { _ = rc.Close() }()
	if _, err := io.Copy(h, rc); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

type memReader struct {
	b           *Backend
	segs        []memSegment
	customerKey []byte
	idx         int
	cur         io.ReadCloser
	closed      bool
}

func (b *Backend) newMemReader(segs []memSegment, customerKey []byte) *memReader {
	var keyCopy []byte
	if len(customerKey) > 0 {
		keyCopy = make([]byte, len(customerKey))
		copy(keyCopy, customerKey)
	}
	return &memReader{
		b:           b,
		segs:        segs,
		customerKey: keyCopy,
	}
}

func (b *Backend) openMemSegmentRange(seg memSegment, customerKey []byte) (io.ReadCloser, error) {
	if seg.size <= 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	if seg.blob.encoding != storage.BlobEncodingAES256GCMV1 {
		return io.NopCloser(bytes.NewReader(seg.blob.data[seg.blobOffset : seg.blobOffset+seg.size])), nil
	}

	hasWrappedDEK := strings.TrimSpace(seg.blob.wrappedDEK) != ""
	hasCustomerMD5 := strings.TrimSpace(seg.blob.sseCustomerKeyMD5) != ""
	if hasWrappedDEK == hasCustomerMD5 {
		if hasWrappedDEK {
			return nil, fmt.Errorf("%w: encrypted memory blob has conflicting SSE-S3 and SSE-C metadata", storage.ErrCorruptedObject)
		}
		return nil, fmt.Errorf("%w: encrypted memory blob missing wrapped_dek and sse_customer_key_md5", storage.ErrCorruptedObject)
	}

	var key []byte
	if hasWrappedDEK {
		if !b.CanEncrypt() {
			return nil, fmt.Errorf("%w: SSE-S3 secret key is not configured", storage.ErrCorruptedObject)
		}
		dek, _, err := b.keyRing.UnwrapDEK(seg.blob.wrappedDEK, seg.blob.noncePrefix)
		if err != nil {
			return nil, fmt.Errorf("%w: unwrap DEK: %w", storage.ErrCorruptedObject, err)
		}
		defer clear(dek)
		key = dek
	} else {
		if len(customerKey) == 0 {
			return nil, storage.ErrSSECustomerKeyMissing
		}
		canonicalMD5, err := storage.ValidateCustomerKeyMaterial(storage.SSEAlgorithmAES256, customerKey, "")
		if err != nil || !sse.VerifyCustomerKeyMD5(seg.blob.sseCustomerKeyMD5, canonicalMD5) {
			return nil, storage.ErrSSECustomerKeyMismatch
		}
		key = make([]byte, len(customerKey))
		copy(key, customerKey)
		defer clear(key)
	}

	rr, err := sse.NewRangeReader(
		bytes.NewReader(seg.blob.data),
		seg.blob.size,
		seg.blob.storedSize,
		key,
		seg.blob.noncePrefix,
		seg.blob.chunkSize,
		seg.blobOffset,
		seg.size,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: open encrypted memory blob: %w", storage.ErrCorruptedObject, err)
	}
	return rr, nil
}

func (r *memReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		return 0, nil
	}

	for {
		if r.cur == nil {
			for r.idx < len(r.segs) && r.segs[r.idx].size == 0 {
				r.idx++
			}
			if r.idx >= len(r.segs) {
				clear(r.customerKey)
				r.customerKey = nil
				return 0, io.EOF
			}
			rc, err := r.b.openMemSegmentRange(r.segs[r.idx], r.customerKey)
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

func (r *memReader) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	var err error
	if r.cur != nil {
		err = r.cur.Close()
		r.cur = nil
	}
	clear(r.customerKey)
	r.customerKey = nil
	r.segs = nil
	return err
}
