package sse

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
)

const (
	// EncodingRaw identifies unencrypted CAS/memory blobs.
	EncodingRaw = "raw"
	// EncodingAES256GCMv1 identifies seekable chunked AES-256-GCM encrypted blobs.
	EncodingAES256GCMv1 = "aes256gcm-v1"
	// DefaultChunkSize is the canonical plaintext chunk size (64 KiB) for aes256gcm-v1.
	DefaultChunkSize = 65536

	blobAADPrefix = "snowy-blob-v1\x00" + EncodingAES256GCMv1 + "\x00"
	maxChunks     = int64(math.MaxUint32) + 1
)

// ChunkAAD constructs the deterministic Associated Authenticated Data binding a chunk
// to its encoding format, unique blob nonce prefix, chunk index, and final-chunk flag.
func ChunkAAD(noncePrefix []byte, chunkIndex uint32, isFinal bool) []byte {
	finalFlag := "0"
	if isFinal {
		finalFlag = "1"
	}
	return []byte(blobAADPrefix + hex.EncodeToString(noncePrefix) + "\x00" + strconv.FormatUint(uint64(chunkIndex), 10) + "\x00" + finalFlag)
}

// ChunkNonce constructs the deterministic 12-byte AES-GCM nonce for a chunk:
// noncePrefix[0:8] || uint32_be(chunkIndex).
func ChunkNonce(noncePrefix []byte, chunkIndex uint32) [NonceSize]byte {
	var nonce [NonceSize]byte
	copy(nonce[:NoncePrefixSize], noncePrefix)
	binary.BigEndian.PutUint32(nonce[NoncePrefixSize:], chunkIndex)
	return nonce
}

// EncryptedSize computes the exact ciphertext byte length for a plaintext of
// plaintextSize bytes encrypted with chunkSize-byte AES-256-GCM chunks.
// A 0-byte plaintext produces 0 ciphertext bytes.
func EncryptedSize(plaintextSize int64, chunkSize int) int64 {
	if plaintextSize <= 0 || chunkSize <= 0 {
		return 0
	}
	cs := int64(chunkSize)
	fullChunks := plaintextSize / cs
	rem := plaintextSize % cs
	total := fullChunks * (cs + GCMTagSize)
	if rem > 0 {
		total += rem + GCMTagSize
	}
	return total
}

func chunkCountForPlaintext(plaintextSize int64, chunkSize int) (int64, error) {
	if plaintextSize < 0 {
		return 0, ErrCiphertextSizeMismatch
	}
	if plaintextSize == 0 {
		return 0, nil
	}
	if chunkSize <= 0 {
		return 0, ErrInvalidChunkSize
	}
	count := (plaintextSize-1)/int64(chunkSize) + 1
	if count > maxChunks {
		return 0, ErrChunkIndexOverflow
	}
	return count, nil
}

func chunkPlaintextLen(plaintextSize int64, chunkSize int, chunkIdx, totalChunks int64) int {
	if chunkIdx < totalChunks-1 {
		return chunkSize
	}
	rem := plaintextSize % int64(chunkSize)
	if rem == 0 {
		return chunkSize
	}
	return int(rem)
}

func toUint32ChunkIndex(chunkIdx int64) (uint32, error) {
	if chunkIdx < 0 || chunkIdx > math.MaxUint32 {
		return 0, ErrChunkIndexOverflow
	}
	return uint32(chunkIdx), nil
}

func newAES256GCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidDEK
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("sse: init aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("sse: init gcm: %w", err)
	}
	return aead, nil
}

// EncryptStream encrypts src to dst in O(chunkSize) memory using seekable chunked
// AES-256-GCM (aes256gcm-v1). A 1-byte lookahead guarantees the exact final non-empty
// chunk is authenticated with isFinal=true even on exact chunkSize boundaries.
// Zero-byte inputs write 0 bytes and return (0, 0, nil).
func EncryptStream(dst io.Writer, src io.Reader, key, noncePrefix []byte, chunkSize int) (plaintextSize, ciphertextSize int64, err error) {
	if dst == nil || src == nil {
		return 0, 0, errors.New("sse: dst and src must not be nil")
	}
	if len(noncePrefix) != NoncePrefixSize {
		return 0, 0, ErrInvalidNoncePrefix
	}
	if chunkSize <= 0 {
		return 0, 0, ErrInvalidChunkSize
	}

	aead, err := newAES256GCM(key)
	if err != nil {
		return 0, 0, err
	}

	// chunkSize + 1 bytes provides a 1-byte lookahead so EOF is detected before sealing.
	plainBuf := make([]byte, chunkSize+1)
	defer clear(plainBuf)
	cipherBuf := make([]byte, 0, chunkSize+GCMTagSize)
	defer clear(cipherBuf[:cap(cipherBuf)])

	pending := 0
	var chunkIndex uint32

	for {
		n, readErr := io.ReadFull(src, plainBuf[pending:])
		total := pending + n

		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return plaintextSize, ciphertextSize, readErr
		}

		isEOF := errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF)
		if isEOF {
			if total == 0 {
				return plaintextSize, ciphertextSize, nil
			}
			written, writeErr := sealAndWriteChunk(dst, aead, cipherBuf[:0], plainBuf[:total], noncePrefix, chunkIndex, true)
			if writeErr != nil {
				return plaintextSize, ciphertextSize, writeErr
			}
			plaintextSize += int64(total)
			ciphertextSize += int64(written)
			return plaintextSize, ciphertextSize, nil
		}

		// We filled chunkSize+1 bytes, so plainBuf[:chunkSize] is strictly non-final
		// and there is at least one subsequent chunk. Guard against uint32 overflow.
		if chunkIndex == math.MaxUint32 {
			return plaintextSize, ciphertextSize, ErrChunkIndexOverflow
		}

		written, writeErr := sealAndWriteChunk(dst, aead, cipherBuf[:0], plainBuf[:chunkSize], noncePrefix, chunkIndex, false)
		if writeErr != nil {
			return plaintextSize, ciphertextSize, writeErr
		}
		plaintextSize += int64(chunkSize)
		ciphertextSize += int64(written)

		plainBuf[0] = plainBuf[chunkSize]
		pending = 1
		chunkIndex++
	}
}

func sealAndWriteChunk(dst io.Writer, aead cipher.AEAD, dstBuf, plain, noncePrefix []byte, chunkIndex uint32, isFinal bool) (int, error) {
	nonce := ChunkNonce(noncePrefix, chunkIndex)
	aad := ChunkAAD(noncePrefix, chunkIndex, isFinal)
	sealed := aead.Seal(dstBuf, nonce[:], plain, aad)
	n, err := dst.Write(sealed)
	if err != nil {
		return n, err
	}
	if n != len(sealed) {
		return n, io.ErrShortWrite
	}
	return n, nil
}

// NewRangeReader returns an O(1) seekable io.ReadCloser decrypting plaintext bytes
// [offset, offset+length) directly from src using ReadAt. Only chunks overlapping
// the requested byte range are read and authenticated. Close zeroes internal buffers
// and does not close src.
func NewRangeReader(src io.ReaderAt, plaintextSize, ciphertextSize int64, key, noncePrefix []byte, chunkSize int, offset, length int64) (io.ReadCloser, error) {
	if len(noncePrefix) != NoncePrefixSize {
		return nil, ErrInvalidNoncePrefix
	}
	if chunkSize <= 0 {
		return nil, ErrInvalidChunkSize
	}
	aead, err := newAES256GCM(key)
	if err != nil {
		return nil, err
	}
	if plaintextSize < 0 || ciphertextSize < 0 {
		return nil, fmt.Errorf("%w: %w", ErrDecryptFailed, ErrCiphertextSizeMismatch)
	}
	if ciphertextSize != EncryptedSize(plaintextSize, chunkSize) {
		return nil, fmt.Errorf("%w: %w", ErrDecryptFailed, ErrCiphertextSizeMismatch)
	}
	if offset < 0 || length < 0 || offset > plaintextSize || length > plaintextSize-offset {
		return nil, ErrInvalidRange
	}

	totalChunks, err := chunkCountForPlaintext(plaintextSize, chunkSize)
	if err != nil {
		return nil, err
	}

	if length == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	if src == nil {
		return nil, errors.New("sse: src ReaderAt must not be nil")
	}

	firstChunk := offset / int64(chunkSize)
	firstOffset := int(offset % int64(chunkSize))

	var prefixCopy [NoncePrefixSize]byte
	copy(prefixCopy[:], noncePrefix)

	return &rangeReader{
		src:           src,
		aead:          aead,
		noncePrefix:   prefixCopy,
		plaintextSize: plaintextSize,
		chunkSize:     chunkSize,
		totalChunks:   totalChunks,
		firstChunk:    firstChunk,
		firstOffset:   firstOffset,
		nextChunk:     firstChunk,
		remaining:     length,
		cipherBuf:     make([]byte, chunkSize+GCMTagSize),
		plainBuf:      make([]byte, chunkSize),
	}, nil
}

type rangeReader struct {
	src           io.ReaderAt
	aead          cipher.AEAD
	noncePrefix   [NoncePrefixSize]byte
	plaintextSize int64
	chunkSize     int
	totalChunks   int64
	firstChunk    int64
	firstOffset   int
	nextChunk     int64
	remaining     int64

	cipherBuf []byte
	plainBuf  []byte
	bufPos    int
	bufLen    int
	closed    bool
}

func (r *rangeReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, errors.New("sse: range reader closed")
	}
	if r.remaining == 0 {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	if r.bufPos >= r.bufLen {
		if err := r.loadNextChunk(); err != nil {
			return 0, err
		}
	}

	avail := r.bufLen - r.bufPos
	toCopy := len(p)
	if toCopy > avail {
		toCopy = avail
	}
	if int64(toCopy) > r.remaining {
		toCopy = int(r.remaining)
	}

	n := copy(p, r.plainBuf[r.bufPos:r.bufPos+toCopy])
	r.bufPos += n
	r.remaining -= int64(n)
	return n, nil
}

func (r *rangeReader) loadNextChunk() error {
	if r.nextChunk >= r.totalChunks {
		return fmt.Errorf("%w: unexpected end of encrypted chunks", ErrDecryptFailed)
	}

	chunkIdx := r.nextChunk
	isFinal := chunkIdx == r.totalChunks-1
	plainLen := chunkPlaintextLen(r.plaintextSize, r.chunkSize, chunkIdx, r.totalChunks)
	cipherLen := plainLen + GCMTagSize
	physOffset := chunkIdx * int64(r.chunkSize+GCMTagSize)

	if err := readFullAt(r.src, r.cipherBuf[:cipherLen], physOffset); err != nil {
		return fmt.Errorf("%w: read chunk %d: %w", ErrDecryptFailed, chunkIdx, err)
	}

	idx32, err := toUint32ChunkIndex(chunkIdx)
	if err != nil {
		return err
	}
	nonce := ChunkNonce(r.noncePrefix[:], idx32)
	aad := ChunkAAD(r.noncePrefix[:], idx32, isFinal)

	decrypted, err := r.aead.Open(r.plainBuf[:0], nonce[:], r.cipherBuf[:cipherLen], aad)
	if err != nil {
		clear(r.plainBuf)
		return fmt.Errorf("%w: chunk %d authentication failed", ErrDecryptFailed, chunkIdx)
	}
	if len(decrypted) != plainLen {
		clear(r.plainBuf)
		return fmt.Errorf("%w: chunk %d unexpected plaintext length", ErrDecryptFailed, chunkIdx)
	}

	r.bufLen = plainLen
	if chunkIdx == r.firstChunk {
		r.bufPos = r.firstOffset
	} else {
		r.bufPos = 0
	}
	r.nextChunk++
	return nil
}

func (r *rangeReader) Close() error {
	if !r.closed {
		clear(r.plainBuf)
		clear(r.cipherBuf)
		r.closed = true
	}
	return nil
}

func readFullAt(src io.ReaderAt, buf []byte, off int64) error {
	total := 0
	for total < len(buf) {
		n, err := src.ReadAt(buf[total:], off+int64(total))
		total += n
		if err != nil {
			if errors.Is(err, io.EOF) && total == len(buf) {
				return nil
			}
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

// VerifyEncryptedStream decrypts and authenticates every chunk of src in O(chunkSize)
// memory without retaining plaintext. Used by the CAS bit-rot scrubber for SSE-S3 blobs.
func VerifyEncryptedStream(src io.Reader, plaintextSize, ciphertextSize int64, key, noncePrefix []byte, chunkSize int) error {
	if src == nil {
		return errors.New("sse: src must not be nil")
	}
	if len(noncePrefix) != NoncePrefixSize {
		return ErrInvalidNoncePrefix
	}
	if chunkSize <= 0 {
		return ErrInvalidChunkSize
	}
	aead, err := newAES256GCM(key)
	if err != nil {
		return err
	}
	if plaintextSize < 0 || ciphertextSize < 0 || ciphertextSize != EncryptedSize(plaintextSize, chunkSize) {
		return fmt.Errorf("%w: %w", ErrDecryptFailed, ErrCiphertextSizeMismatch)
	}

	totalChunks, err := chunkCountForPlaintext(plaintextSize, chunkSize)
	if err != nil {
		return err
	}

	cipherBuf := make([]byte, chunkSize+GCMTagSize)
	defer clear(cipherBuf)
	plainBuf := make([]byte, chunkSize)
	defer clear(plainBuf)

	for chunkIdx := int64(0); chunkIdx < totalChunks; chunkIdx++ {
		isFinal := chunkIdx == totalChunks-1
		plainLen := chunkPlaintextLen(plaintextSize, chunkSize, chunkIdx, totalChunks)
		cipherLen := plainLen + GCMTagSize

		if _, readErr := io.ReadFull(src, cipherBuf[:cipherLen]); readErr != nil {
			if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
				return fmt.Errorf("%w: truncated ciphertext at chunk %d", ErrDecryptFailed, chunkIdx)
			}
			return readErr
		}

		idx32, idxErr := toUint32ChunkIndex(chunkIdx)
		if idxErr != nil {
			return idxErr
		}
		nonce := ChunkNonce(noncePrefix, idx32)
		aad := ChunkAAD(noncePrefix, idx32, isFinal)

		decrypted, openErr := aead.Open(plainBuf[:0], nonce[:], cipherBuf[:cipherLen], aad)
		if openErr != nil || len(decrypted) != plainLen {
			return fmt.Errorf("%w: chunk %d authentication failed", ErrDecryptFailed, chunkIdx)
		}
	}

	// Ensure no trailing bytes exist beyond the authenticated ciphertext length.
	var extra [1]byte
	n, err := src.Read(extra[:])
	if n > 0 {
		return fmt.Errorf("%w: %w: trailing bytes after final chunk", ErrDecryptFailed, ErrCiphertextSizeMismatch)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}
