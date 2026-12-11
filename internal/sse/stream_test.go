package sse_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"sync/atomic"
	"testing"

	"pgregory.net/rapid"

	"github.com/bgalush/snowys3/internal/sse"
)

type trickleReader struct {
	data []byte
	pos  int
	step int
}

func (r *trickleReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := r.step
	if n <= 0 {
		n = 1
	}
	if n > len(p) {
		n = len(p)
	}
	if n > len(r.data)-r.pos {
		n = len(r.data) - r.pos
	}
	copy(p[:n], r.data[r.pos:r.pos+n])
	r.pos += n
	return n, nil
}

type countingReaderAt struct {
	inner     *bytes.Reader
	reads     atomic.Int64
	bytesRead atomic.Int64
}

func (c *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.inner.ReadAt(p, off)
	c.reads.Add(1)
	c.bytesRead.Add(int64(n))
	return n, err
}

func TestChunkAADNonceAndEncryptedSize(t *testing.T) {
	t.Parallel()
	prefix := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}

	want0 := "snowy-blob-v1\x00aes256gcm-v1\x00" + hex.EncodeToString(prefix) + "\x000\x000"
	if got := string(sse.ChunkAAD(prefix, 0, false)); got != want0 {
		t.Fatalf("ChunkAAD(0, false) = %q, want %q", got, want0)
	}
	wantFinal := "snowy-blob-v1\x00aes256gcm-v1\x00" + hex.EncodeToString(prefix) + "\x0042\x001"
	if got := string(sse.ChunkAAD(prefix, 42, true)); got != wantFinal {
		t.Fatalf("ChunkAAD(42, true) = %q, want %q", got, wantFinal)
	}

	nonce := sse.ChunkNonce(prefix, 0x01020304)
	if !bytes.Equal(nonce[:8], prefix) {
		t.Fatalf("nonce prefix = %x, want %x", nonce[:8], prefix)
	}
	if got := binary.BigEndian.Uint32(nonce[8:12]); got != 0x01020304 {
		t.Fatalf("nonce counter = %#x, want 0x01020304", got)
	}

	cs := sse.DefaultChunkSize
	for _, tc := range []struct {
		plain  int64
		cs     int
		cipher int64
	}{
		{0, cs, 0},
		{1, cs, 1 + sse.GCMTagSize},
		{int64(cs - 1), cs, int64(cs - 1 + sse.GCMTagSize)},
		{int64(cs), cs, int64(cs + sse.GCMTagSize)},
		{int64(cs + 1), cs, int64(cs + sse.GCMTagSize + 1 + sse.GCMTagSize)},
		{int64(5 * cs), cs, int64(5 * (cs + sse.GCMTagSize))},
		{-1, cs, 0},
		{10, 0, 0},
	} {
		if got := sse.EncryptedSize(tc.plain, tc.cs); got != tc.cipher {
			t.Fatalf("EncryptedSize(%d, %d) = %d, want %d", tc.plain, tc.cs, got, tc.cipher)
		}
	}
}

func TestEncryptDecryptAndVerifyBoundaries(t *testing.T) {
	t.Parallel()
	key := randomBytes(t, sse.KeySize)
	defer clear(key)
	prefix := randomBytes(t, sse.NoncePrefixSize)

	cs := sse.DefaultChunkSize
	for _, sz := range []int{0, 1, 17, cs - 1, cs, cs + 1, 2 * cs, 5*cs + 137} {
		plain := randomBytes(t, sz)
		var cipherBuf bytes.Buffer

		// Non-aligned trickle reader verifies EOF lookahead under fragmented reads.
		pLen, cLen, err := sse.EncryptStream(&cipherBuf, &trickleReader{data: plain, step: 7919}, key, prefix, cs)
		if err != nil {
			t.Fatalf("EncryptStream(size=%d): %v", sz, err)
		}
		if pLen != int64(sz) || cLen != sse.EncryptedSize(int64(sz), cs) || int64(cipherBuf.Len()) != cLen {
			t.Fatalf("size=%d: got (pLen=%d, cLen=%d, buf=%d), want (%d, %d)", sz, pLen, cLen, cipherBuf.Len(), sz, sse.EncryptedSize(int64(sz), cs))
		}

		rc, err := sse.NewRangeReader(bytes.NewReader(cipherBuf.Bytes()), pLen, cLen, key, prefix, cs, 0, pLen)
		if err != nil {
			t.Fatalf("NewRangeReader full(size=%d): %v", sz, err)
		}
		got, err := io.ReadAll(rc)
		closeErr := rc.Close()
		if err != nil || closeErr != nil || !bytes.Equal(got, plain) {
			t.Fatalf("full range read(size=%d): readErr=%v closeErr=%v match=%v", sz, err, closeErr, bytes.Equal(got, plain))
		}

		if err := sse.VerifyEncryptedStream(bytes.NewReader(cipherBuf.Bytes()), pLen, cLen, key, prefix, cs); err != nil {
			t.Fatalf("VerifyEncryptedStream(size=%d): %v", sz, err)
		}
	}
}

func TestRangeReaderIsO1Seekable(t *testing.T) {
	t.Parallel()
	key := randomBytes(t, sse.KeySize)
	defer clear(key)
	prefix := randomBytes(t, sse.NoncePrefixSize)

	const chunkSize, numChunks = 1024, 10
	plain := randomBytes(t, chunkSize*numChunks)
	var cipherBuf bytes.Buffer
	pLen, cLen, err := sse.EncryptStream(&cipherBuf, bytes.NewReader(plain), key, prefix, chunkSize)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}

	// Read 50 bytes strictly inside chunk 6 (offset 6*1024 + 100).
	cra := &countingReaderAt{inner: bytes.NewReader(cipherBuf.Bytes())}
	offset, length := int64(6*chunkSize+100), int64(50)

	rc, err := sse.NewRangeReader(cra, pLen, cLen, key, prefix, chunkSize, offset, length)
	if err != nil {
		t.Fatalf("NewRangeReader: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, plain[offset:offset+length]) {
		t.Fatalf("range read failed: err=%v match=%v", err, bytes.Equal(got, plain[offset:offset+length]))
	}
	// Must have read ONLY 1 chunk (chunkSize + GCMTagSize bytes), not the whole 10-chunk blob!
	if cra.reads.Load() != 1 || cra.bytesRead.Load() != int64(chunkSize+sse.GCMTagSize) {
		t.Fatalf("expected O(1) single-chunk read (%d bytes), got reads=%d bytes=%d",
			chunkSize+sse.GCMTagSize, cra.reads.Load(), cra.bytesRead.Load())
	}

	var tmp [4]byte
	if _, err := rc.Read(tmp[:]); err == nil {
		t.Fatal("expected error reading from closed range reader")
	}
}

func assertTamperedStreamFails(t *testing.T, data []byte, usePLen, useCLen int64, useKey, usePrefix []byte, chunkSize int) {
	t.Helper()
	if err := sse.VerifyEncryptedStream(bytes.NewReader(data), usePLen, useCLen, useKey, usePrefix, chunkSize); err == nil {
		t.Fatal("VerifyEncryptedStream unexpectedly succeeded")
	}
	rc, err := sse.NewRangeReader(bytes.NewReader(data), usePLen, useCLen, useKey, usePrefix, chunkSize, 0, usePLen)
	if err == nil {
		_, err = io.ReadAll(rc)
		_ = rc.Close()
	}
	assertSSEErr(t, "NewRangeReader", err, sse.ErrDecryptFailed)
}

func TestAdversarialStreamTamperingRejected(t *testing.T) {
	t.Parallel()
	key := randomBytes(t, sse.KeySize)
	defer clear(key)
	prefix := randomBytes(t, sse.NoncePrefixSize)

	const chunkSize = 1024
	plain := randomBytes(t, 3*chunkSize+500) // 4 chunks (0, 1, 2 full; 3 partial)
	var origCipher bytes.Buffer
	pLen, cLen, err := sse.EncryptStream(&origCipher, bytes.NewReader(plain), key, prefix, chunkSize)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}
	cipherBytes := origCipher.Bytes()
	chunkPhysSize := chunkSize + sse.GCMTagSize

	cloneFlip := func(idx int, mask byte) []byte {
		cp := append([]byte(nil), cipherBytes...)
		cp[idx] ^= mask
		return cp
	}
	swapped := append([]byte(nil), cipherBytes...)
	copy(swapped[:chunkPhysSize], cipherBytes[chunkPhysSize:2*chunkPhysSize])
	copy(swapped[chunkPhysSize:2*chunkPhysSize], cipherBytes[:chunkPhysSize])

	appended := append(append([]byte(nil), cipherBytes...), 0x00)
	assertSSEErr(t, "append_trailing_byte",
		sse.VerifyEncryptedStream(bytes.NewReader(appended), pLen, cLen, key, prefix, chunkSize),
		sse.ErrCiphertextSizeMismatch)

	wrongKey := append([]byte(nil), key...)
	wrongKey[0] ^= 0x01
	wrongPrefix := append([]byte(nil), prefix...)
	wrongPrefix[7] ^= 0x01

	for _, tc := range []struct {
		name      string
		data      []byte
		usePLen   int64
		useCLen   int64
		useKey    []byte
		usePrefix []byte
	}{
		{"bitflip_chunk0_ciphertext", cloneFlip(10, 0x01), pLen, cLen, key, prefix},
		{"bitflip_chunk1_ciphertext", cloneFlip(chunkPhysSize+42, 0x80), pLen, cLen, key, prefix},
		{"bitflip_final_ciphertext", cloneFlip(3*chunkPhysSize+10, 0x04), pLen, cLen, key, prefix},
		{"bitflip_chunk0_tag", cloneFlip(chunkPhysSize-1, 0x01), pLen, cLen, key, prefix},
		{"bitflip_final_tag", cloneFlip(len(cipherBytes)-1, 0x01), pLen, cLen, key, prefix},
		{"swap_chunk0_chunk1", swapped, pLen, cLen, key, prefix},
		{"truncate_1_byte", append([]byte(nil), cipherBytes[:len(cipherBytes)-1]...), pLen, cLen, key, prefix},
		{"truncate_final_chunk_forged_length", append([]byte(nil), cipherBytes[:3*chunkPhysSize]...), int64(3 * chunkSize), int64(3 * chunkPhysSize), key, prefix},
		{"append_extra_byte_claimed_size", appended, pLen, cLen + 1, key, prefix},
		{"wrong_dek", cipherBytes, pLen, cLen, wrongKey, prefix},
		{"wrong_nonce_prefix", cipherBytes, pLen, cLen, key, wrongPrefix},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertTamperedStreamFails(t, tc.data, tc.usePLen, tc.useCLen, tc.useKey, tc.usePrefix, chunkSize)
		})
	}
}

func TestStreamValidationErrors(t *testing.T) {
	t.Parallel()
	key := randomBytes(t, sse.KeySize)
	defer clear(key)
	prefix := randomBytes(t, sse.NoncePrefixSize)

	var buf bytes.Buffer
	if _, _, err := sse.EncryptStream(nil, bytes.NewReader(nil), key, prefix, 64); err == nil {
		t.Fatal("expected error for nil dst")
	}
	if _, _, err := sse.EncryptStream(&buf, nil, key, prefix, 64); err == nil {
		t.Fatal("expected error for nil src")
	}
	_, _, err := sse.EncryptStream(&buf, bytes.NewReader(nil), key[:16], prefix, 64)
	assertSSEErr(t, "short key", err, sse.ErrInvalidDEK)
	_, _, err = sse.EncryptStream(&buf, bytes.NewReader(nil), key, prefix[:4], 64)
	assertSSEErr(t, "short prefix", err, sse.ErrInvalidNoncePrefix)
	_, _, err = sse.EncryptStream(&buf, bytes.NewReader(nil), key, prefix, 0)
	assertSSEErr(t, "zero chunkSize", err, sse.ErrInvalidChunkSize)

	encLen := sse.EncryptedSize(10, 64)
	for _, tc := range []struct {
		name           string
		offset, length int64
	}{
		{"negative offset", -1, 5},
		{"range past EOF", 5, 6},
		{"offset past EOF", 11, 0},
	} {
		_, err := sse.NewRangeReader(bytes.NewReader(nil), 10, encLen, key, prefix, 64, tc.offset, tc.length)
		assertSSEErr(t, tc.name, err, sse.ErrInvalidRange)
	}

	// 0-byte VerifyEncryptedStream rejects non-empty trailing data.
	assertSSEErr(t, "0-byte stream with extra byte",
		sse.VerifyEncryptedStream(bytes.NewReader([]byte{1}), 0, 0, key, prefix, 64),
		sse.ErrCiphertextSizeMismatch)
}

func fillDeterministicBytes(dst []byte, seed uint64) {
	x := seed | 1
	for i := range dst {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		dst[i] = byte(x)
	}
}

func assertSeekableRangeMatches(
	rt *rapid.T,
	readerAt io.ReaderAt,
	plain []byte,
	pLen, cLen int64,
	key, prefix []byte,
	chunkSize int,
	offset, length int64,
	readBufSize int,
) {
	rt.Helper()
	rc, err := sse.NewRangeReader(readerAt, pLen, cLen, key, prefix, chunkSize, offset, length)
	if err != nil {
		rt.Fatalf("NewRangeReader(offset=%d, len=%d): %v", offset, length, err)
	}
	defer func() { _ = rc.Close() }()

	var out bytes.Buffer
	buf := make([]byte, readBufSize)
	for {
		n, rErr := rc.Read(buf)
		if n > 0 {
			out.Write(buf[:n])
		}
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			rt.Fatalf("RangeReader.Read(offset=%d, len=%d): %v", offset, length, rErr)
		}
	}

	want := plain[offset : offset+length]
	if !bytes.Equal(out.Bytes(), want) {
		rt.Fatalf("range [%d:%d] mismatch (got %d bytes, want %d)", offset, offset+length, out.Len(), len(want))
	}
}

func TestRapidSeekableRangeRoundTrip(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(rt *rapid.T) {
		payloadLen := rapid.IntRange(0, 300*1024).Draw(rt, "payloadLen")
		chunkSize := rapid.SampledFrom([]int{1, 17, 64, 512, 4096, 16384, sse.DefaultChunkSize}).Draw(rt, "chunkSize")

		plain := make([]byte, payloadLen)
		if payloadLen > 0 {
			fillDeterministicBytes(plain, rapid.Uint64().Draw(rt, "seed"))
		}

		key := rapid.SliceOfN(rapid.Byte(), sse.KeySize, sse.KeySize).Draw(rt, "key")
		defer clear(key)
		prefix := rapid.SliceOfN(rapid.Byte(), sse.NoncePrefixSize, sse.NoncePrefixSize).Draw(rt, "prefix")

		var cipherBuf bytes.Buffer
		pLen, cLen, err := sse.EncryptStream(&cipherBuf, bytes.NewReader(plain), key, prefix, chunkSize)
		if err != nil {
			rt.Fatalf("EncryptStream: %v", err)
		}
		if pLen != int64(payloadLen) || cLen != sse.EncryptedSize(pLen, chunkSize) || int64(cipherBuf.Len()) != cLen {
			rt.Fatalf("size mismatch: pLen=%d cLen=%d buf=%d", pLen, cLen, cipherBuf.Len())
		}
		if err := sse.VerifyEncryptedStream(bytes.NewReader(cipherBuf.Bytes()), pLen, cLen, key, prefix, chunkSize); err != nil {
			rt.Fatalf("VerifyEncryptedStream: %v", err)
		}

		readerAt := bytes.NewReader(cipherBuf.Bytes())
		numRanges := rapid.IntRange(1, 8).Draw(rt, "numRanges")
		for range numRanges {
			offset := rapid.Int64Range(0, pLen).Draw(rt, "offset")
			length := rapid.Int64Range(0, pLen-offset).Draw(rt, "length")
			readBufSize := rapid.SampledFrom([]int{1, 7, 64, 4096, 65536}).Draw(rt, "readBufSize")
			assertSeekableRangeMatches(rt, readerAt, plain, pLen, cLen, key, prefix, chunkSize, offset, length, readBufSize)
		}
	})
}

type failingReader struct {
	data      []byte
	offset    int
	failAfter int
	err       error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if f.offset >= f.failAfter {
		return 0, f.err
	}
	remain := min(f.failAfter-f.offset, len(p), len(f.data)-f.offset)
	n := copy(p[:remain], f.data[f.offset:f.offset+remain])
	f.offset += n
	if f.offset >= f.failAfter {
		return n, f.err
	}
	return n, nil
}

func TestVerifyEncryptedStreamPropagatesTransientIOErrorsWithoutErrDecryptFailed(t *testing.T) {
	t.Parallel()
	key := randomBytes(t, sse.KeySize)
	defer clear(key)
	prefix := randomBytes(t, sse.NoncePrefixSize)

	plain := bytes.Repeat([]byte("transient-io-check-"), 200)
	var cipherBuf bytes.Buffer
	pLen, cLen, err := sse.EncryptStream(&cipherBuf, bytes.NewReader(plain), key, prefix, 128)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}

	transientErr := errors.New("simulated EIO")
	fr := &failingReader{data: cipherBuf.Bytes(), failAfter: 64, err: transientErr}
	verifyErr := sse.VerifyEncryptedStream(fr, pLen, cLen, key, prefix, 128)
	assertSSEErr(t, "transient I/O", verifyErr, transientErr)
	if errors.Is(verifyErr, sse.ErrDecryptFailed) {
		t.Fatalf("VerifyEncryptedStream wrapped transient I/O error as ErrDecryptFailed: %v", verifyErr)
	}

	// Genuine truncation (EOF) MUST still map to ErrDecryptFailed.
	truncErr := sse.VerifyEncryptedStream(bytes.NewReader(cipherBuf.Bytes()[:64]), pLen, cLen, key, prefix, 128)
	assertSSEErr(t, "truncated stream", truncErr, sse.ErrDecryptFailed)
}
