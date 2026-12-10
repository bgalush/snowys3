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

	aad0 := sse.ChunkAAD(prefix, 0, false)
	want0 := "snowy-blob-v1\x00aes256gcm-v1\x00" + hex.EncodeToString(prefix) + "\x000\x000"
	if string(aad0) != want0 {
		t.Fatalf("ChunkAAD(0, false) = %q, want %q", aad0, want0)
	}
	aadFinal := sse.ChunkAAD(prefix, 42, true)
	wantFinal := "snowy-blob-v1\x00aes256gcm-v1\x00" + hex.EncodeToString(prefix) + "\x0042\x001"
	if string(aadFinal) != wantFinal {
		t.Fatalf("ChunkAAD(42, true) = %q, want %q", aadFinal, wantFinal)
	}

	nonce := sse.ChunkNonce(prefix, 0x01020304)
	if !bytes.Equal(nonce[:8], prefix) {
		t.Fatalf("nonce prefix = %x, want %x", nonce[:8], prefix)
	}
	if got := binary.BigEndian.Uint32(nonce[8:12]); got != 0x01020304 {
		t.Fatalf("nonce counter = %#x, want 0x01020304", got)
	}

	cs := sse.DefaultChunkSize
	cases := []struct {
		plain  int64
		cipher int64
	}{
		{0, 0},
		{1, 1 + sse.GCMTagSize},
		{int64(cs - 1), int64(cs - 1 + sse.GCMTagSize)},
		{int64(cs), int64(cs + sse.GCMTagSize)},
		{int64(cs + 1), int64(cs + sse.GCMTagSize + 1 + sse.GCMTagSize)},
		{int64(5 * cs), int64(5 * (cs + sse.GCMTagSize))},
	}
	for _, tc := range cases {
		if got := sse.EncryptedSize(tc.plain, cs); got != tc.cipher {
			t.Fatalf("EncryptedSize(%d, %d) = %d, want %d", tc.plain, cs, got, tc.cipher)
		}
	}
	if got := sse.EncryptedSize(-1, cs); got != 0 {
		t.Fatalf("EncryptedSize(-1) = %d, want 0", got)
	}
	if got := sse.EncryptedSize(10, 0); got != 0 {
		t.Fatalf("EncryptedSize(10, 0) = %d, want 0", got)
	}
}

func TestEncryptDecryptAndVerifyBoundaries(t *testing.T) {
	t.Parallel()
	key := randomBytes(t, sse.KeySize)
	defer clear(key)
	prefix := randomBytes(t, sse.NoncePrefixSize)

	cs := sse.DefaultChunkSize
	sizes := []int{
		0,
		1,
		17,
		cs - 1,
		cs,
		cs + 1,
		2 * cs,
		5*cs + 137,
	}

	for _, sz := range sizes {
		plain := randomBytes(t, sz)
		var cipherBuf bytes.Buffer

		// Use a non-aligned trickle reader to verify EOF lookahead under fragmented reads.
		src := &trickleReader{data: plain, step: 7919}
		pLen, cLen, err := sse.EncryptStream(&cipherBuf, src, key, prefix, cs)
		if err != nil {
			t.Fatalf("EncryptStream(size=%d): %v", sz, err)
		}
		if pLen != int64(sz) || cLen != sse.EncryptedSize(int64(sz), cs) || int64(cipherBuf.Len()) != cLen {
			t.Fatalf("size=%d: got (pLen=%d, cLen=%d, buf=%d), want (%d, %d)", sz, pLen, cLen, cipherBuf.Len(), sz, sse.EncryptedSize(int64(sz), cs))
		}

		// Full range read.
		rc, err := sse.NewRangeReader(bytes.NewReader(cipherBuf.Bytes()), pLen, cLen, key, prefix, cs, 0, pLen)
		if err != nil {
			t.Fatalf("NewRangeReader full(size=%d): %v", sz, err)
		}
		got, err := io.ReadAll(rc)
		if err != nil {
			t.Fatalf("ReadAll full(size=%d): %v", sz, err)
		}
		if err := rc.Close(); err != nil {
			t.Fatalf("Close full(size=%d): %v", sz, err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("full plaintext mismatch for size=%d", sz)
		}

		// VerifyEncryptedStream passes.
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

	const (
		chunkSize = 1024
		numChunks = 10
	)
	plain := randomBytes(t, chunkSize*numChunks)
	var cipherBuf bytes.Buffer
	pLen, cLen, err := sse.EncryptStream(&cipherBuf, bytes.NewReader(plain), key, prefix, chunkSize)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}

	// Read 50 bytes strictly inside chunk 6 (offset 6*1024 + 100).
	cra := &countingReaderAt{inner: bytes.NewReader(cipherBuf.Bytes())}
	offset := int64(6*chunkSize + 100)
	length := int64(50)

	rc, err := sse.NewRangeReader(cra, pLen, cLen, key, prefix, chunkSize, offset, length)
	if err != nil {
		t.Fatalf("NewRangeReader: %v", err)
	}
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	_ = rc.Close()

	if !bytes.Equal(got, plain[offset:offset+length]) {
		t.Fatal("range slice mismatch")
	}
	// Must have read ONLY 1 chunk (chunkSize + GCMTagSize bytes), not the whole 10-chunk blob!
	if cra.reads.Load() != 1 || cra.bytesRead.Load() != int64(chunkSize+sse.GCMTagSize) {
		t.Fatalf("expected O(1) single-chunk read (%d bytes), got reads=%d bytes=%d",
			chunkSize+sse.GCMTagSize, cra.reads.Load(), cra.bytesRead.Load())
	}

	// Verify Read after Close fails.
	var tmp [4]byte
	if _, err := rc.Read(tmp[:]); err == nil {
		t.Fatal("expected error reading from closed range reader")
	}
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

	assertFailsBoth := func(t *testing.T, name string, data []byte, usePLen, useCLen int64, useKey, usePrefix []byte) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			// VerifyEncryptedStream must reject.
			if err := sse.VerifyEncryptedStream(bytes.NewReader(data), usePLen, useCLen, useKey, usePrefix, chunkSize); err == nil {
				t.Fatalf("%s: VerifyEncryptedStream unexpectedly succeeded", name)
			}

			// NewRangeReader (constructor or ReadAll) must reject.
			rc, err := sse.NewRangeReader(bytes.NewReader(data), usePLen, useCLen, useKey, usePrefix, chunkSize, 0, usePLen)
			if err == nil {
				_, readErr := io.ReadAll(rc)
				_ = rc.Close()
				if readErr == nil {
					t.Fatalf("%s: NewRangeReader unexpectedly decrypted tampered stream", name)
				}
				if !errors.Is(readErr, sse.ErrDecryptFailed) {
					t.Fatalf("%s: NewRangeReader err = %v, want ErrDecryptFailed", name, readErr)
				}
			} else if !errors.Is(err, sse.ErrDecryptFailed) {
				t.Fatalf("%s: NewRangeReader init err = %v, want ErrDecryptFailed", name, err)
			}
		})
	}

	// 1. Bit flip in chunk 0 ciphertext.
	c1 := append([]byte(nil), cipherBytes...)
	c1[10] ^= 0x01
	assertFailsBoth(t, "bitflip_chunk0_ciphertext", c1, pLen, cLen, key, prefix)

	// 2. Bit flip in middle chunk ciphertext.
	c2 := append([]byte(nil), cipherBytes...)
	c2[chunkPhysSize+42] ^= 0x80
	assertFailsBoth(t, "bitflip_chunk1_ciphertext", c2, pLen, cLen, key, prefix)

	// 3. Bit flip in final chunk ciphertext.
	c3 := append([]byte(nil), cipherBytes...)
	c3[3*chunkPhysSize+10] ^= 0x04
	assertFailsBoth(t, "bitflip_final_ciphertext", c3, pLen, cLen, key, prefix)

	// 4. Bit flip in chunk 0 GCM tag.
	c4 := append([]byte(nil), cipherBytes...)
	c4[chunkPhysSize-1] ^= 0x01
	assertFailsBoth(t, "bitflip_chunk0_tag", c4, pLen, cLen, key, prefix)

	// 5. Bit flip in final chunk GCM tag.
	c5 := append([]byte(nil), cipherBytes...)
	c5[len(c5)-1] ^= 0x01
	assertFailsBoth(t, "bitflip_final_tag", c5, pLen, cLen, key, prefix)

	// 6. Swap chunk 0 and chunk 1 (defeated by chunk index in nonce & AAD).
	c6 := append([]byte(nil), cipherBytes...)
	copy(c6[:chunkPhysSize], cipherBytes[chunkPhysSize:2*chunkPhysSize])
	copy(c6[chunkPhysSize:2*chunkPhysSize], cipherBytes[:chunkPhysSize])
	assertFailsBoth(t, "swap_chunk0_chunk1", c6, pLen, cLen, key, prefix)

	// 7. Truncate 1 byte from final chunk (while keeping original metadata).
	c7 := append([]byte(nil), cipherBytes[:len(cipherBytes)-1]...)
	assertFailsBoth(t, "truncate_1_byte", c7, pLen, cLen, key, prefix)

	// 8. Truncate whole final chunk AND forge metadata to claim 3-chunk blob (defeated by isFinal AAD!).
	c8 := append([]byte(nil), cipherBytes[:3*chunkPhysSize]...)
	assertFailsBoth(t, "truncate_final_chunk_forged_length", c8, int64(3*chunkSize), int64(3*chunkPhysSize), key, prefix)

	// 9. Append extra trailing byte to ciphertext stream (VerifyEncryptedStream catches trailing bytes!).
	c9 := append(append([]byte(nil), cipherBytes...), 0x00)
	if err := sse.VerifyEncryptedStream(bytes.NewReader(c9), pLen, cLen, key, prefix, chunkSize); !errors.Is(err, sse.ErrCiphertextSizeMismatch) {
		t.Fatalf("append_trailing_byte: VerifyEncryptedStream err = %v, want ErrCiphertextSizeMismatch", err)
	}
	assertFailsBoth(t, "append_extra_byte_claimed_size", c9, pLen, cLen+1, key, prefix)

	// 10. Wrong DEK.
	wrongKey := append([]byte(nil), key...)
	wrongKey[0] ^= 0x01
	assertFailsBoth(t, "wrong_dek", cipherBytes, pLen, cLen, wrongKey, prefix)

	// 11. Wrong noncePrefix.
	wrongPrefix := append([]byte(nil), prefix...)
	wrongPrefix[7] ^= 0x01
	assertFailsBoth(t, "wrong_nonce_prefix", cipherBytes, pLen, cLen, key, wrongPrefix)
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
	if _, _, err := sse.EncryptStream(&buf, bytes.NewReader(nil), key[:16], prefix, 64); !errors.Is(err, sse.ErrInvalidDEK) {
		t.Fatalf("short key err = %v", err)
	}
	if _, _, err := sse.EncryptStream(&buf, bytes.NewReader(nil), key, prefix[:4], 64); !errors.Is(err, sse.ErrInvalidNoncePrefix) {
		t.Fatalf("short prefix err = %v", err)
	}
	if _, _, err := sse.EncryptStream(&buf, bytes.NewReader(nil), key, prefix, 0); !errors.Is(err, sse.ErrInvalidChunkSize) {
		t.Fatalf("zero chunkSize err = %v", err)
	}

	// Out-of-bounds ranges.
	if _, err := sse.NewRangeReader(bytes.NewReader(nil), 10, sse.EncryptedSize(10, 64), key, prefix, 64, -1, 5); !errors.Is(err, sse.ErrInvalidRange) {
		t.Fatalf("negative offset err = %v", err)
	}
	if _, err := sse.NewRangeReader(bytes.NewReader(nil), 10, sse.EncryptedSize(10, 64), key, prefix, 64, 5, 6); !errors.Is(err, sse.ErrInvalidRange) {
		t.Fatalf("range past EOF err = %v", err)
	}
	if _, err := sse.NewRangeReader(bytes.NewReader(nil), 10, sse.EncryptedSize(10, 64), key, prefix, 64, 11, 0); !errors.Is(err, sse.ErrInvalidRange) {
		t.Fatalf("offset past EOF err = %v", err)
	}

	// 0-byte VerifyEncryptedStream rejects non-empty trailing data.
	if err := sse.VerifyEncryptedStream(bytes.NewReader([]byte{1}), 0, 0, key, prefix, 64); !errors.Is(err, sse.ErrCiphertextSizeMismatch) {
		t.Fatalf("0-byte stream with extra byte err = %v", err)
	}
}

func TestRapidSeekableRangeRoundTrip(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(rt *rapid.T) {
		payloadLen := rapid.IntRange(0, 300*1024).Draw(rt, "payloadLen")
		chunkSize := rapid.SampledFrom([]int{1, 17, 64, 512, 4096, 16384, sse.DefaultChunkSize}).Draw(rt, "chunkSize")

		plain := make([]byte, payloadLen)
		if payloadLen > 0 {
			seed := rapid.Uint64().Draw(rt, "seed")
			// Deterministic fast fill derived from seed.
			x := seed | 1
			for i := range plain {
				x ^= x << 13
				x ^= x >> 7
				x ^= x << 17
				plain[i] = byte(x)
			}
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
		for i := 0; i < numRanges; i++ {
			offset := rapid.Int64Range(0, pLen).Draw(rt, "offset")
			length := rapid.Int64Range(0, pLen-offset).Draw(rt, "length")
			readBufSize := rapid.SampledFrom([]int{1, 7, 64, 4096, 65536}).Draw(rt, "readBufSize")

			rc, err := sse.NewRangeReader(readerAt, pLen, cLen, key, prefix, chunkSize, offset, length)
			if err != nil {
				rt.Fatalf("NewRangeReader(offset=%d, len=%d): %v", offset, length, err)
			}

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
					_ = rc.Close()
					rt.Fatalf("RangeReader.Read(offset=%d, len=%d): %v", offset, length, rErr)
				}
			}
			_ = rc.Close()

			want := plain[offset : offset+length]
			if !bytes.Equal(out.Bytes(), want) {
				rt.Fatalf("range [%d:%d] mismatch (got %d bytes, want %d)", offset, offset+length, out.Len(), len(want))
			}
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
	remain := f.failAfter - f.offset
	if remain > len(p) {
		remain = len(p)
	}
	if remain > len(f.data)-f.offset {
		remain = len(f.data) - f.offset
	}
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
	if !errors.Is(verifyErr, transientErr) {
		t.Fatalf("VerifyEncryptedStream transient I/O err = %v, want %v", verifyErr, transientErr)
	}
	if errors.Is(verifyErr, sse.ErrDecryptFailed) {
		t.Fatalf("VerifyEncryptedStream wrapped transient I/O error as ErrDecryptFailed: %v", verifyErr)
	}

	// Genuine truncation (EOF) MUST still map to ErrDecryptFailed.
	truncErr := sse.VerifyEncryptedStream(bytes.NewReader(cipherBuf.Bytes()[:64]), pLen, cLen, key, prefix, 128)
	if !errors.Is(truncErr, sse.ErrDecryptFailed) {
		t.Fatalf("VerifyEncryptedStream truncated err = %v, want ErrDecryptFailed", truncErr)
	}
}
