package storage_test

import (
	"crypto/md5" // #nosec G501 -- S3 Content-MD5 test verification
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
)

func runChecksumValidator(t *testing.T, spec storage.ChecksumSpec, payload []byte) (storage.ChecksumValues, error) {
	t.Helper()

	v, err := storage.NewChecksumValidator(spec)
	if err != nil {
		return storage.ChecksumValues{}, err
	}

	md5Hash := md5.New() // #nosec G401 -- S3 Content-MD5 test verification
	sha256Hash := sha256.New()
	writers := []io.Writer{md5Hash, sha256Hash}
	if w := v.Writer(); w != nil {
		writers = append(writers, w)
	}
	if _, err := io.MultiWriter(writers...).Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}

	return v.Verify(md5Hash.Sum(nil), sha256Hash.Sum(nil))
}

func TestChecksumValidatorKnownVectors(t *testing.T) {
	t.Parallel()
	payload := []byte("123456789")
	md5B64 := "JfnnlDI7RTiF9RgfG2JNCw=="

	cases := []struct {
		alg  storage.ChecksumAlgorithm
		want string
	}{
		{storage.ChecksumCRC32, "y/Q5Jg=="},
		{storage.ChecksumCRC32C, "4waSgw=="},
		{storage.ChecksumSHA1, "98O8HYCOBHMq32eZZczDTKeuNEE="},
		{storage.ChecksumSHA256, "FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU="},
		{storage.ChecksumCRC64NVME, "rosUhgp5mIg="},
	}

	for _, tc := range cases {
		t.Run(string(tc.alg), func(t *testing.T) {
			// Compute-only mode (Algorithm set, Expected empty) + Content-MD5 verification.
			got, err := runChecksumValidator(t, storage.ChecksumSpec{
				ContentMD5: md5B64,
				Algorithm:  tc.alg,
			}, payload)
			if err != nil {
				t.Fatalf("compute-only Verify(%s): %v", tc.alg, err)
			}
			if got.Algorithm != tc.alg || got.Value != tc.want {
				t.Fatalf("Verify(%s) = %+v, want {%s %s}", tc.alg, got, tc.alg, tc.want)
			}

			// Upfront Expected match (with lowercase input normalization).
			gotMatch, err := runChecksumValidator(t, storage.ChecksumSpec{
				Algorithm: storage.ChecksumAlgorithm(string(tc.alg)),
				Expected:  tc.want,
			}, payload)
			if err != nil {
				t.Fatalf("expected-match Verify(%s): %v", tc.alg, err)
			}
			if gotMatch.Value != tc.want {
				t.Fatalf("expected-match Value = %q, want %q", gotMatch.Value, tc.want)
			}

			// Upfront Expected mismatch -> ErrBadDigest.
			badBytes, err := base64.StdEncoding.DecodeString(tc.want)
			if err != nil {
				t.Fatalf("decode want: %v", err)
			}
			badBytes[0] ^= 0xff
			if _, err := runChecksumValidator(t, storage.ChecksumSpec{
				Algorithm: tc.alg,
				Expected:  base64.StdEncoding.EncodeToString(badBytes),
			}, payload); !errors.Is(err, storage.ErrBadDigest) {
				t.Fatalf("mismatch Verify(%s) err = %v, want ErrBadDigest", tc.alg, err)
			}
		})
	}
}

func TestChecksumValidatorContentMD5Errors(t *testing.T) {
	t.Parallel()
	payload := []byte("hello world")

	if _, err := storage.NewChecksumValidator(storage.ChecksumSpec{
		ContentMD5: "not-base64!!!",
	}); !errors.Is(err, storage.ErrInvalidDigest) {
		t.Fatalf("invalid base64 Content-MD5 err = %v, want ErrInvalidDigest", err)
	}

	if _, err := storage.NewChecksumValidator(storage.ChecksumSpec{
		ContentMD5: base64.StdEncoding.EncodeToString([]byte("short")),
	}); !errors.Is(err, storage.ErrInvalidDigest) {
		t.Fatalf("short Content-MD5 err = %v, want ErrInvalidDigest", err)
	}

	wrongMD5 := md5.Sum([]byte("different payload")) // #nosec G401 -- test data
	if _, err := runChecksumValidator(t, storage.ChecksumSpec{
		ContentMD5: base64.StdEncoding.EncodeToString(wrongMD5[:]),
	}, payload); !errors.Is(err, storage.ErrBadDigest) {
		t.Fatalf("mismatched Content-MD5 err = %v, want ErrBadDigest", err)
	}
}

func TestChecksumValidatorValidationErrors(t *testing.T) {
	t.Parallel()
	if _, err := storage.NewChecksumValidator(storage.ChecksumSpec{
		Algorithm: "MD5",
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("unsupported algorithm err = %v, want ErrInvalidArgument", err)
	}

	if _, err := storage.NewChecksumValidator(storage.ChecksumSpec{
		Expected: "y/Q5Jg==",
	}); !errors.Is(err, storage.ErrInvalidArgument) {
		t.Fatalf("expected without algorithm err = %v, want ErrInvalidArgument", err)
	}

	if _, err := storage.NewChecksumValidator(storage.ChecksumSpec{
		Algorithm: storage.ChecksumCRC32,
		Expected:  base64.StdEncoding.EncodeToString([]byte("too-long-for-crc32")),
	}); !errors.Is(err, storage.ErrInvalidDigest) {
		t.Fatalf("wrong length CRC32 err = %v, want ErrInvalidDigest", err)
	}
}

func TestChecksumValidatorDeferredTrailer(t *testing.T) {
	t.Parallel()
	payload := []byte("123456789")

	// Matching trailer with lowercase algorithm normalization.
	got, err := runChecksumValidator(t, storage.ChecksumSpec{
		Algorithm: storage.ChecksumCRC32C,
		ResolveTrailer: func() (storage.ChecksumTrailer, error) {
			return storage.ChecksumTrailer{
				Algorithm: "crc32c",
				Expected:  "4waSgw==",
			}, nil
		},
	}, payload)
	if err != nil {
		t.Fatalf("matching trailer Verify: %v", err)
	}
	if got.Algorithm != storage.ChecksumCRC32C || got.Value != "4waSgw==" {
		t.Fatalf("matching trailer result = %+v", got)
	}

	// Mismatched trailer -> ErrBadDigest.
	if _, err := runChecksumValidator(t, storage.ChecksumSpec{
		Algorithm: storage.ChecksumCRC32C,
		ResolveTrailer: func() (storage.ChecksumTrailer, error) {
			return storage.ChecksumTrailer{
				Algorithm: storage.ChecksumCRC32C,
				Expected:  "AAAAAA==",
			}, nil
		},
	}, payload); !errors.Is(err, storage.ErrBadDigest) {
		t.Fatalf("mismatched trailer err = %v, want ErrBadDigest", err)
	}

	// Trailer algorithm disagrees with declared algorithm -> ErrInvalidDigest.
	if _, err := runChecksumValidator(t, storage.ChecksumSpec{
		Algorithm: storage.ChecksumCRC32C,
		ResolveTrailer: func() (storage.ChecksumTrailer, error) {
			return storage.ChecksumTrailer{
				Algorithm: storage.ChecksumCRC32,
				Expected:  "y/Q5Jg==",
			}, nil
		},
	}, payload); !errors.Is(err, storage.ErrInvalidDigest) {
		t.Fatalf("trailer algorithm mismatch err = %v, want ErrInvalidDigest", err)
	}

	// Trailer returned without upfront Algorithm declaration -> ErrInvalidDigest.
	if _, err := runChecksumValidator(t, storage.ChecksumSpec{
		ResolveTrailer: func() (storage.ChecksumTrailer, error) {
			return storage.ChecksumTrailer{
				Algorithm: storage.ChecksumSHA256,
				Expected:  "FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU=",
			}, nil
		},
	}, payload); !errors.Is(err, storage.ErrInvalidDigest) {
		t.Fatalf("undeclared trailer err = %v, want ErrInvalidDigest", err)
	}

	// ResolveTrailer error propagated directly.
	sentinel := errors.New("missing declared trailer")
	if _, err := runChecksumValidator(t, storage.ChecksumSpec{
		Algorithm: storage.ChecksumCRC64NVME,
		ResolveTrailer: func() (storage.ChecksumTrailer, error) {
			return storage.ChecksumTrailer{}, sentinel
		},
	}, payload); !errors.Is(err, sentinel) {
		t.Fatalf("ResolveTrailer error = %v, want %v", err, sentinel)
	}
}

func TestChecksumValidatorCRC64NVMEEmptyAndIncremental(t *testing.T) {
	t.Parallel()
	// Empty payload: CRC-64/NVME of 0 bytes is 0x0000000000000000 -> "AAAAAAAAAAA=".
	gotEmpty, err := runChecksumValidator(t, storage.ChecksumSpec{
		Algorithm: storage.ChecksumCRC64NVME,
		Expected:  "AAAAAAAAAAA=",
	}, nil)
	if err != nil {
		t.Fatalf("empty CRC64NVME Verify: %v", err)
	}
	if gotEmpty.Algorithm != storage.ChecksumCRC64NVME || gotEmpty.Value != "AAAAAAAAAAA=" {
		t.Fatalf("empty CRC64NVME = %+v, want {CRC64NVME AAAAAAAAAAA=}", gotEmpty)
	}

	// Incremental multi-chunk Write() calls must match single-shot "123456789" ("rosUhgp5mIg=").
	v, err := storage.NewChecksumValidator(storage.ChecksumSpec{
		Algorithm: storage.ChecksumCRC64NVME,
		Expected:  "rosUhgp5mIg=",
	})
	if err != nil {
		t.Fatalf("NewChecksumValidator: %v", err)
	}

	md5Hash := md5.New() // #nosec G401 -- S3 Content-MD5 test verification
	sha256Hash := sha256.New()
	mw := io.MultiWriter(md5Hash, sha256Hash, v.Writer())
	for _, chunk := range [][]byte{[]byte("12"), {}, []byte("345"), []byte("6789")} {
		if _, err := mw.Write(chunk); err != nil {
			t.Fatalf("Write chunk %q: %v", chunk, err)
		}
	}

	gotInc, err := v.Verify(md5Hash.Sum(nil), sha256Hash.Sum(nil))
	if err != nil {
		t.Fatalf("incremental CRC64NVME Verify: %v", err)
	}
	if gotInc.Algorithm != storage.ChecksumCRC64NVME || gotInc.Value != "rosUhgp5mIg=" {
		t.Fatalf("incremental CRC64NVME = %+v, want {CRC64NVME rosUhgp5mIg=}", gotInc)
	}
}
