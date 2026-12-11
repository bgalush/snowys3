package sigv4

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/models"
)

func FuzzSigV4Header(f *testing.F) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cred := newTestCredentialForFuzz()
	resolver := staticResolver(cred)

	f.Fuzz(func(t *testing.T, authHdr, reqURI, host, amzDate, contentSHA, secToken string) {
		req := httptest.NewRequest(http.MethodPut, "http://example.test/", nil)
		req.RequestURI = reqURI
		req.Host = host
		if authHdr != "" {
			req.Header.Set("Authorization", authHdr)
		}
		if amzDate != "" {
			req.Header.Set("X-Amz-Date", amzDate)
		}
		if contentSHA != "" {
			req.Header.Set("X-Amz-Content-Sha256", contentSHA)
		}
		if secToken != "" {
			req.Header.Set("X-Amz-Security-Token", secToken)
		}

		_, _ = DetectAuthMode(req)
		_, _ = ParseAuthHeader(req)
		vr, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: now})
		if err == nil && vr != nil {
			defer vr.Close()
			if vr.Mode != AuthHeader {
				t.Fatalf("VerifyHeader returned mode %v, want AuthHeader", vr.Mode)
			}
			if vr.Scope.Service != RequiredService {
				t.Fatalf("VerifyHeader accepted non-s3 service %q", vr.Scope.Service)
			}
		}
	})
}

func FuzzSigV4Presign(f *testing.F) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cred := newTestCredentialForFuzz()
	resolver := staticResolver(cred)

	f.Fuzz(func(t *testing.T, rawPath, rawQuery, host, authHdr string) {
		req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
		if rawQuery != "" {
			req.RequestURI = rawPath + "?" + rawQuery
		} else {
			req.RequestURI = rawPath
		}
		req.Host = host
		if authHdr != "" {
			req.Header.Set("Authorization", authHdr)
		}

		_, _ = DetectAuthMode(req)
		sig, parseErr := ParsePresigned(req)
		if parseErr == nil {
			if sig.Expires < time.Second || sig.Expires > MaxPresignExpiresSeconds*time.Second {
				t.Fatalf("ParsePresigned accepted out-of-range expires %v", sig.Expires)
			}
			if sig.Scope.Service != RequiredService {
				t.Fatalf("ParsePresigned accepted non-s3 service %q", sig.Scope.Service)
			}
		}
		vr, err := VerifyPresigned(context.Background(), req, resolver, VerifyOptions{Now: now})
		if err == nil && vr != nil {
			defer vr.Close()
			if vr.Mode != AuthPresigned || vr.PayloadMode != PayloadUnsigned {
				t.Fatalf("unexpected presigned VerifiedRequest: %+v", vr)
			}
		}
	})
}

func fuzzChunkedConfig(modeSel uint8, decodedLen int64, amzDate string, scope Scope, seedSig string) ChunkedConfig {
	var (
		mode     PayloadMode
		trailers []string
	)
	switch modeSel % 3 {
	case 0:
		mode = PayloadStreamingSigned
	case 1:
		mode = PayloadStreamingSignedTrailer
		trailers = []string{"x-amz-checksum-crc32c"}
	default:
		mode = PayloadStreamingUnsignedTrailer
		trailers = []string{"x-amz-checksum-crc32c"}
	}
	decodedLen = min(max(decodedLen, -1), 1<<20)
	return ChunkedConfig{
		Mode:                 mode,
		AmzDate:              amzDate,
		Scope:                scope,
		SeedSignature:        seedSig,
		Secret:               []byte(awsTestSecretKey),
		DeclaredTrailers:     trailers,
		DecodedContentLength: decodedLen,
	}
}

func verifyChunkedInvariants(t *testing.T, cr *ChunkReader, decodedLen int64) {
	t.Helper()
	data, readErr := io.ReadAll(io.LimitReader(cr, 2<<20))
	if readErr != nil {
		if _, err := cr.ResolveTrailer(); err == nil {
			t.Fatalf("ResolveTrailer succeeded after stream error %v", readErr)
		}
		return
	}
	if cr.BytesDecoded() != int64(len(data)) {
		t.Fatalf("BytesDecoded=%d != len(data)=%d", cr.BytesDecoded(), len(data))
	}
	if decodedLen >= 0 && cr.BytesDecoded() != decodedLen {
		t.Fatalf("accepted decoded len %d != expected %d", cr.BytesDecoded(), decodedLen)
	}
	if _, err := cr.ResolveTrailer(); err != nil {
		t.Fatalf("ResolveTrailer after clean EOF failed: %v", err)
	}
}

func FuzzAWSChunked(f *testing.F) {
	amzDate := "20261206T120000Z"
	scope := Scope{Date: "20261206", Region: awsTestRegion, Service: RequiredService}
	seedSig := strings.Repeat("a", 64)

	f.Fuzz(func(t *testing.T, wire []byte, modeSel uint8, decodedLen int64) {
		cfg := fuzzChunkedConfig(modeSel, decodedLen, amzDate, scope, seedSig)
		cr, err := NewChunkReader(bytes.NewReader(wire), cfg)
		if err != nil {
			return
		}
		defer func() { _ = cr.Close() }()
		verifyChunkedInvariants(t, cr, cfg.DecodedContentLength)
	})
}

func FuzzPostPolicy(f *testing.F) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cred := newTestCredentialForFuzz()
	resolver := staticResolver(cred)

	f.Fuzz(func(t *testing.T, rawMultipart []byte, contentType, rawPolicyJSON, filename, redirect string) {
		// Fuzz direct JSON policy parser, filename sanitizer, and redirect validator.
		_, _ = parsePostPolicyJSON([]byte(rawPolicyJSON))
		_, _ = decodeAndParsePostPolicy(base64.StdEncoding.EncodeToString([]byte(rawPolicyJSON)))
		if clean, err := SanitizePostFilename(filename); err == nil {
			if clean == "" || clean == "." || clean == ".." || strings.ContainsAny(clean, "/\\\x00\r\n") {
				t.Fatalf("SanitizePostFilename(%q) returned unsafe %q", filename, clean)
			}
		}
		if err := ValidateRedirectURL(redirect); err == nil {
			if strings.ContainsAny(redirect, "\r\n\x00") {
				t.Fatalf("ValidateRedirectURL(%q) accepted control chars", redirect)
			}
		}

		// Fuzz full multipart streaming POST parser.
		req := httptest.NewRequest(http.MethodPost, "http://s3.local/uploads", bytes.NewReader(rawMultipart))
		req.Header.Set("Content-Type", contentType)
		up, err := ParseAndVerifyPostStream(context.Background(), req, "uploads", resolver, PostPolicyOptions{
			Now:            now,
			RemainingQuota: 1024,
		})
		if err == nil && up != nil {
			defer func() { _ = up.File.Close() }()
			_, _ = io.ReadAll(io.LimitReader(up.File, 4096))
		}
	})
}

func newTestCredentialForFuzz() *s3auth.Credential {
	codec, err := s3auth.NewSecretCodec(false, "")
	if err != nil {
		panic(err)
	}
	stored, err := codec.EncodeSecret(awsTestAccessKey, 1, awsTestSecretKey)
	if err != nil {
		panic(err)
	}
	return s3auth.NewCredential(models.S3Credential{
		ID:              1,
		UserID:          1,
		AccessKeyID:     awsTestAccessKey,
		SecretAccessKey: stored,
	}, models.User{
		ID:       1,
		Username: "fuzz",
		Role:     models.RoleAdmin,
	}, codec)
}
