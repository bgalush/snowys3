package sigv4

import (
	"bytes"
	"context"
	"crypto/md5"  // #nosec G501 -- S3 Content-MD5/ETag verification in unit tests
	"crypto/sha1" // #nosec G505 -- S3 Additional Checksum SHA1 test vector
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"hash/crc64"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

const (
	awsTestAccessKey = "AKIAIOSFODNN7EXAMPLE"
	awsTestSecretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	awsTestRegion    = "us-east-1"
)

func newTestCredential(t *testing.T, accessKey, secret string, sessionToken *string, encrypted bool) *s3auth.Credential {
	t.Helper()
	var (
		codec *s3auth.SecretCodec
		err   error
	)
	if encrypted {
		codec, err = s3auth.NewSecretCodec(true, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	} else {
		codec, err = s3auth.NewSecretCodec(false, "")
	}
	if err != nil {
		t.Fatalf("NewSecretCodec: %v", err)
	}
	stored, err := codec.EncodeSecret(accessKey, 42, secret)
	if err != nil {
		t.Fatalf("EncodeSecret: %v", err)
	}
	var storedToken *string
	if sessionToken != nil && *sessionToken != "" {
		encTok, tokErr := codec.EncodeSessionToken(accessKey, 42, *sessionToken)
		if tokErr != nil {
			t.Fatalf("EncodeSessionToken: %v", tokErr)
		}
		storedToken = &encTok
	}
	return s3auth.NewCredential(models.S3Credential{
		ID:              1,
		UserID:          42,
		AccessKeyID:     accessKey,
		SecretAccessKey: stored,
		SessionToken:    storedToken,
	}, models.User{
		ID:       42,
		Username: "tester",
		Role:     models.RoleAdmin,
	}, codec)
}

func staticResolver(creds ...*s3auth.Credential) CredentialResolver {
	byKey := make(map[string]*s3auth.Credential, len(creds))
	for _, c := range creds {
		byKey[c.Model.AccessKeyID] = c
	}
	return CredentialResolverFunc(func(_ context.Context, accessKeyID string) (*s3auth.Credential, error) {
		if c, ok := byKey[accessKeyID]; ok {
			return c, nil
		}
		return nil, s3auth.ErrInvalidAccessKeyID
	})
}

func signTestRequest(t *testing.T, r *http.Request, accessKey, secret, region string, amzTime time.Time, payloadHash string, signedHeaders []string) string {
	t.Helper()
	amzDate := amzTime.UTC().Format(ISO8601BasicFormat)
	scope := Scope{Date: amzTime.UTC().Format(DateScopeFormat), Region: region, Service: RequiredService}
	r.Header.Set("X-Amz-Date", amzDate)
	r.Header.Set("X-Amz-Content-Sha256", payloadHash)

	_, rawQuery := extractRawPathAndQuery(r)
	cq, err := CanonicalQueryString(rawQuery, "")
	if err != nil {
		t.Fatalf("CanonicalQueryString: %v", err)
	}
	ch, err := CanonicalHeaders(r, signedHeaders)
	if err != nil {
		t.Fatalf("CanonicalHeaders: %v", err)
	}
	shRaw := strings.Join(signedHeaders, ";")
	cr := BuildCanonicalRequest(r.Method, CanonicalURI(r), cq, ch, shRaw, payloadHash)
	sts := BuildStringToSign(Algorithm, amzDate, scope, sha256Hex([]byte(cr)))
	kSigning := deriveSigningKey([]byte(secret), scope)
	defer clear(kSigning)
	sig := hex.EncodeToString(hmacSHA256(kSigning, []byte(sts)))
	r.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		Algorithm, accessKey, scope.String(), shRaw, sig))
	return sig
}

func buildSignedChunkedStream(
	amzDate string,
	scope Scope,
	secret string,
	seedSig string,
	chunks [][]byte,
	trailers map[string]string,
	withTrailers bool,
) []byte {
	kSigning := deriveSigningKey([]byte(secret), scope)
	defer clear(kSigning)

	prevSig := seedSig
	var buf bytes.Buffer
	for _, chunk := range chunks {
		chunkSig := hex.EncodeToString(computeChunkSignature(kSigning, amzDate, scope, prevSig, sha256Hex(chunk)))
		fmt.Fprintf(&buf, "%x;chunk-signature=%s\r\n", len(chunk), chunkSig)
		buf.Write(chunk)
		buf.WriteString("\r\n")
		prevSig = chunkSig
	}

	zeroSig := hex.EncodeToString(computeChunkSignature(kSigning, amzDate, scope, prevSig, EmptyPayloadSHA256))
	fmt.Fprintf(&buf, "0;chunk-signature=%s\r\n", zeroSig)
	if withTrailers {
		canonicalTrailers := formatCanonicalTrailers(trailers)
		trailerSig := hex.EncodeToString(computeTrailerSignature(kSigning, amzDate, scope, zeroSig, canonicalTrailers))
		for k, v := range trailers {
			fmt.Fprintf(&buf, "%s:%s\r\n", k, v)
		}
		fmt.Fprintf(&buf, "x-amz-trailer-signature:%s\r\n", trailerSig)
	}
	buf.WriteString("\r\n")
	return buf.Bytes()
}

func buildUnsignedChunkedStream(chunks [][]byte, trailers map[string]string) []byte {
	var buf bytes.Buffer
	for _, chunk := range chunks {
		fmt.Fprintf(&buf, "%x\r\n", len(chunk))
		buf.Write(chunk)
		buf.WriteString("\r\n")
	}
	buf.WriteString("0\r\n")
	for k, v := range trailers {
		fmt.Fprintf(&buf, "%s:%s\r\n", k, v)
	}
	buf.WriteString("\r\n")
	return buf.Bytes()
}

func TestOfficialAWSSigV4TestVectors(t *testing.T) {
	t.Parallel()
	cred := newTestCredential(t, awsTestAccessKey, awsTestSecretKey, nil, false)
	resolver := staticResolver(cred)
	baseTime := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)

	t.Run("GET Object", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://examplebucket.s3.amazonaws.com/test.txt", nil)
		req.Header.Set("Range", "bytes=0-9")
		req.Header.Set("x-amz-content-sha256", EmptyPayloadSHA256)
		req.Header.Set("x-amz-date", "20130524T000000Z")
		req.Header.Set("Authorization",
			"AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "+
				"SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, "+
				"Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41")

		vr, err := VerifyRequest(context.Background(), req, resolver, VerifyOptions{Now: baseTime})
		if err != nil {
			t.Fatalf("VerifyRequest GET Object failed: %v", err)
		}
		defer vr.Close()
		if vr.Mode != AuthHeader || vr.AccessKeyID != awsTestAccessKey || vr.PayloadMode != PayloadHexSHA256 {
			t.Fatalf("unexpected VerifiedRequest: %+v", vr)
		}
	})

	t.Run("PUT Object raw and pre-encoded URI", func(t *testing.T) {
		const payload = "Welcome to Amazon S3."
		const wantHash = "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
		const wantAuth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " +
			"SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, " +
			"Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"

		for _, rawURI := range []string{"/test$file.text", "/test%24file.text"} {
			req := httptest.NewRequest(http.MethodPut, "http://examplebucket.s3.amazonaws.com/test%24file.text", strings.NewReader(payload))
			req.RequestURI = rawURI
			req.Header.Set("Date", "Fri, 24 May 2013 00:00:00 GMT")
			req.Header.Set("x-amz-date", "20130524T000000Z")
			req.Header.Set("x-amz-storage-class", "REDUCED_REDUNDANCY")
			req.Header.Set("x-amz-content-sha256", wantHash)
			req.Header.Set("Authorization", wantAuth)

			vr, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: baseTime})
			if err != nil {
				t.Fatalf("VerifyHeader(%q) failed: %v", rawURI, err)
			}
			body, resolveTrailer, err := vr.WrapBody(req.Body)
			if err != nil {
				t.Fatalf("WrapBody(%q) failed: %v", rawURI, err)
			}
			if resolveTrailer != nil {
				t.Fatalf("expected nil resolveTrailer for hex SHA-256 payload")
			}
			got, err := io.ReadAll(body)
			_ = body.Close()
			if err != nil || string(got) != payload {
				t.Fatalf("ReadAll(%q) = (%q, %v), want (%q, nil)", rawURI, got, err, payload)
			}
		}
	})

	t.Run("GET Bucket List Objects", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J", nil)
		req.Header.Set("x-amz-content-sha256", EmptyPayloadSHA256)
		req.Header.Set("x-amz-date", "20130524T000000Z")
		req.Header.Set("Authorization",
			"AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "+
				"SignedHeaders=host;x-amz-content-sha256;x-amz-date, "+
				"Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7")

		vr, err := VerifyRequest(context.Background(), req, resolver, VerifyOptions{Now: baseTime})
		if err != nil {
			t.Fatalf("VerifyRequest List Objects failed: %v", err)
		}
		vr.Close()
	})

	t.Run("GET Bucket Lifecycle (valueless query param)", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://examplebucket.s3.amazonaws.com/?lifecycle", nil)
		req.Header.Set("x-amz-content-sha256", EmptyPayloadSHA256)
		req.Header.Set("x-amz-date", "20130524T000000Z")
		req.Header.Set("Authorization",
			"AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "+
				"SignedHeaders=host;x-amz-content-sha256;x-amz-date, "+
				"Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543")

		vr, err := VerifyRequest(context.Background(), req, resolver, VerifyOptions{Now: baseTime})
		if err != nil {
			t.Fatalf("VerifyRequest GET Bucket Lifecycle failed: %v", err)
		}
		vr.Close()
	})

	t.Run("Presigned URL GET Object", func(t *testing.T) {
		target := "http://examplebucket.s3.amazonaws.com/test.txt" +
			"?X-Amz-Algorithm=AWS4-HMAC-SHA256" +
			"&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request" +
			"&X-Amz-Date=20130524T000000Z" +
			"&X-Amz-Expires=86400" +
			"&X-Amz-SignedHeaders=host" +
			"&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
		req := httptest.NewRequest(http.MethodGet, target, nil)

		// Valid 12 hours after creation (beyond 15m header skew, within 86400s expires).
		vr, err := VerifyRequest(context.Background(), req, resolver, VerifyOptions{Now: baseTime.Add(12 * time.Hour)})
		if err != nil {
			t.Fatalf("VerifyRequest presigned URL failed: %v", err)
		}
		if vr.Mode != AuthPresigned || vr.PayloadMode != PayloadUnsigned {
			t.Fatalf("unexpected presigned VerifiedRequest: %+v", vr)
		}
	})

	t.Run("Streaming Chunked PUT Object Official Vector", func(t *testing.T) {
		chunk1 := bytes.Repeat([]byte{'a'}, 65536)
		chunk2 := bytes.Repeat([]byte{'a'}, 1024)
		var wire bytes.Buffer
		wire.WriteString("10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n")
		wire.Write(chunk1)
		wire.WriteString("\r\n")
		wire.WriteString("400;chunk-signature=0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n")
		wire.Write(chunk2)
		wire.WriteString("\r\n")
		wire.WriteString("0;chunk-signature=b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9\r\n\r\n")

		req := httptest.NewRequest(http.MethodPut, "http://s3.amazonaws.com/examplebucket/chunkObject.txt", bytes.NewReader(wire.Bytes()))
		req.Header.Set("Content-Encoding", "aws-chunked")
		req.Header.Set("Content-Length", "66824")
		req.Header.Set("x-amz-content-sha256", StreamingPayload)
		req.Header.Set("x-amz-date", "20130524T000000Z")
		req.Header.Set("x-amz-decoded-content-length", "66560")
		req.Header.Set("x-amz-storage-class", "REDUCED_REDUNDANCY")
		req.Header.Set("Authorization",
			"AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "+
				"SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class, "+
				"Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9")

		vr, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: baseTime})
		if err != nil {
			t.Fatalf("VerifyHeader streaming chunked failed: %v", err)
		}
		defer vr.Close()

		rc, resolveTrailer, err := vr.WrapBody(req.Body)
		if err != nil {
			t.Fatalf("WrapBody failed: %v", err)
		}
		defer func() { _ = rc.Close() }()

		decoded, err := io.ReadAll(rc)
		if err != nil {
			t.Fatalf("ReadAll chunked stream failed: %v", err)
		}
		if len(decoded) != 66560 {
			t.Fatalf("decoded len = %d, want 66560", len(decoded))
		}
		if !bytes.Equal(decoded, bytes.Repeat([]byte{'a'}, 66560)) {
			t.Fatalf("decoded payload bytes mismatch")
		}
		trailer, err := resolveTrailer()
		if err != nil || trailer.Algorithm != storage.ChecksumNone {
			t.Fatalf("ResolveTrailer = (%+v, %v), want empty nil", trailer, err)
		}
	})

	t.Run("Browser POST Policy Official Vector", func(t *testing.T) {
		const rawPolicyB64 = "eyAiZXhwaXJhdGlvbiI6ICIyMDE1LTEyLTMwVDEyOjAwOjAwLjAwMFoiLAogICJjb25kaXRpb25zIjogWwogICAgeyJidWNrZXQiOiAic2lndjRleGFtcGxlYnVja2V0In0sCiAgICBbInN0YXJ0cy13aXRoIiwgIiRrZXkiLCAidXNlci91c2VyMS8iXSwKICAgIHsiYWNsIjogInB1YmxpYy1yZWFkIn0sCiAgICB7InN1Y2Nlc3NfYWN0aW9uX3JlZGlyZWN0IjogImh0dHA6Ly9zaWd2NGV4YW1wbGVidWNrZXQuczMuYW1hem9uYXdzLmNvbS9zdWNjZXNzZnVsX3VwbG9hZC5odG1sIn0sCiAgICBbInN0YXJ0cy13aXRoIiwgIiRDb250ZW50LVR5cGUiLCAiaW1hZ2UvIl0sCiAgICB7IngtYW16LW1ldGEtdXVpZCI6ICIxNDM2NTEyMzY1MTI3NCJ9LAogICAgeyJ4LWFtei1zZXJ2ZXItc2lkZS1lbmNyeXB0aW9uIjogIkFFUzI1NiJ9LAogICAgWyJzdGFydHMtd2l0aCIsICIkeC1hbXotbWV0YS10YWciLCAiIl0sCgogICAgeyJ4LWFtei1jcmVkZW50aWFsIjogIkFLSUFJT1NGT0ROTjdFWEFNUExFLzIwMTUxMjI5L3VzLWVhc3QtMS9zMy9hd3M0X3JlcXVlc3QifSwKICAgIHsieC1hbXotYWxnb3JpdGhtIjogIkFXUzQtSE1BQy1TSEEyNTYifSwKICAgIHsieC1hbXotZGF0ZSI6ICIyMDE1MTIyOVQwMDAwMDBaIiB9CiAgXQp9"
		const wantSig = "86aaafeda50e7b032f0fe24086079df198e4c3d0d308518251cf6653a9bf390d"
		req := buildMultipartRequest(t, []multipartPartSpec{
			{name: "key", body: []byte("user/user1/${filename}")},
			{name: "acl", body: []byte("public-read")},
			{name: "success_action_redirect", body: []byte("http://sigv4examplebucket.s3.amazonaws.com/successful_upload.html")},
			{name: "Content-Type", body: []byte("image/jpeg")},
			{name: "x-amz-meta-uuid", body: []byte("14365123651274")},
			{name: "x-amz-server-side-encryption", body: []byte("AES256")},
			{name: "x-amz-meta-tag", body: []byte("sunset")},
			{name: "X-Amz-Credential", body: []byte("AKIAIOSFODNN7EXAMPLE/20151229/us-east-1/s3/aws4_request")},
			{name: "X-Amz-Algorithm", body: []byte("AWS4-HMAC-SHA256")},
			{name: "X-Amz-Date", body: []byte("20151229T000000Z")},
			{name: "Policy", body: []byte(rawPolicyB64)},
			{name: "X-Amz-Signature", body: []byte(wantSig)},
			{name: "file", filename: "photo.jpg", body: []byte("jpeg-bytes")},
		})

		submitTime := time.Date(2015, 12, 30, 6, 0, 0, 0, time.UTC)
		up, err := ParseAndVerifyPostStream(context.Background(), req, "sigv4examplebucket", resolver, PostPolicyOptions{
			Now:            submitTime,
			RemainingQuota: -1,
		})
		if err != nil {
			t.Fatalf("ParseAndVerifyPostStream official AWS vector failed: %v", err)
		}
		defer func() { _ = up.File.Close() }()
		if up.Key != "user/user1/photo.jpg" || up.UserMetadata["uuid"] != "14365123651274" || up.UserMetadata["tag"] != "sunset" {
			t.Fatalf("unexpected PostUpload: %+v", up)
		}
		got, err := io.ReadAll(up.File)
		if err != nil || string(got) != "jpeg-bytes" {
			t.Fatalf("ReadAll = (%q, %v)", got, err)
		}
	})
}

func TestCanonicalURIAndVirtualHostedAndHeaders(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		requestURI string
		want       string
	}{
		{name: "root", requestURI: "/", want: "/"},
		{name: "double slash preserved", requestURI: "/data/a//b.txt?x=1", want: "/data/a//b.txt"},
		{name: "dot segments preserved", requestURI: "/data/./a/../b.txt", want: "/data/./a/../b.txt"},
		{name: "encoded slash preserved uppercase", requestURI: "/data/a%2fb", want: "/data/a%2Fb"},
		{name: "literal percent not double encoded", requestURI: "/data/a%25b", want: "/data/a%25b"},
		{name: "plus encoded", requestURI: "/data/a+b", want: "/data/a%2Bb"},
		{name: "unreserved tilde decoded", requestURI: "/data/a%7eb", want: "/data/a~b"},
		{name: "unicode encoded", requestURI: "/data/雪.bin", want: "/data/%E9%9B%AA.bin"},
		{name: "absolute form stripped", requestURI: "http://xet-cache.s3.example.test/models/weights.bin?foo=bar", want: "/models/weights.bin"},
		{name: "absolute form root", requestURI: "https://xet-cache.s3.example.test", want: "/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
			req.RequestURI = tc.requestURI
			if got := CanonicalURI(req); got != tc.want {
				t.Fatalf("CanonicalURI(%q) = %q, want %q", tc.requestURI, got, tc.want)
			}
		})
	}

	// Virtual-hosted with port and unprefixed URI + double slash + encrypted encv1 credential.
	cred := newTestCredential(t, "AKIAVHOST1234567890", "super-secret-vhost-key-0123456789", nil, true)
	resolver := staticResolver(cred)
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

	req := httptest.NewRequest(http.MethodGet, "http://xet-cache.s3.example.test:9000/models//v1/../weights.bin?uploads", nil)
	req.RequestURI = "/models//v1/../weights.bin?uploads"
	req.Header.Add("X-Custom", "  a   b\t\tc  ")
	req.Header.Add("X-Custom", "d")
	signTestRequest(t, req, cred.Model.AccessKeyID, "super-secret-vhost-key-0123456789", "us-east-1", now, UnsignedPayload,
		[]string{"host", "x-amz-content-sha256", "x-amz-date", "x-custom"})

	vr, err := VerifyRequest(context.Background(), req, resolver, VerifyOptions{Now: now})
	if err != nil {
		t.Fatalf("virtual-hosted VerifyRequest failed: %v", err)
	}
	vr.Close()

	// Modifying raw Host must fail verification.
	req.Host = "other-bucket.s3.example.test:9000"
	if _, err := VerifyRequest(context.Background(), req, resolver, VerifyOptions{Now: now}); !errors.Is(err, ErrSignatureDoesNotMatch) {
		t.Fatalf("expected ErrSignatureDoesNotMatch after Host tampering, got %v", err)
	}
}

func TestHeaderAuthSecurityAndEdgeCases(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	sessTok := "session-tok-abc123"
	longCred := newTestCredential(t, "AKIALONGTERM123456", "secret-longterm-1234567890", nil, false)
	tempCred := newTestCredential(t, "AKIATEMPCRED123456", "secret-tempcred-1234567890", &sessTok, true)
	resolver := staticResolver(longCred, tempCred)

	t.Run("unauthenticated returns AuthNone and nil", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://s3.local/bucket/obj", nil)
		mode, err := DetectAuthMode(req)
		if err != nil || mode != AuthNone {
			t.Fatalf("DetectAuthMode = (%v, %v), want (AuthNone, nil)", mode, err)
		}
		vr, err := VerifyRequest(context.Background(), req, resolver, VerifyOptions{Now: now})
		if err != nil || vr != nil {
			t.Fatalf("VerifyRequest = (%v, %v), want (nil, nil)", vr, err)
		}
	})

	t.Run("malformed Authorization never falls back to anonymous", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://s3.local/public/obj", nil)
		req.Header.Set("Authorization", "AWS AKIA:bad")
		mode, err := DetectAuthMode(req)
		if err != nil || mode != AuthHeader {
			t.Fatalf("DetectAuthMode = (%v, %v), want (AuthHeader, nil)", mode, err)
		}
		if _, err := VerifyRequest(context.Background(), req, resolver, VerifyOptions{Now: now}); !errors.Is(err, ErrAuthorizationHeaderMalformed) {
			t.Fatalf("expected ErrAuthorizationHeaderMalformed, got %v", err)
		}
	})

	t.Run("clock skew ±15m enforced", func(t *testing.T) {
		for _, delta := range []struct {
			offset  time.Duration
			wantErr error
		}{
			{offset: 15 * time.Minute, wantErr: nil},
			{offset: -15 * time.Minute, wantErr: nil},
			{offset: 15*time.Minute + time.Second, wantErr: ErrRequestTimeTooSkewed},
			{offset: -(15*time.Minute + time.Second), wantErr: ErrRequestTimeTooSkewed},
		} {
			req := httptest.NewRequest(http.MethodGet, "http://s3.local/b/k", nil)
			signTestRequest(t, req, longCred.Model.AccessKeyID, "secret-longterm-1234567890", awsTestRegion,
				now.Add(delta.offset), UnsignedPayload, []string{"host", "x-amz-content-sha256", "x-amz-date"})
			_, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: now})
			if !errors.Is(err, delta.wantErr) {
				t.Fatalf("delta %v: got err=%v, want %v", delta.offset, err, delta.wantErr)
			}
		}
	})

	t.Run("Date header fallback without X-Amz-Date", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://s3.local/b/k", nil)
		req.Header.Set("Date", now.UTC().Format(http.TimeFormat))
		req.Header.Set("X-Amz-Content-Sha256", UnsignedPayload)
		scope := Scope{Date: now.UTC().Format(DateScopeFormat), Region: awsTestRegion, Service: RequiredService}
		signed := []string{"date", "host", "x-amz-content-sha256"}
		ch, _ := CanonicalHeaders(req, signed)
		cr := BuildCanonicalRequest(req.Method, CanonicalURI(req), "", ch, strings.Join(signed, ";"), UnsignedPayload)
		sts := BuildStringToSign(Algorithm, now.UTC().Format(ISO8601BasicFormat), scope, sha256Hex([]byte(cr)))
		k := deriveSigningKey([]byte("secret-longterm-1234567890"), scope)
		sig := hex.EncodeToString(hmacSHA256(k, []byte(sts)))
		clear(k)
		req.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
			Algorithm, longCred.Model.AccessKeyID, scope.String(), strings.Join(signed, ";"), sig))

		if _, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: now}); err != nil {
			t.Fatalf("Date fallback failed: %v", err)
		}
	})

	t.Run("mixed header and query auth rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://s3.local/b/k?X-Amz-Signature=deadbeef", nil)
		req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=a/20261206/us-east-1/s3/aws4_request, SignedHeaders=host, Signature="+strings.Repeat("a", 64))
		if _, err := DetectAuthMode(req); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("DetectAuthMode mixed auth: got %v, want ErrInvalidArgument", err)
		}
		if _, err := ParseAuthHeader(req); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("ParseAuthHeader mixed auth: got %v, want ErrInvalidArgument", err)
		}
		if _, err := ParsePresigned(req); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("ParsePresigned mixed auth: got %v, want ErrInvalidArgument", err)
		}
	})

	t.Run("session token verified on temp key and rejected on long-term key", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://s3.local/b/k", nil)
		req.Header.Set("X-Amz-Security-Token", sessTok)
		signTestRequest(t, req, tempCred.Model.AccessKeyID, "secret-tempcred-1234567890", awsTestRegion,
			now, UnsignedPayload, []string{"host", "x-amz-content-sha256", "x-amz-date", "x-amz-security-token"})
		if _, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: now}); err != nil {
			t.Fatalf("temp cred with valid token failed: %v", err)
		}

		// Wrong token on temp cred.
		reqBadTok := httptest.NewRequest(http.MethodGet, "http://s3.local/b/k", nil)
		reqBadTok.Header.Set("X-Amz-Security-Token", "wrong-token")
		signTestRequest(t, reqBadTok, tempCred.Model.AccessKeyID, "secret-tempcred-1234567890", awsTestRegion,
			now, UnsignedPayload, []string{"host", "x-amz-content-sha256", "x-amz-date", "x-amz-security-token"})
		if _, err := VerifyHeader(context.Background(), reqBadTok, resolver, VerifyOptions{Now: now}); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("temp cred wrong token: got %v, want ErrInvalidToken", err)
		}

		// Token supplied for long-term key must be rejected.
		reqLongTok := httptest.NewRequest(http.MethodGet, "http://s3.local/b/k", nil)
		reqLongTok.Header.Set("X-Amz-Security-Token", sessTok)
		signTestRequest(t, reqLongTok, longCred.Model.AccessKeyID, "secret-longterm-1234567890", awsTestRegion,
			now, UnsignedPayload, []string{"host", "x-amz-content-sha256", "x-amz-date", "x-amz-security-token"})
		if _, err := VerifyHeader(context.Background(), reqLongTok, resolver, VerifyOptions{Now: now}); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("long-term cred with token: got %v, want ErrInvalidToken", err)
		}
	})

	t.Run("missing host in SignedHeaders rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://s3.local/b/k", nil)
		req.Header.Set("X-Amz-Date", now.Format(ISO8601BasicFormat))
		req.Header.Set("X-Amz-Content-Sha256", UnsignedPayload)
		req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIALONGTERM123456/20261206/us-east-1/s3/aws4_request, SignedHeaders=x-amz-date, Signature="+strings.Repeat("a", 64))
		if _, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: now}); !errors.Is(err, ErrAuthorizationHeaderMalformed) {
			t.Fatalf("missing host in SignedHeaders: got %v, want ErrAuthorizationHeaderMalformed", err)
		}
	})

	t.Run("SHA256VerifyReader detects tampered body", func(t *testing.T) {
		payload := []byte("expected payload")
		req := httptest.NewRequest(http.MethodPut, "http://s3.local/b/k", bytes.NewReader([]byte("tampered payload")))
		signTestRequest(t, req, longCred.Model.AccessKeyID, "secret-longterm-1234567890", awsTestRegion,
			now, sha256Hex(payload), []string{"host", "x-amz-content-sha256", "x-amz-date"})

		vr, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: now})
		if err != nil {
			t.Fatalf("VerifyHeader failed: %v", err)
		}
		rc, _, err := vr.WrapBody(req.Body)
		if err != nil {
			t.Fatalf("WrapBody failed: %v", err)
		}
		if _, err := io.ReadAll(rc); !errors.Is(err, ErrBadDigest) {
			t.Fatalf("expected ErrBadDigest on tampered body, got %v", err)
		}
		// Subsequent read must keep returning ErrBadDigest.
		var buf [1]byte
		if _, err := rc.Read(buf[:]); !errors.Is(err, ErrBadDigest) {
			t.Fatalf("expected sticky ErrBadDigest on second Read, got %v", err)
		}
	})

	t.Run("s3auth resolver errors map cleanly", func(t *testing.T) {
		for _, tc := range []struct {
			src  error
			want error
		}{
			{src: s3auth.ErrInvalidAccessKeyID, want: ErrInvalidAccessKeyID},
			{src: s3auth.ErrExpiredToken, want: ErrExpiredToken},
			{src: s3auth.ErrAccessDenied, want: ErrAccessDenied},
			{src: s3auth.ErrInvalidToken, want: ErrInvalidToken},
		} {
			req := httptest.NewRequest(http.MethodGet, "http://s3.local/b/k", nil)
			signTestRequest(t, req, "AKIATEST", "secret", awsTestRegion, now, UnsignedPayload,
				[]string{"host", "x-amz-content-sha256", "x-amz-date"})
			errResolver := CredentialResolverFunc(func(context.Context, string) (*s3auth.Credential, error) {
				return nil, tc.src
			})
			_, err := VerifyHeader(context.Background(), req, errResolver, VerifyOptions{Now: now})
			if !errors.Is(err, tc.want) || !errors.Is(err, tc.src) {
				t.Fatalf("resolver err %v: got %v, want both %v and %v", tc.src, err, tc.want, tc.src)
			}
		}
	})
}

func makePresignedRequest(t *testing.T, method, host, rawPath, extraQuery, accessKey, secret, region string, amzTime time.Time, expiresSec int, secToken string) *http.Request {
	t.Helper()
	amzDate := amzTime.UTC().Format(ISO8601BasicFormat)
	scope := Scope{Date: amzTime.UTC().Format(DateScopeFormat), Region: region, Service: RequiredService}
	qParts := []string{
		"X-Amz-Algorithm=" + Algorithm,
		"X-Amz-Credential=" + URIEncode(accessKey+"/"+scope.String(), true),
		"X-Amz-Date=" + amzDate,
		fmt.Sprintf("X-Amz-Expires=%d", expiresSec),
		"X-Amz-SignedHeaders=host",
	}
	if secToken != "" {
		qParts = append(qParts, "X-Amz-Security-Token="+URIEncode(secToken, true))
	}
	if extraQuery != "" {
		qParts = append(qParts, extraQuery)
	}
	unsignedQuery := strings.Join(qParts, "&")
	req := httptest.NewRequest(method, "http://"+host+rawPath+"?"+unsignedQuery, nil)
	req.RequestURI = rawPath + "?" + unsignedQuery

	cq, err := CanonicalQueryString(unsignedQuery, "X-Amz-Signature")
	if err != nil {
		t.Fatalf("CanonicalQueryString: %v", err)
	}
	ch, err := CanonicalHeaders(req, []string{"host"})
	if err != nil {
		t.Fatalf("CanonicalHeaders: %v", err)
	}
	cr := BuildCanonicalRequest(method, CanonicalURI(req), cq, ch, "host", UnsignedPayload)
	sts := BuildStringToSign(Algorithm, amzDate, scope, sha256Hex([]byte(cr)))
	k := deriveSigningKey([]byte(secret), scope)
	sig := hex.EncodeToString(hmacSHA256(k, []byte(sts)))
	clear(k)

	fullQuery := unsignedQuery + "&X-Amz-Signature=" + sig
	req = httptest.NewRequest(method, "http://"+host+rawPath+"?"+fullQuery, nil)
	req.RequestURI = rawPath + "?" + fullQuery
	return req
}

func TestPresignedURLVerificationAndRejections(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	sessTok := "presign-session-token"
	cred := newTestCredential(t, "AKIAPRESIGN123456", "presign-secret-key-0123456789", nil, false)
	tempCred := newTestCredential(t, "AKIAPRESIGNTEMP12", "presign-temp-secret-0123456789", &sessTok, true)
	resolver := staticResolver(cred, tempCred)

	t.Run("valid min and max expires bounds", func(t *testing.T) {
		for _, exp := range []int{1, 604800} {
			req := makePresignedRequest(t, http.MethodGet, "s3.local:9000", "/bucket/a//b.txt", "response-content-type=text%2Fplain",
				cred.Model.AccessKeyID, "presign-secret-key-0123456789", awsTestRegion, now, exp, "")
			if _, err := VerifyPresigned(context.Background(), req, resolver, VerifyOptions{Now: now.Add(time.Duration(exp) * time.Second)}); err != nil {
				t.Fatalf("expires=%d exact boundary failed: %v", exp, err)
			}
			// 1 second past expiration must fail with ErrAccessDenied.
			if _, err := VerifyPresigned(context.Background(), req, resolver, VerifyOptions{Now: now.Add(time.Duration(exp)*time.Second + time.Second)}); !errors.Is(err, ErrAccessDenied) {
				t.Fatalf("expires=%d past boundary: got %v, want ErrAccessDenied", exp, err)
			}
		}
	})

	t.Run("invalid X-Amz-Expires values rejected", func(t *testing.T) {
		for _, badExp := range []string{"0", "-1", "604801", "+60", "abc", ""} {
			raw := fmt.Sprintf("X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAPRESIGN123456%%2F20261206%%2Fus-east-1%%2Fs3%%2Faws4_request&X-Amz-Date=20261206T120000Z&X-Amz-Expires=%s&X-Amz-SignedHeaders=host&X-Amz-Signature=%s",
				badExp, strings.Repeat("a", 64))
			if _, err := ParsePresignedQuery(raw); !errors.Is(err, ErrAuthorizationHeaderMalformed) {
				t.Fatalf("X-Amz-Expires=%q: got %v, want ErrAuthorizationHeaderMalformed", badExp, err)
			}
		}
	})

	t.Run("duplicate X-Amz-* query params rejected", func(t *testing.T) {
		dups := []string{
			"X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=60&X-Amz-Expires=600&X-Amz-Credential=AKIAPRESIGN123456%2F20261206%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261206T120000Z&X-Amz-SignedHeaders=host&X-Amz-Signature=" + strings.Repeat("a", 64),
			"X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=60&x-amz-expires=600&X-Amz-Credential=AKIAPRESIGN123456%2F20261206%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261206T120000Z&X-Amz-SignedHeaders=host&X-Amz-Signature=" + strings.Repeat("a", 64),
			"X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=60&%58-Amz-Expires=600&X-Amz-Credential=AKIAPRESIGN123456%2F20261206%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261206T120000Z&X-Amz-SignedHeaders=host&X-Amz-Signature=" + strings.Repeat("a", 64),
		}
		for _, q := range dups {
			if _, err := ParsePresignedQuery(q); !errors.Is(err, ErrAuthorizationHeaderMalformed) {
				t.Fatalf("duplicate query %q: got %v, want ErrAuthorizationHeaderMalformed", q, err)
			}
		}
	})

	t.Run("future presigned date beyond skew rejected", func(t *testing.T) {
		req := makePresignedRequest(t, http.MethodGet, "s3.local", "/b/k", "",
			cred.Model.AccessKeyID, "presign-secret-key-0123456789", awsTestRegion, now.Add(20*time.Minute), 300, "")
		if _, err := VerifyPresigned(context.Background(), req, resolver, VerifyOptions{Now: now}); !errors.Is(err, ErrRequestTimeTooSkewed) {
			t.Fatalf("future presigned URL: got %v, want ErrRequestTimeTooSkewed", err)
		}
	})

	t.Run("presigned URL with temporary session token", func(t *testing.T) {
		req := makePresignedRequest(t, http.MethodGet, "s3.local", "/b/k", "",
			tempCred.Model.AccessKeyID, "presign-temp-secret-0123456789", awsTestRegion, now, 300, sessTok)
		if _, err := VerifyPresigned(context.Background(), req, resolver, VerifyOptions{Now: now}); err != nil {
			t.Fatalf("presigned with valid session token failed: %v", err)
		}

		// Conflicting X-Amz-Security-Token header rejected.
		req.Header.Set("X-Amz-Security-Token", "other-token")
		if _, err := VerifyPresigned(context.Background(), req, resolver, VerifyOptions{Now: now}); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("conflicting header token on presigned URL: got %v, want ErrInvalidToken", err)
		}
	})
}

func computeChecksumBase64(t *testing.T, alg storage.ChecksumAlgorithm, data []byte) string {
	t.Helper()
	switch alg {
	case storage.ChecksumCRC32:
		h := crc32.NewIEEE()
		_, _ = h.Write(data)
		return base64.StdEncoding.EncodeToString(h.Sum(nil))
	case storage.ChecksumCRC32C:
		h := crc32.New(crc32.MakeTable(crc32.Castagnoli))
		_, _ = h.Write(data)
		return base64.StdEncoding.EncodeToString(h.Sum(nil))
	case storage.ChecksumSHA1:
		h := sha1.New() // #nosec G401 -- S3 Additional Checksum SHA1 test helper
		_, _ = h.Write(data)
		return base64.StdEncoding.EncodeToString(h.Sum(nil))
	case storage.ChecksumSHA256:
		sum := sha256.Sum256(data)
		return base64.StdEncoding.EncodeToString(sum[:])
	case storage.ChecksumCRC64NVME:
		h := crc64.New(crc64.MakeTable(0x9a6c9329ac4bc9b5))
		_, _ = h.Write(data)
		return base64.StdEncoding.EncodeToString(h.Sum(nil))
	case storage.ChecksumNone:
		t.Fatalf("unexpected ChecksumNone")
		return ""
	default:
		t.Fatalf("unsupported algorithm %q", alg)
		return ""
	}
}

func TestAWSChunkedSignedAndUnsignedTrailersAndValidatorIntegration(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)
	amzDate := now.Format(ISO8601BasicFormat)
	scope := Scope{Date: now.Format(DateScopeFormat), Region: awsTestRegion, Service: RequiredService}
	cred := newTestCredential(t, "AKIACHUNKED123456", "chunked-secret-key-0123456789", nil, false)
	resolver := staticResolver(cred)

	payload := []byte("hello streaming aws-chunked world with trailers!")
	chunks := [][]byte{payload[:11], payload[11:30], payload[30:]}

	allTrailers := []struct {
		header string
		alg    storage.ChecksumAlgorithm
	}{
		{"x-amz-checksum-crc32", storage.ChecksumCRC32},
		{"x-amz-checksum-crc32c", storage.ChecksumCRC32C},
		{"x-amz-checksum-sha1", storage.ChecksumSHA1},
		{"x-amz-checksum-sha256", storage.ChecksumSHA256},
		{"x-amz-checksum-crc64nvme", storage.ChecksumCRC64NVME},
	}

	for _, tc := range allTrailers {
		t.Run("signed-trailer-"+string(tc.alg), func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "http://s3.local/bucket/obj.bin", nil)
			req.Header.Set("Content-Encoding", "aws-chunked")
			req.Header.Set("X-Amz-Decoded-Content-Length", fmt.Sprintf("%d", len(payload)))
			req.Header.Set("X-Amz-Trailer", tc.header)
			seedSig := signTestRequest(t, req, cred.Model.AccessKeyID, "chunked-secret-key-0123456789", awsTestRegion,
				now, StreamingPayloadTrailer,
				[]string{"content-encoding", "host", "x-amz-content-sha256", "x-amz-date", "x-amz-decoded-content-length", "x-amz-trailer"})

			checksumB64 := computeChecksumBase64(t, tc.alg, payload)
			wire := buildSignedChunkedStream(amzDate, scope, "chunked-secret-key-0123456789", seedSig, chunks, map[string]string{
				tc.header: checksumB64,
			}, true)

			vr, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: now})
			if err != nil {
				t.Fatalf("VerifyHeader: %v", err)
			}
			defer vr.Close()
			if vr.TrailerAlgorithm != tc.alg {
				t.Fatalf("TrailerAlgorithm = %q, want %q", vr.TrailerAlgorithm, tc.alg)
			}

			rc, resolveTrailer, err := vr.WrapBody(bytes.NewReader(wire))
			if err != nil {
				t.Fatalf("WrapBody: %v", err)
			}
			defer func() { _ = rc.Close() }()

			// ResolveTrailer before EOF must return ErrIncompleteBody.
			if _, err := resolveTrailer(); !errors.Is(err, ErrIncompleteBody) {
				t.Fatalf("ResolveTrailer before EOF = %v, want ErrIncompleteBody", err)
			}

			validator, err := storage.NewChecksumValidator(storage.ChecksumSpec{
				Algorithm:      vr.TrailerAlgorithm,
				ResolveTrailer: resolveTrailer,
			})
			if err != nil {
				t.Fatalf("NewChecksumValidator: %v", err)
			}

			md5H := md5.New() // #nosec G401 -- test MD5 computation
			shaH := sha256.New()
			var got bytes.Buffer
			writers := []io.Writer{&got, md5H, shaH}
			if w := validator.Writer(); w != nil {
				writers = append(writers, w)
			}
			// Read with tiny 5-byte buffer to exercise multi-read chunk boundaries.
			if _, err := io.CopyBuffer(io.MultiWriter(writers...), rc, make([]byte, 5)); err != nil {
				t.Fatalf("CopyBuffer: %v", err)
			}
			if !bytes.Equal(got.Bytes(), payload) {
				t.Fatalf("decoded payload mismatch")
			}

			vals, err := validator.Verify(md5H.Sum(nil), shaH.Sum(nil))
			if err != nil {
				t.Fatalf("validator.Verify failed: %v", err)
			}
			if vals.Algorithm != tc.alg || vals.Value != checksumB64 {
				t.Fatalf("Verify = (%q, %q), want (%q, %q)", vals.Algorithm, vals.Value, tc.alg, checksumB64)
			}
		})
	}

	t.Run("unsigned-trailer valid and corrupted checksum", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "http://s3.local/bucket/unsigned.bin", nil)
		req.Header.Set("Content-Encoding", "aws-chunked")
		req.Header.Set("X-Amz-Decoded-Content-Length", fmt.Sprintf("%d", len(payload)))
		req.Header.Set("X-Amz-Trailer", "x-amz-checksum-crc32c")
		signTestRequest(t, req, cred.Model.AccessKeyID, "chunked-secret-key-0123456789", awsTestRegion,
			now, StreamingUnsignedPayloadTrailer,
			[]string{"content-encoding", "host", "x-amz-content-sha256", "x-amz-date", "x-amz-decoded-content-length", "x-amz-trailer"})

		vr, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: now})
		if err != nil {
			t.Fatalf("VerifyHeader: %v", err)
		}

		// Valid checksum.
		goodWire := buildUnsignedChunkedStream(chunks, map[string]string{
			"x-amz-checksum-crc32c": computeChecksumBase64(t, storage.ChecksumCRC32C, payload),
		})
		rc, resolveTrailer, err := vr.WrapBody(bytes.NewReader(goodWire))
		if err != nil {
			t.Fatalf("WrapBody: %v", err)
		}
		defer func() { _ = rc.Close() }()
		validator, _ := storage.NewChecksumValidator(storage.ChecksumSpec{
			Algorithm:      vr.TrailerAlgorithm,
			ResolveTrailer: resolveTrailer,
		})
		got, err := io.ReadAll(io.TeeReader(rc, validator.Writer()))
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("unsigned stream read failed: %v", err)
		}
		md5Sum := md5.Sum(got) // #nosec G401 -- test MD5
		shaSum := sha256.Sum256(got)
		if _, err := validator.Verify(md5Sum[:], shaSum[:]); err != nil {
			t.Fatalf("unsigned trailer Verify failed: %v", err)
		}

		// Corrupted trailer checksum must fail with storage.ErrBadDigest.
		badWire := buildUnsignedChunkedStream(chunks, map[string]string{
			"x-amz-checksum-crc32c": computeChecksumBase64(t, storage.ChecksumCRC32C, []byte("different")),
		})
		rcBad, resolveBad, err := vr.WrapBody(bytes.NewReader(badWire))
		if err != nil {
			t.Fatalf("WrapBody bad: %v", err)
		}
		defer func() { _ = rcBad.Close() }()
		vBad, _ := storage.NewChecksumValidator(storage.ChecksumSpec{
			Algorithm:      vr.TrailerAlgorithm,
			ResolveTrailer: resolveBad,
		})
		_, err = io.ReadAll(io.TeeReader(rcBad, vBad.Writer()))
		if err != nil {
			t.Fatalf("read unsigned bad checksum stream failed unexpectedly: %v", err)
		}
		if _, err := vBad.Verify(md5Sum[:], shaSum[:]); !errors.Is(err, storage.ErrBadDigest) {
			t.Fatalf("expected storage.ErrBadDigest on corrupted trailer checksum, got %v", err)
		}
	})

	t.Run("zero-byte chunked upload succeeds", func(t *testing.T) {
		seedSig := strings.Repeat("1", 64)
		wire := buildSignedChunkedStream(amzDate, scope, "chunked-secret-key-0123456789", seedSig, nil, nil, false)
		cr, err := NewChunkReader(bytes.NewReader(wire), ChunkedConfig{
			Mode:                 PayloadStreamingSigned,
			AmzDate:              amzDate,
			Scope:                scope,
			SeedSignature:        seedSig,
			Secret:               []byte("chunked-secret-key-0123456789"),
			DecodedContentLength: 0,
		})
		if err != nil {
			t.Fatalf("NewChunkReader: %v", err)
		}
		got, err := io.ReadAll(cr)
		if err != nil || len(got) != 0 {
			t.Fatalf("zero-byte ReadAll = (%d, %v), want (0, nil)", len(got), err)
		}
	})
}

func TestAWSChunkedAttacksAndDoSCaps(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)
	amzDate := now.Format(ISO8601BasicFormat)
	scope := Scope{Date: now.Format(DateScopeFormat), Region: awsTestRegion, Service: RequiredService}
	secret := "chunked-attack-secret"
	seedSig := strings.Repeat("a", 64)
	goodCRC := computeChecksumBase64(t, storage.ChecksumCRC32C, []byte("hello"))

	newSignedCR := func(wire []byte, decodedLen int64, withTrailer bool) *ChunkReader {
		mode := PayloadStreamingSigned
		var trailers []string
		if withTrailer {
			mode = PayloadStreamingSignedTrailer
			trailers = []string{"x-amz-checksum-crc32c"}
		}
		cr, err := NewChunkReader(bytes.NewReader(wire), ChunkedConfig{
			Mode:                 mode,
			AmzDate:              amzDate,
			Scope:                scope,
			SeedSignature:        seedSig,
			Secret:               []byte(secret),
			DeclaredTrailers:     trailers,
			DecodedContentLength: decodedLen,
		})
		if err != nil {
			t.Fatalf("NewChunkReader: %v", err)
		}
		return cr
	}

	t.Run("forged chunk signature", func(t *testing.T) {
		wire := buildSignedChunkedStream(amzDate, scope, secret, seedSig, [][]byte{[]byte("hello")}, nil, false)
		// Flip a character in the first chunk's signature.
		corrupted := bytes.Replace(wire, []byte("chunk-signature="), []byte("chunk-signature=0"), 1)
		// Keep length 64 by trimming 1 char after the replacement.
		idx := bytes.Index(corrupted, []byte("chunk-signature=0")) + len("chunk-signature=0")
		corrupted = append(corrupted[:idx], corrupted[idx+1:]...)

		cr := newSignedCR(corrupted, 5, false)
		if _, err := io.ReadAll(cr); !errors.Is(err, ErrSignatureDoesNotMatch) {
			t.Fatalf("forged chunk sig: got %v, want ErrSignatureDoesNotMatch", err)
		}
	})

	t.Run("forged 0-chunk signature", func(t *testing.T) {
		wire := buildSignedChunkedStream(amzDate, scope, secret, seedSig, [][]byte{[]byte("hello")}, nil, false)
		idx := bytes.Index(wire, []byte("0;chunk-signature=")) + len("0;chunk-signature=")
		corrupted := append([]byte(nil), wire...)
		if corrupted[idx] == 'a' {
			corrupted[idx] = 'b'
		} else {
			corrupted[idx] = 'a'
		}
		cr := newSignedCR(corrupted, 5, false)
		if _, err := io.ReadAll(cr); !errors.Is(err, ErrSignatureDoesNotMatch) {
			t.Fatalf("forged 0-chunk sig: got %v, want ErrSignatureDoesNotMatch", err)
		}
	})

	t.Run("forged trailer signature", func(t *testing.T) {
		wire := buildSignedChunkedStream(amzDate, scope, secret, seedSig, [][]byte{[]byte("hello")},
			map[string]string{"x-amz-checksum-crc32c": goodCRC}, true)
		idx := bytes.Index(wire, []byte("x-amz-trailer-signature:")) + len("x-amz-trailer-signature:")
		corrupted := append([]byte(nil), wire...)
		if corrupted[idx] == 'a' {
			corrupted[idx] = 'b'
		} else {
			corrupted[idx] = 'a'
		}
		cr := newSignedCR(corrupted, 5, true)
		if _, err := io.ReadAll(cr); !errors.Is(err, ErrSignatureDoesNotMatch) {
			t.Fatalf("forged trailer sig: got %v, want ErrSignatureDoesNotMatch", err)
		}
	})

	t.Run("truncated before 0-chunk terminator", func(t *testing.T) {
		wire := buildSignedChunkedStream(amzDate, scope, secret, seedSig, [][]byte{[]byte("hello")}, nil, false)
		idx := bytes.Index(wire, []byte("0;chunk-signature="))
		cr := newSignedCR(wire[:idx], 5, false)
		if _, err := io.ReadAll(cr); !errors.Is(err, ErrSignatureDoesNotMatch) {
			t.Fatalf("truncated before 0-chunk: got %v, want ErrSignatureDoesNotMatch", err)
		}
	})

	t.Run("truncated mid-chunk", func(t *testing.T) {
		wire := buildSignedChunkedStream(amzDate, scope, secret, seedSig, [][]byte{[]byte("hello")}, nil, false)
		idx := bytes.Index(wire, []byte("hello")) + 2
		cr := newSignedCR(wire[:idx], 5, false)
		if _, err := io.ReadAll(cr); !errors.Is(err, ErrSignatureDoesNotMatch) {
			t.Fatalf("truncated mid-chunk: got %v, want ErrSignatureDoesNotMatch", err)
		}
	})

	t.Run("decoded content length mismatch", func(t *testing.T) {
		wire := buildSignedChunkedStream(amzDate, scope, secret, seedSig, [][]byte{[]byte("hello")}, nil, false)
		crShort := newSignedCR(wire, 10, false)
		if _, err := io.ReadAll(crShort); !errors.Is(err, ErrIncompleteBody) {
			t.Fatalf("short decoded length: got %v, want ErrIncompleteBody", err)
		}
		crLong := newSignedCR(wire, 3, false)
		if _, err := io.ReadAll(crLong); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("overflow decoded length: got %v, want ErrInvalidArgument", err)
		}
	})

	t.Run("oversized chunk header cap 4 KiB", func(t *testing.T) {
		oversized := bytes.Repeat([]byte{'a'}, MaxChunkHeaderBytes+16)
		cr := newSignedCR(oversized, -1, false)
		if _, err := io.ReadAll(cr); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("oversized chunk header: got %v, want ErrInvalidArgument", err)
		}
	})

	t.Run("oversized chunk size cap 64 MiB", func(t *testing.T) {
		// 64 MiB + 1 = 0x4000001
		wire := fmt.Sprintf("4000001;chunk-signature=%s\r\n", strings.Repeat("a", 64))
		cr := newSignedCR([]byte(wire), -1, false)
		if _, err := io.ReadAll(cr); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("oversized chunk size: got %v, want ErrInvalidArgument", err)
		}
	})

	t.Run("oversized trailer block cap 16 KiB", func(t *testing.T) {
		hugeVal := strings.Repeat("x", MaxTrailerBlockBytes+100)
		wire := []byte("0\r\nx-amz-checksum-crc32c:" + hugeVal + "\r\n\r\n")
		cr, err := NewChunkReader(bytes.NewReader(wire), ChunkedConfig{
			Mode:                 PayloadStreamingUnsignedTrailer,
			DeclaredTrailers:     []string{"x-amz-checksum-crc32c"},
			DecodedContentLength: 0,
		})
		if err != nil {
			t.Fatalf("NewChunkReader: %v", err)
		}
		if _, err := io.ReadAll(cr); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("oversized trailer block: got %v, want ErrInvalidArgument", err)
		}
	})

	t.Run("excessive trailer count cap 32", func(t *testing.T) {
		var buf bytes.Buffer
		buf.WriteString("0\r\n")
		for i := range MaxTrailerCount + 2 {
			fmt.Fprintf(&buf, "x-amz-checksum-crc32c:val%d\r\n", i)
		}
		buf.WriteString("\r\n")
		cr, err := NewChunkReader(bytes.NewReader(buf.Bytes()), ChunkedConfig{
			Mode:                 PayloadStreamingUnsignedTrailer,
			DeclaredTrailers:     []string{"x-amz-checksum-crc32c"},
			DecodedContentLength: 0,
		})
		if err != nil {
			t.Fatalf("NewChunkReader: %v", err)
		}
		if _, err := io.ReadAll(cr); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("excessive trailer count: got %v, want ErrInvalidArgument", err)
		}
	})

	t.Run("missing declared trailer rejected", func(t *testing.T) {
		wire := []byte("0\r\n\r\n")
		cr, err := NewChunkReader(bytes.NewReader(wire), ChunkedConfig{
			Mode:                 PayloadStreamingUnsignedTrailer,
			DeclaredTrailers:     []string{"x-amz-checksum-crc32c"},
			DecodedContentLength: 0,
		})
		if err != nil {
			t.Fatalf("NewChunkReader: %v", err)
		}
		if _, err := io.ReadAll(cr); !errors.Is(err, ErrInvalidDigest) {
			t.Fatalf("missing declared trailer: got %v, want ErrInvalidDigest", err)
		}
	})

	t.Run("bare LF without CR rejected", func(t *testing.T) {
		wire := []byte("0\n\n")
		cr, err := NewChunkReader(bytes.NewReader(wire), ChunkedConfig{
			Mode:                 PayloadStreamingUnsignedTrailer,
			DeclaredTrailers:     []string{"x-amz-checksum-crc32c"},
			DecodedContentLength: 0,
		})
		if err != nil {
			t.Fatalf("NewChunkReader: %v", err)
		}
		if _, err := io.ReadAll(cr); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("bare LF: got %v, want ErrInvalidArgument", err)
		}
	})
}

type multipartPartSpec struct {
	name     string
	filename string
	body     []byte
}

func buildMultipartRequest(t *testing.T, parts []multipartPartSpec) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, p := range parts {
		var (
			pw  io.Writer
			err error
		)
		if p.name == "file" {
			h := make(textproto.MIMEHeader)
			if p.filename != "" {
				h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, p.filename))
			} else {
				h.Set("Content-Disposition", `form-data; name="file"`)
			}
			h.Set("Content-Type", "application/octet-stream")
			pw, err = w.CreatePart(h)
		} else {
			pw, err = w.CreateFormField(p.name)
		}
		if err != nil {
			t.Fatalf("create multipart part %q: %v", p.name, err)
		}
		if _, err := pw.Write(p.body); err != nil {
			t.Fatalf("write multipart part %q: %v", p.name, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://s3.local/uploads", bytes.NewReader(buf.Bytes()))
	req.Header.Set("Content-Type", w.FormDataContentType())
	return req
}

func signPostPolicy(t *testing.T, policyObj map[string]any, scope Scope, secret string) (string, string) {
	t.Helper()
	rawJSON, err := json.Marshal(policyObj)
	if err != nil {
		t.Fatalf("marshal policy: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(rawJSON)
	k := deriveSigningKey([]byte(secret), scope)
	defer clear(k)
	sig := hex.EncodeToString(hmacSHA256(k, []byte(b64)))
	return b64, sig
}

// failOnReadReader fails the test if Read is invoked after a threshold.
type failOnReadReader struct {
	prefix []byte
	t      *testing.T
}

func (f *failOnReadReader) Read(p []byte) (int, error) {
	if len(f.prefix) > 0 {
		n := copy(p, f.prefix)
		f.prefix = f.prefix[n:]
		return n, nil
	}
	f.t.Fatalf("file payload reader was unexpectedly read!")
	return 0, io.ErrUnexpectedEOF
}

func TestPostPolicyVerificationAndSecurity(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	amzDate := now.Format(ISO8601BasicFormat)
	scope := Scope{Date: now.Format(DateScopeFormat), Region: awsTestRegion, Service: RequiredService}
	sessTok := "post-session-token"
	cred := newTestCredential(t, "AKIAPOST123456789", "post-secret-key-0123456789", &sessTok, true)
	resolver := staticResolver(cred)
	credStr := cred.Model.AccessKeyID + "/" + scope.String()

	t.Run("valid streaming POST upload with conditions, ${filename} sanitization, metadata, redirect", func(t *testing.T) {
		policy := map[string]any{
			"expiration": now.Add(time.Hour).Format(time.RFC3339),
			"conditions": []any{
				map[string]string{"bucket": "uploads"},
				[]any{"starts-with", "$key", "user/alice/"},
				[]any{"eq", "$Content-Type", "image/png"},
				map[string]string{"x-amz-algorithm": Algorithm},
				map[string]string{"x-amz-credential": credStr},
				map[string]string{"x-amz-date": amzDate},
				map[string]string{"x-amz-security-token": sessTok},
				map[string]string{"success_action_redirect": "https://app.example.test/done?ok=1"},
				[]any{"starts-with", "$x-amz-meta-tag", "photo-"},
				[]any{"content-length-range", 4, 32},
			},
		}
		policyB64, sig := signPostPolicy(t, policy, scope, "post-secret-key-0123456789")

		req := buildMultipartRequest(t, []multipartPartSpec{
			{name: "key", body: []byte("user/alice/${filename}")},
			{name: "Content-Type", body: []byte("image/png")},
			{name: "X-Amz-Algorithm", body: []byte(Algorithm)},
			{name: "X-Amz-Credential", body: []byte(credStr)},
			{name: "X-Amz-Date", body: []byte(amzDate)},
			{name: "X-Amz-Security-Token", body: []byte(sessTok)},
			{name: "success_action_redirect", body: []byte("https://app.example.test/done?ok=1")},
			{name: "X-Amz-Meta-Tag", body: []byte("photo-2026")},
			{name: "x-ignore-submit", body: []byte("Upload")},
			{name: "policy", body: []byte(policyB64)},
			{name: "X-Amz-Signature", body: []byte(sig)},
			// Adversarial traversal filename must be sanitized to "avatar.png".
			{name: "file", filename: "../../evil/avatar.png", body: []byte("PNG-IMAGE-BYTES")},
		})

		up, err := ParseAndVerifyPostStream(context.Background(), req, "uploads", resolver, PostPolicyOptions{
			Now:            now,
			RemainingQuota: 1024,
		})
		if err != nil {
			t.Fatalf("ParseAndVerifyPostStream failed: %v", err)
		}
		defer func() { _ = up.File.Close() }()

		if up.Key != "user/alice/avatar.png" {
			t.Fatalf("Key = %q, want %q", up.Key, "user/alice/avatar.png")
		}
		if up.Filename != "avatar.png" {
			t.Fatalf("Filename = %q, want avatar.png", up.Filename)
		}
		if up.SuccessActionRedirect != "https://app.example.test/done?ok=1" {
			t.Fatalf("SuccessActionRedirect = %q", up.SuccessActionRedirect)
		}
		if up.UserMetadata["tag"] != "photo-2026" {
			t.Fatalf("UserMetadata = %+v", up.UserMetadata)
		}
		data, err := io.ReadAll(up.File)
		if err != nil || string(data) != "PNG-IMAGE-BYTES" {
			t.Fatalf("File ReadAll = (%q, %v)", data, err)
		}
	})

	t.Run("file part before policy fails immediately without reading file payload", func(t *testing.T) {
		boundary := "testboundary123"
		prefix := "--" + boundary + "\r\n" +
			`Content-Disposition: form-data; name="file"; filename="big.bin"` + "\r\n" +
			"Content-Type: application/octet-stream\r\n\r\n"
		req := httptest.NewRequest(http.MethodPost, "http://s3.local/uploads", &failOnReadReader{
			prefix: []byte(prefix),
			t:      t,
		})
		req.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)

		if _, err := ParseAndVerifyPostStream(context.Background(), req, "uploads", resolver, PostPolicyOptions{Now: now}); !errors.Is(err, ErrInvalidPolicyDocument) {
			t.Fatalf("file before policy: got %v, want ErrInvalidPolicyDocument", err)
		}
	})

	t.Run("content-length-range and remaining quota bounds", func(t *testing.T) {
		makeUpload := func(fileBytes []byte, remQuota int64) (*PostUpload, error) {
			policy := map[string]any{
				"expiration": now.Add(time.Hour).Format(time.RFC3339),
				"conditions": []any{
					map[string]string{"bucket": "uploads"},
					map[string]string{"key": "obj.bin"},
					map[string]string{"x-amz-algorithm": Algorithm},
					map[string]string{"x-amz-credential": credStr},
					map[string]string{"x-amz-date": amzDate},
					map[string]string{"x-amz-security-token": sessTok},
					[]any{"content-length-range", 5, 10},
				},
			}
			policyB64, sig := signPostPolicy(t, policy, scope, "post-secret-key-0123456789")
			req := buildMultipartRequest(t, []multipartPartSpec{
				{name: "key", body: []byte("obj.bin")},
				{name: "X-Amz-Algorithm", body: []byte(Algorithm)},
				{name: "X-Amz-Credential", body: []byte(credStr)},
				{name: "X-Amz-Date", body: []byte(amzDate)},
				{name: "X-Amz-Security-Token", body: []byte(sessTok)},
				{name: "policy", body: []byte(policyB64)},
				{name: "X-Amz-Signature", body: []byte(sig)},
				{name: "file", filename: "obj.bin", body: fileBytes},
			})
			return ParseAndVerifyPostStream(context.Background(), req, "uploads", resolver, PostPolicyOptions{
				Now:            now,
				RemainingQuota: remQuota,
			})
		}

		// Below min (4 < 5) -> ErrEntityTooSmall.
		upSmall, err := makeUpload([]byte("1234"), 100)
		if err != nil {
			t.Fatalf("makeUpload small: %v", err)
		}
		if _, err := io.ReadAll(upSmall.File); !errors.Is(err, ErrEntityTooSmall) {
			t.Fatalf("small upload: got %v, want ErrEntityTooSmall", err)
		}
		_ = upSmall.File.Close()

		// Above policy max (11 > 10, quota=100) -> ErrEntityTooLarge.
		upBig, err := makeUpload([]byte("0123456789A"), 100)
		if err != nil {
			t.Fatalf("makeUpload big: %v", err)
		}
		if _, err := io.ReadAll(upBig.File); !errors.Is(err, ErrEntityTooLarge) {
			t.Fatalf("big upload: got %v, want ErrEntityTooLarge", err)
		}
		_ = upBig.File.Close()

		// Quota tighter than policy max (quota=7 < policyMax=10, payload=8) -> storage.ErrQuotaExceeded.
		upQuota, err := makeUpload([]byte("01234567"), 7)
		if err != nil {
			t.Fatalf("makeUpload quota: %v", err)
		}
		if _, err := io.ReadAll(upQuota.File); !errors.Is(err, storage.ErrQuotaExceeded) {
			t.Fatalf("quota-capped upload: got %v, want storage.ErrQuotaExceeded", err)
		}
		_ = upQuota.File.Close()

		// Exact boundary (10 bytes, quota=10) succeeds.
		upExact, err := makeUpload([]byte("0123456789"), 10)
		if err != nil {
			t.Fatalf("makeUpload exact: %v", err)
		}
		got, err := io.ReadAll(upExact.File)
		_ = upExact.File.Close()
		if err != nil || string(got) != "0123456789" {
			t.Fatalf("exact upload = (%q, %v)", got, err)
		}

		// Zero remaining quota: 0-byte upload succeeds (without min), 1-byte upload fails with ErrQuotaExceeded.
		zeroPolicy := map[string]any{
			"expiration": now.Add(time.Hour).Format(time.RFC3339),
			"conditions": []any{
				map[string]string{"bucket": "uploads"},
				map[string]string{"key": "zero.bin"},
				map[string]string{"x-amz-algorithm": Algorithm},
				map[string]string{"x-amz-credential": credStr},
				map[string]string{"x-amz-date": amzDate},
				map[string]string{"x-amz-security-token": sessTok},
			},
		}
		zeroB64, zeroSig := signPostPolicy(t, zeroPolicy, scope, "post-secret-key-0123456789")
		for _, tc := range []struct {
			body    []byte
			wantErr error
		}{
			{body: nil, wantErr: nil},
			{body: []byte("x"), wantErr: storage.ErrQuotaExceeded},
		} {
			reqZero := buildMultipartRequest(t, []multipartPartSpec{
				{name: "key", body: []byte("zero.bin")},
				{name: "X-Amz-Algorithm", body: []byte(Algorithm)},
				{name: "X-Amz-Credential", body: []byte(credStr)},
				{name: "X-Amz-Date", body: []byte(amzDate)},
				{name: "X-Amz-Security-Token", body: []byte(sessTok)},
				{name: "policy", body: []byte(zeroB64)},
				{name: "X-Amz-Signature", body: []byte(zeroSig)},
				{name: "file", filename: "zero.bin", body: tc.body},
			})
			upZ, err := ParseAndVerifyPostStream(context.Background(), reqZero, "uploads", resolver, PostPolicyOptions{
				Now:            now,
				RemainingQuota: 0,
			})
			if err != nil {
				t.Fatalf("zero-quota ParseAndVerifyPostStream: %v", err)
			}
			_, err = io.ReadAll(upZ.File)
			_ = upZ.File.Close()
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("zero-quota len=%d: got %v, want %v", len(tc.body), err, tc.wantErr)
			}
		}
	})

	t.Run("expired policy rejected", func(t *testing.T) {
		policy := map[string]any{
			"expiration": now.Add(-time.Second).Format(time.RFC3339),
			"conditions": []any{
				map[string]string{"bucket": "uploads"},
				map[string]string{"key": "obj.bin"},
				map[string]string{"x-amz-algorithm": Algorithm},
				map[string]string{"x-amz-credential": credStr},
				map[string]string{"x-amz-date": amzDate},
				map[string]string{"x-amz-security-token": sessTok},
			},
		}
		policyB64, sig := signPostPolicy(t, policy, scope, "post-secret-key-0123456789")
		req := buildMultipartRequest(t, []multipartPartSpec{
			{name: "key", body: []byte("obj.bin")},
			{name: "X-Amz-Algorithm", body: []byte(Algorithm)},
			{name: "X-Amz-Credential", body: []byte(credStr)},
			{name: "X-Amz-Date", body: []byte(amzDate)},
			{name: "X-Amz-Security-Token", body: []byte(sessTok)},
			{name: "policy", body: []byte(policyB64)},
			{name: "X-Amz-Signature", body: []byte(sig)},
			{name: "file", filename: "obj.bin", body: []byte("data")},
		})
		if _, err := ParseAndVerifyPostStream(context.Background(), req, "uploads", resolver, PostPolicyOptions{Now: now}); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("expired policy: got %v, want ErrAccessDenied", err)
		}
	})

	t.Run("redirect CRLF and non-http scheme rejected", func(t *testing.T) {
		for _, bad := range []string{
			"javascript:alert(1)",
			"ftp://example.com/file",
			"//evil.com/path",
			"https://example.com/ok\r\nX-Injected: 1",
			"https://example.com/ok\nLocation: https://evil.com",
			"http:///no-host",
		} {
			if err := ValidateRedirectURL(bad); !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("ValidateRedirectURL(%q) = %v, want ErrInvalidArgument", bad, err)
			}
		}
		for _, good := range []string{
			"http://example.com/ok",
			"https://app.example.test:8443/done?x=1",
		} {
			if err := ValidateRedirectURL(good); err != nil {
				t.Fatalf("ValidateRedirectURL(%q) unexpected err: %v", good, err)
			}
		}
	})

	t.Run("filename sanitization rejects NUL, control chars, and dot segments", func(t *testing.T) {
		if got, err := SanitizePostFilename(`C:\Users\bob\pic.jpg`); err != nil || got != "pic.jpg" {
			t.Fatalf("Windows path sanitize = (%q, %v), want (pic.jpg, nil)", got, err)
		}
		for _, bad := range []string{"", ".", "..", "/", "a\x00b.txt", "a\r\nb.txt", "a\x1fb.txt", "a\x7fb.txt"} {
			if got, err := SanitizePostFilename(bad); !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("SanitizePostFilename(%q) = (%q, %v), want ErrInvalidArgument", bad, got, err)
			}
		}
	})

	t.Run("pre-file DoS caps enforced (>64 parts, >256 KiB, >64 KiB policy)", func(t *testing.T) {
		// > 64 pre-file parts.
		var many []multipartPartSpec
		for i := range MaxPostPreFileParts + 1 {
			many = append(many, multipartPartSpec{name: fmt.Sprintf("x-ignore-%d", i), body: []byte("v")})
		}
		many = append(many, multipartPartSpec{name: "file", filename: "a.txt", body: []byte("x")})
		reqMany := buildMultipartRequest(t, many)
		if _, err := ParseAndVerifyPostStream(context.Background(), reqMany, "uploads", resolver, PostPolicyOptions{Now: now}); !errors.Is(err, ErrInvalidPolicyDocument) {
			t.Fatalf(">64 pre-file parts: got %v, want ErrInvalidPolicyDocument", err)
		}

		// > 256 KiB pre-file bytes.
		reqHugeFields := buildMultipartRequest(t, []multipartPartSpec{
			{name: "x-ignore-blob", body: bytes.Repeat([]byte("a"), MaxPostPreFileBytes+10)},
			{name: "file", filename: "a.txt", body: []byte("x")},
		})
		if _, err := ParseAndVerifyPostStream(context.Background(), reqHugeFields, "uploads", resolver, PostPolicyOptions{Now: now}); !errors.Is(err, ErrInvalidPolicyDocument) {
			t.Fatalf(">256 KiB pre-file bytes: got %v, want ErrInvalidPolicyDocument", err)
		}

		// > 64 KiB decoded policy JSON.
		hugePolicyJSON := []byte(`{"expiration":"2026-12-06T16:00:00Z","conditions":[{"key":"` + strings.Repeat("k", MaxPostPolicyBytes) + `"}]}`)
		if _, err := parsePostPolicyJSON(hugePolicyJSON); !errors.Is(err, ErrInvalidPolicyDocument) {
			t.Fatalf(">64 KiB policy JSON: got %v, want ErrInvalidPolicyDocument", err)
		}
	})

	t.Run("uncovered extra form field rejected", func(t *testing.T) {
		policy := map[string]any{
			"expiration": now.Add(time.Hour).Format(time.RFC3339),
			"conditions": []any{
				map[string]string{"bucket": "uploads"},
				map[string]string{"key": "obj.bin"},
				map[string]string{"x-amz-algorithm": Algorithm},
				map[string]string{"x-amz-credential": credStr},
				map[string]string{"x-amz-date": amzDate},
				map[string]string{"x-amz-security-token": sessTok},
			},
		}
		policyB64, sig := signPostPolicy(t, policy, scope, "post-secret-key-0123456789")
		req := buildMultipartRequest(t, []multipartPartSpec{
			{name: "key", body: []byte("obj.bin")},
			{name: "acl", body: []byte("public-read")}, // NOT covered by policy!
			{name: "X-Amz-Algorithm", body: []byte(Algorithm)},
			{name: "X-Amz-Credential", body: []byte(credStr)},
			{name: "X-Amz-Date", body: []byte(amzDate)},
			{name: "X-Amz-Security-Token", body: []byte(sessTok)},
			{name: "policy", body: []byte(policyB64)},
			{name: "X-Amz-Signature", body: []byte(sig)},
			{name: "file", filename: "obj.bin", body: []byte("data")},
		})
		if _, err := ParseAndVerifyPostStream(context.Background(), req, "uploads", resolver, PostPolicyOptions{Now: now}); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("uncovered extra field: got %v, want ErrAccessDenied", err)
		}
	})

	t.Run("null values in policy conditions rejected", func(t *testing.T) {
		for _, raw := range []string{
			`{"expiration":"2026-12-06T16:00:00Z","conditions":[{"key":null}]}`,
			`{"expiration":"2026-12-06T16:00:00Z","conditions":[["starts-with","$key",null]]}`,
			`{"expiration":"2026-12-06T16:00:00Z","conditions":[["eq","$key",null]]}`,
			`{"expiration":"2026-12-06T16:00:00Z","conditions":[["eq",null,"abc"]]}`,
			`{"expiration":"2026-12-06T16:00:00Z","conditions":[[null,"$key","abc"]]}`,
		} {
			if _, err := parsePostPolicyJSON([]byte(raw)); !errors.Is(err, ErrInvalidPolicyDocument) {
				t.Fatalf("parsePostPolicyJSON(%s) = %v, want ErrInvalidPolicyDocument", raw, err)
			}
		}
	})

	t.Run("trailing multipart parts after file rejected", func(t *testing.T) {
		policy := map[string]any{
			"expiration": now.Add(time.Hour).Format(time.RFC3339),
			"conditions": []any{
				map[string]string{"bucket": "uploads"},
				map[string]string{"key": "obj.bin"},
				map[string]string{"x-amz-algorithm": Algorithm},
				map[string]string{"x-amz-credential": credStr},
				map[string]string{"x-amz-date": amzDate},
				map[string]string{"x-amz-security-token": sessTok},
				[]any{"content-length-range", 1, 4},
			},
		}
		policyB64, sig := signPostPolicy(t, policy, scope, "post-secret-key-0123456789")
		baseParts := func(fileBody []byte, extra multipartPartSpec) []multipartPartSpec {
			return []multipartPartSpec{
				{name: "key", body: []byte("obj.bin")},
				{name: "X-Amz-Algorithm", body: []byte(Algorithm)},
				{name: "X-Amz-Credential", body: []byte(credStr)},
				{name: "X-Amz-Date", body: []byte(amzDate)},
				{name: "X-Amz-Security-Token", body: []byte(sessTok)},
				{name: "policy", body: []byte(policyB64)},
				{name: "X-Amz-Signature", body: []byte(sig)},
				{name: "file", filename: "obj.bin", body: fileBody},
				extra,
			}
		}

		for _, tc := range []struct {
			name     string
			fileBody []byte
			extra    multipartPartSpec
		}{
			{"trailing field below max", []byte("abc"), multipartPartSpec{name: "acl", body: []byte("public-read")}},
			{"trailing second file", []byte("abc"), multipartPartSpec{name: "file", filename: "other.bin", body: []byte("x")}},
			{"trailing field at exact max limit", []byte("abcd"), multipartPartSpec{name: "key", body: []byte("override.bin")}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := buildMultipartRequest(t, baseParts(tc.fileBody, tc.extra))
				up, err := ParseAndVerifyPostStream(context.Background(), req, "uploads", resolver, PostPolicyOptions{Now: now, RemainingQuota: -1})
				if err != nil {
					t.Fatalf("ParseAndVerifyPostStream: %v", err)
				}
				defer func() { _ = up.File.Close() }()
				if _, err := io.ReadAll(up.File); !errors.Is(err, ErrInvalidPolicyDocument) {
					t.Fatalf("io.ReadAll(up.File) = %v, want ErrInvalidPolicyDocument", err)
				}
			})
		}
	})
}

func TestVerifyHeaderAWSChunkedContentEncodingValidation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	const secret = "chunked-enc-secret-0123456789"
	cred := newTestCredential(t, "AKIAENCTEST", secret, nil, false)
	resolver := staticResolver(cred)

	// Streaming modes without Content-Encoding: aws-chunked must be rejected.
	for _, tc := range []struct {
		name    string
		payload string
		trailer string
	}{
		{"signed missing aws-chunked", StreamingPayload, ""},
		{"signed-trailer missing aws-chunked", StreamingPayloadTrailer, "x-amz-checksum-crc32c"},
		{"unsigned-trailer missing aws-chunked", StreamingUnsignedPayloadTrailer, "x-amz-checksum-crc32c"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "http://s3.local/bucket/obj.bin", nil)
			req.Header.Set("X-Amz-Decoded-Content-Length", "5")
			headers := []string{"host", "x-amz-content-sha256", "x-amz-date", "x-amz-decoded-content-length"}
			if tc.trailer != "" {
				req.Header.Set("X-Amz-Trailer", tc.trailer)
				headers = append(headers, "x-amz-trailer")
			}
			signTestRequest(t, req, cred.Model.AccessKeyID, secret, awsTestRegion, now, tc.payload, headers)
			if _, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: now}); !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("VerifyHeader(%s) = %v, want ErrInvalidArgument", tc.name, err)
			}
		})
	}

	// Non-streaming modes carrying Content-Encoding: aws-chunked must be accepted
	// as non-streaming requests so S3 handlers can strip aws-chunked from metadata.
	emptySHA := sha256Hex(nil)
	for _, tc := range []struct {
		name     string
		payload  string
		encoding string
		wantMode PayloadMode
	}{
		{"unsigned with aws-chunked", UnsignedPayload, "aws-chunked", PayloadUnsigned},
		{"hex sha256 with aws-chunked", emptySHA, "aws-chunked", PayloadHexSHA256},
		{"hex sha256 with aws-chunked and gzip", emptySHA, "aws-chunked, gzip", PayloadHexSHA256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "http://s3.local/bucket/obj.bin", nil)
			req.Header.Set("Content-Encoding", tc.encoding)
			signTestRequest(t, req, cred.Model.AccessKeyID, secret, awsTestRegion, now, tc.payload,
				[]string{"content-encoding", "host", "x-amz-content-sha256", "x-amz-date"})
			vr, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: now})
			if err != nil {
				t.Fatalf("VerifyHeader(%s) = %v, want nil", tc.name, err)
			}
			defer vr.Close()
			if vr.PayloadMode != tc.wantMode || vr.DecodedContentLength != -1 {
				t.Fatalf("VerifyHeader(%s) mode=%v decodedLen=%d, want mode=%v decodedLen=-1",
					tc.name, vr.PayloadMode, vr.DecodedContentLength, tc.wantMode)
			}
		})
	}

	// Combined Content-Encoding ("aws-chunked, gzip") must be accepted for streaming mode.
	t.Run("combined aws-chunked and gzip accepted", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "http://s3.local/bucket/obj.gz", nil)
		req.Header.Set("Content-Encoding", "aws-chunked, gzip")
		req.Header.Set("X-Amz-Decoded-Content-Length", "5")
		signTestRequest(t, req, cred.Model.AccessKeyID, secret, awsTestRegion, now, StreamingPayload,
			[]string{"content-encoding", "host", "x-amz-content-sha256", "x-amz-date", "x-amz-decoded-content-length"})
		vr, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: now})
		if err != nil {
			t.Fatalf("VerifyHeader(aws-chunked, gzip) = %v, want nil", err)
		}
		vr.Close()
	})
}

func TestVerifyPresignedDuplicateSecurityTokenHeaderRejected(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	sessTok := "sts-presign-dup-token"
	cred := newTestCredential(t, "AKIASTSPRESIGN", "secret-presign-key-1234567890", &sessTok, false)
	resolver := staticResolver(cred)

	req := makePresignedRequest(
		t,
		http.MethodGet,
		"s3.example.test",
		"/bucket/obj.txt",
		"",
		"AKIASTSPRESIGN",
		"secret-presign-key-1234567890",
		"us-east-1",
		now,
		300,
		sessTok,
	)

	// Matching single header succeeds.
	okReq := req.Clone(context.Background())
	okReq.Header.Set("X-Amz-Security-Token", sessTok)
	if _, err := VerifyPresigned(context.Background(), okReq, resolver, VerifyOptions{Now: now}); err != nil {
		t.Fatalf("VerifyPresigned with matching single X-Amz-Security-Token: %v", err)
	}

	// Duplicate X-Amz-Security-Token headers (even when first matches) must fail with ErrInvalidToken.
	dupMismatch := req.Clone(context.Background())
	dupMismatch.Header.Add("X-Amz-Security-Token", sessTok)
	dupMismatch.Header.Add("X-Amz-Security-Token", "bogus-second-token")
	if _, err := VerifyPresigned(context.Background(), dupMismatch, resolver, VerifyOptions{Now: now}); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("VerifyPresigned duplicate mismatched token headers = %v, want ErrInvalidToken", err)
	}

	dupIdentical := req.Clone(context.Background())
	dupIdentical.Header.Add("X-Amz-Security-Token", sessTok)
	dupIdentical.Header.Add("X-Amz-Security-Token", sessTok)
	if _, err := VerifyPresigned(context.Background(), dupIdentical, resolver, VerifyOptions{Now: now}); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("VerifyPresigned duplicate identical token headers = %v, want ErrInvalidToken", err)
	}
}
