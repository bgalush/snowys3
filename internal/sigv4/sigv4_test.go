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

func assertHeaderAuthError(t *testing.T, req *http.Request, resolver CredentialResolver, now time.Time, wantErr error) {
	t.Helper()
	vr, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: now})
	if vr != nil {
		vr.Close()
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("VerifyHeader err = %v, want %v", err, wantErr)
	}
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

func assertPresignedError(t *testing.T, req *http.Request, resolver CredentialResolver, now time.Time, wantErr error) {
	t.Helper()
	vr, err := VerifyPresigned(context.Background(), req, resolver, VerifyOptions{Now: now})
	if vr != nil {
		vr.Close()
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("VerifyPresigned err = %v, want %v", err, wantErr)
	}
}

func TestOfficialAWSSigV4GetVectors(t *testing.T) {
	t.Parallel()
	resolver := staticResolver(newTestCredential(t, awsTestAccessKey, awsTestSecretKey, nil, false))
	baseTime := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name    string
		url     string
		headers map[string]string
		auth    string
	}{
		{
			name:    "GET Object",
			url:     "http://examplebucket.s3.amazonaws.com/test.txt",
			headers: map[string]string{"Range": "bytes=0-9"},
			auth: "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " +
				"SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, " +
				"Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
		},
		{
			name: "GET Bucket List Objects",
			url:  "http://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J",
			auth: "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " +
				"SignedHeaders=host;x-amz-content-sha256;x-amz-date, " +
				"Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
		},
		{
			name: "GET Bucket Lifecycle (valueless query param)",
			url:  "http://examplebucket.s3.amazonaws.com/?lifecycle",
			auth: "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " +
				"SignedHeaders=host;x-amz-content-sha256;x-amz-date, " +
				"Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.url, nil)
			req.Header.Set("x-amz-content-sha256", EmptyPayloadSHA256)
			req.Header.Set("x-amz-date", "20130524T000000Z")
			req.Header.Set("Authorization", tc.auth)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			vr, err := VerifyRequest(context.Background(), req, resolver, VerifyOptions{Now: baseTime})
			if err != nil {
				t.Fatalf("VerifyRequest(%s) failed: %v", tc.name, err)
			}
			defer vr.Close()
			if vr.Mode != AuthHeader || vr.AccessKeyID != awsTestAccessKey || vr.PayloadMode != PayloadHexSHA256 {
				t.Fatalf("unexpected VerifiedRequest: %+v", vr)
			}
		})
	}
}

func TestOfficialAWSSigV4PutAndPresignVectors(t *testing.T) {
	t.Parallel()
	resolver := staticResolver(newTestCredential(t, awsTestAccessKey, awsTestSecretKey, nil, false))
	baseTime := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)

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
		if err != nil || resolveTrailer != nil {
			t.Fatalf("WrapBody(%q) = (trailer=%v, err=%v), want (nil, nil)", rawURI, resolveTrailer != nil, err)
		}
		got, err := io.ReadAll(body)
		_ = body.Close()
		if err != nil || string(got) != payload {
			t.Fatalf("ReadAll(%q) = (%q, %v), want (%q, nil)", rawURI, got, err, payload)
		}
	}

	// Official Presigned URL GET Object vector: valid 12h after creation (beyond 15m header skew, within 86400s).
	target := "http://examplebucket.s3.amazonaws.com/test.txt" +
		"?X-Amz-Algorithm=AWS4-HMAC-SHA256" +
		"&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request" +
		"&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host" +
		"&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
	vr, err := VerifyRequest(context.Background(), httptest.NewRequest(http.MethodGet, target, nil), resolver, VerifyOptions{Now: baseTime.Add(12 * time.Hour)})
	if err != nil {
		t.Fatalf("VerifyRequest presigned URL failed: %v", err)
	}
	if vr.Mode != AuthPresigned || vr.PayloadMode != PayloadUnsigned {
		t.Fatalf("unexpected presigned VerifiedRequest: %+v", vr)
	}
}

func TestOfficialAWSSigV4StreamingChunkedVector(t *testing.T) {
	t.Parallel()
	resolver := staticResolver(newTestCredential(t, awsTestAccessKey, awsTestSecretKey, nil, false))
	baseTime := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)

	var wire bytes.Buffer
	wire.WriteString("10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n")
	wire.Write(bytes.Repeat([]byte{'a'}, 65536))
	wire.WriteString("\r\n")
	wire.WriteString("400;chunk-signature=0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n")
	wire.Write(bytes.Repeat([]byte{'a'}, 1024))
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
	if err != nil || len(decoded) != 66560 || !bytes.Equal(decoded, bytes.Repeat([]byte{'a'}, 66560)) {
		t.Fatalf("ReadAll chunked stream = (len=%d, err=%v), want 66560 'a's", len(decoded), err)
	}
	if trailer, err := resolveTrailer(); err != nil || trailer.Algorithm != storage.ChecksumNone {
		t.Fatalf("ResolveTrailer = (%+v, %v), want empty nil", trailer, err)
	}
}

func TestOfficialAWSSigV4BrowserPostVector(t *testing.T) {
	t.Parallel()
	resolver := staticResolver(newTestCredential(t, awsTestAccessKey, awsTestSecretKey, nil, false))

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

	assertHeaderAuthError(t, req, resolver, now, nil)

	// Modifying raw Host must fail verification.
	req.Host = "other-bucket.s3.example.test:9000"
	assertHeaderAuthError(t, req, resolver, now, ErrSignatureDoesNotMatch)
}

func newSignedGetReq(t *testing.T, ak, secret string, ts time.Time, secTok string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://s3.local/b/k", nil)
	hdrs := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	if secTok != "" {
		req.Header.Set("X-Amz-Security-Token", secTok)
		hdrs = append(hdrs, "x-amz-security-token")
	}
	signTestRequest(t, req, ak, secret, awsTestRegion, ts, UnsignedPayload, hdrs)
	return req
}

func TestHeaderAuthModeDetectionAndResolverErrors(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	resolver := staticResolver(newTestCredential(t, "AKIALONGTERM123456", "secret-longterm-1234567890", nil, false))

	// Unauthenticated returns AuthNone and nil.
	unauth := httptest.NewRequest(http.MethodGet, "http://s3.local/bucket/obj", nil)
	if mode, err := DetectAuthMode(unauth); err != nil || mode != AuthNone {
		t.Fatalf("DetectAuthMode = (%v, %v), want (AuthNone, nil)", mode, err)
	}
	if vr, err := VerifyRequest(context.Background(), unauth, resolver, VerifyOptions{Now: now}); err != nil || vr != nil {
		t.Fatalf("VerifyRequest = (%v, %v), want (nil, nil)", vr, err)
	}

	// Malformed Authorization must never fall back to anonymous.
	malformed := httptest.NewRequest(http.MethodGet, "http://s3.local/public/obj", nil)
	malformed.Header.Set("Authorization", "AWS AKIA:bad")
	if mode, err := DetectAuthMode(malformed); err != nil || mode != AuthHeader {
		t.Fatalf("DetectAuthMode malformed = (%v, %v), want (AuthHeader, nil)", mode, err)
	}
	if _, err := VerifyRequest(context.Background(), malformed, resolver, VerifyOptions{Now: now}); !errors.Is(err, ErrAuthorizationHeaderMalformed) {
		t.Fatalf("VerifyRequest malformed = %v, want ErrAuthorizationHeaderMalformed", err)
	}

	// Mixed header and query auth rejected across all parsers.
	mixed := httptest.NewRequest(http.MethodGet, "http://s3.local/b/k?X-Amz-Signature=deadbeef", nil)
	mixed.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=a/20261206/us-east-1/s3/aws4_request, SignedHeaders=host, Signature="+strings.Repeat("a", 64))
	if _, err := DetectAuthMode(mixed); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("DetectAuthMode mixed = %v, want ErrInvalidArgument", err)
	}
	if _, err := ParseAuthHeader(mixed); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ParseAuthHeader mixed = %v, want ErrInvalidArgument", err)
	}
	if _, err := ParsePresigned(mixed); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ParsePresigned mixed = %v, want ErrInvalidArgument", err)
	}

	// s3auth resolver errors map cleanly and preserve underlying sentinel.
	for _, tc := range []struct {
		src  error
		want error
	}{
		{s3auth.ErrInvalidAccessKeyID, ErrInvalidAccessKeyID},
		{s3auth.ErrExpiredToken, ErrExpiredToken},
		{s3auth.ErrAccessDenied, ErrAccessDenied},
		{s3auth.ErrInvalidToken, ErrInvalidToken},
	} {
		req := newSignedGetReq(t, "AKIATEST", "secret", now, "")
		errResolver := CredentialResolverFunc(func(context.Context, string) (*s3auth.Credential, error) {
			return nil, tc.src
		})
		_, err := VerifyHeader(context.Background(), req, errResolver, VerifyOptions{Now: now})
		if !errors.Is(err, tc.want) || !errors.Is(err, tc.src) {
			t.Fatalf("resolver err %v: got %v, want both %v and %v", tc.src, err, tc.want, tc.src)
		}
	}
}

func TestHeaderAuthSecurityAndEdgeCases(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	sessTok := "session-tok-abc123"
	const (
		longSecret = "secret-longterm-1234567890"
		tempSecret = "secret-tempcred-1234567890"
	)
	longCred := newTestCredential(t, "AKIALONGTERM123456", longSecret, nil, false)
	tempCred := newTestCredential(t, "AKIATEMPCRED123456", tempSecret, &sessTok, true)
	resolver := staticResolver(longCred, tempCred)

	missingHostReq := httptest.NewRequest(http.MethodGet, "http://s3.local/b/k", nil)
	missingHostReq.Header.Set("X-Amz-Date", now.Format(ISO8601BasicFormat))
	missingHostReq.Header.Set("X-Amz-Content-Sha256", UnsignedPayload)
	missingHostReq.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIALONGTERM123456/20261206/us-east-1/s3/aws4_request, SignedHeaders=x-amz-date, Signature="+strings.Repeat("a", 64))

	for _, tc := range []struct {
		name    string
		req     *http.Request
		wantErr error
	}{
		{"skew +15m boundary", newSignedGetReq(t, longCred.Model.AccessKeyID, longSecret, now.Add(15*time.Minute), ""), nil},
		{"skew -15m boundary", newSignedGetReq(t, longCred.Model.AccessKeyID, longSecret, now.Add(-15*time.Minute), ""), nil},
		{"skew +15m1s rejected", newSignedGetReq(t, longCred.Model.AccessKeyID, longSecret, now.Add(15*time.Minute+time.Second), ""), ErrRequestTimeTooSkewed},
		{"skew -15m1s rejected", newSignedGetReq(t, longCred.Model.AccessKeyID, longSecret, now.Add(-(15*time.Minute + time.Second)), ""), ErrRequestTimeTooSkewed},
		{"temp cred valid token", newSignedGetReq(t, tempCred.Model.AccessKeyID, tempSecret, now, sessTok), nil},
		{"temp cred wrong token", newSignedGetReq(t, tempCred.Model.AccessKeyID, tempSecret, now, "wrong-token"), ErrInvalidToken},
		{"long-term cred with token", newSignedGetReq(t, longCred.Model.AccessKeyID, longSecret, now, sessTok), ErrInvalidToken},
		{"missing host in SignedHeaders", missingHostReq, ErrAuthorizationHeaderMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertHeaderAuthError(t, tc.req, resolver, now, tc.wantErr)
		})
	}
}

func TestHeaderAuthDateFallbackAndBodyDigest(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	const secret = "secret-longterm-1234567890"
	cred := newTestCredential(t, "AKIALONGTERM123456", secret, nil, false)
	resolver := staticResolver(cred)

	t.Run("Date header fallback without X-Amz-Date", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://s3.local/b/k", nil)
		req.Header.Set("Date", now.UTC().Format(http.TimeFormat))
		req.Header.Set("X-Amz-Content-Sha256", UnsignedPayload)
		scope := Scope{Date: now.UTC().Format(DateScopeFormat), Region: awsTestRegion, Service: RequiredService}
		signed := []string{"date", "host", "x-amz-content-sha256"}
		ch, _ := CanonicalHeaders(req, signed)
		cr := BuildCanonicalRequest(req.Method, CanonicalURI(req), "", ch, strings.Join(signed, ";"), UnsignedPayload)
		sts := BuildStringToSign(Algorithm, now.UTC().Format(ISO8601BasicFormat), scope, sha256Hex([]byte(cr)))
		k := deriveSigningKey([]byte(secret), scope)
		sig := hex.EncodeToString(hmacSHA256(k, []byte(sts)))
		clear(k)
		req.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
			Algorithm, cred.Model.AccessKeyID, scope.String(), strings.Join(signed, ";"), sig))

		assertHeaderAuthError(t, req, resolver, now, nil)
	})

	t.Run("SHA256VerifyReader detects tampered body and stays sticky", func(t *testing.T) {
		payload := []byte("expected payload")
		req := httptest.NewRequest(http.MethodPut, "http://s3.local/b/k", bytes.NewReader([]byte("tampered payload")))
		signTestRequest(t, req, cred.Model.AccessKeyID, secret, awsTestRegion,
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
		var buf [1]byte
		if _, err := rc.Read(buf[:]); !errors.Is(err, ErrBadDigest) {
			t.Fatalf("expected sticky ErrBadDigest on second Read, got %v", err)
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

	// Valid min (1s) and max (7d) expires bounds; 1s past expiration fails with ErrAccessDenied.
	for _, exp := range []int{1, 604800} {
		req := makePresignedRequest(t, http.MethodGet, "s3.local:9000", "/bucket/a//b.txt", "response-content-type=text%2Fplain",
			cred.Model.AccessKeyID, "presign-secret-key-0123456789", awsTestRegion, now, exp, "")
		expAt := now.Add(time.Duration(exp) * time.Second)
		assertPresignedError(t, req, resolver, expAt, nil)
		assertPresignedError(t, req, resolver, expAt.Add(time.Second), ErrAccessDenied)
	}

	// Invalid X-Amz-Expires and duplicate X-Amz-* query params rejected.
	const baseSuffix = "&X-Amz-Credential=AKIAPRESIGN123456%2F20261206%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261206T120000Z&X-Amz-SignedHeaders=host&X-Amz-Signature="
	sig64 := strings.Repeat("a", 64)
	for _, badExp := range []string{"0", "-1", "604801", "+60", "abc", ""} {
		raw := "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=" + badExp + baseSuffix + sig64
		if _, err := ParsePresignedQuery(raw); !errors.Is(err, ErrAuthorizationHeaderMalformed) {
			t.Fatalf("X-Amz-Expires=%q: got %v, want ErrAuthorizationHeaderMalformed", badExp, err)
		}
	}
	for _, dupParam := range []string{"X-Amz-Expires", "x-amz-expires", "%58-Amz-Expires"} {
		raw := "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=60&" + dupParam + "=600" + baseSuffix + sig64
		if _, err := ParsePresignedQuery(raw); !errors.Is(err, ErrAuthorizationHeaderMalformed) {
			t.Fatalf("duplicate param %q: got %v, want ErrAuthorizationHeaderMalformed", dupParam, err)
		}
	}

	// Future presigned date beyond skew rejected.
	futureReq := makePresignedRequest(t, http.MethodGet, "s3.local", "/b/k", "",
		cred.Model.AccessKeyID, "presign-secret-key-0123456789", awsTestRegion, now.Add(20*time.Minute), 300, "")
	assertPresignedError(t, futureReq, resolver, now, ErrRequestTimeTooSkewed)

	// Presigned URL with temporary session token succeeds; conflicting header token rejected.
	tempReq := makePresignedRequest(t, http.MethodGet, "s3.local", "/b/k", "",
		tempCred.Model.AccessKeyID, "presign-temp-secret-0123456789", awsTestRegion, now, 300, sessTok)
	assertPresignedError(t, tempReq, resolver, now, nil)
	tempReq.Header.Set("X-Amz-Security-Token", "other-token")
	assertPresignedError(t, tempReq, resolver, now, ErrInvalidToken)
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

func verifySignedTrailerAlgorithm(
	t *testing.T,
	now time.Time,
	scope Scope,
	cred *s3auth.Credential,
	secret string,
	resolver CredentialResolver,
	payload []byte,
	chunks [][]byte,
	header string,
	alg storage.ChecksumAlgorithm,
) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "http://s3.local/bucket/obj.bin", nil)
	req.Header.Set("Content-Encoding", "aws-chunked")
	req.Header.Set("X-Amz-Decoded-Content-Length", fmt.Sprintf("%d", len(payload)))
	req.Header.Set("X-Amz-Trailer", header)
	seedSig := signTestRequest(t, req, cred.Model.AccessKeyID, secret, awsTestRegion, now, StreamingPayloadTrailer,
		[]string{"content-encoding", "host", "x-amz-content-sha256", "x-amz-date", "x-amz-decoded-content-length", "x-amz-trailer"})

	checksumB64 := computeChecksumBase64(t, alg, payload)
	wire := buildSignedChunkedStream(now.Format(ISO8601BasicFormat), scope, secret, seedSig, chunks, map[string]string{header: checksumB64}, true)

	vr, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: now})
	if err != nil {
		t.Fatalf("VerifyHeader: %v", err)
	}
	defer vr.Close()
	if vr.TrailerAlgorithm != alg {
		t.Fatalf("TrailerAlgorithm = %q, want %q", vr.TrailerAlgorithm, alg)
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
	// Tiny 5-byte buffer exercises multi-read chunk boundaries.
	if _, err := io.CopyBuffer(io.MultiWriter(writers...), rc, make([]byte, 5)); err != nil {
		t.Fatalf("CopyBuffer: %v", err)
	}
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatalf("decoded payload mismatch")
	}

	vals, err := validator.Verify(md5H.Sum(nil), shaH.Sum(nil))
	if err != nil || vals.Algorithm != alg || vals.Value != checksumB64 {
		t.Fatalf("Verify = (%q, %q, %v), want (%q, %q, nil)", vals.Algorithm, vals.Value, err, alg, checksumB64)
	}
}

func TestAWSChunkedSignedTrailersAndValidator(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)
	scope := Scope{Date: now.Format(DateScopeFormat), Region: awsTestRegion, Service: RequiredService}
	const secret = "chunked-secret-key-0123456789"
	cred := newTestCredential(t, "AKIACHUNKED123456", secret, nil, false)
	resolver := staticResolver(cred)

	payload := []byte("hello streaming aws-chunked world with trailers!")
	chunks := [][]byte{payload[:11], payload[11:30], payload[30:]}

	for _, tc := range []struct {
		header string
		alg    storage.ChecksumAlgorithm
	}{
		{"x-amz-checksum-crc32", storage.ChecksumCRC32},
		{"x-amz-checksum-crc32c", storage.ChecksumCRC32C},
		{"x-amz-checksum-sha1", storage.ChecksumSHA1},
		{"x-amz-checksum-sha256", storage.ChecksumSHA256},
		{"x-amz-checksum-crc64nvme", storage.ChecksumCRC64NVME},
	} {
		t.Run("signed-trailer-"+string(tc.alg), func(t *testing.T) {
			verifySignedTrailerAlgorithm(t, now, scope, cred, secret, resolver, payload, chunks, tc.header, tc.alg)
		})
	}
}

func TestAWSChunkedUnsignedTrailersAndZeroByte(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)
	amzDate := now.Format(ISO8601BasicFormat)
	scope := Scope{Date: now.Format(DateScopeFormat), Region: awsTestRegion, Service: RequiredService}
	const secret = "chunked-secret-key-0123456789"
	cred := newTestCredential(t, "AKIACHUNKED123456", secret, nil, false)
	resolver := staticResolver(cred)

	payload := []byte("hello streaming aws-chunked world with trailers!")
	chunks := [][]byte{payload[:11], payload[11:30], payload[30:]}

	t.Run("unsigned-trailer valid and corrupted checksum", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "http://s3.local/bucket/unsigned.bin", nil)
		req.Header.Set("Content-Encoding", "aws-chunked")
		req.Header.Set("X-Amz-Decoded-Content-Length", fmt.Sprintf("%d", len(payload)))
		req.Header.Set("X-Amz-Trailer", "x-amz-checksum-crc32c")
		signTestRequest(t, req, cred.Model.AccessKeyID, secret, awsTestRegion, now, StreamingUnsignedPayloadTrailer,
			[]string{"content-encoding", "host", "x-amz-content-sha256", "x-amz-date", "x-amz-decoded-content-length", "x-amz-trailer"})

		vr, err := VerifyHeader(context.Background(), req, resolver, VerifyOptions{Now: now})
		if err != nil {
			t.Fatalf("VerifyHeader: %v", err)
		}

		md5Sum := md5.Sum(payload) // #nosec G401 -- test MD5
		shaSum := sha256.Sum256(payload)

		for _, tc := range []struct {
			name     string
			checksum string
			wantErr  error
		}{
			{"valid", computeChecksumBase64(t, storage.ChecksumCRC32C, payload), nil},
			{"corrupted", computeChecksumBase64(t, storage.ChecksumCRC32C, []byte("different")), storage.ErrBadDigest},
		} {
			wire := buildUnsignedChunkedStream(chunks, map[string]string{"x-amz-checksum-crc32c": tc.checksum})
			rc, resolveTrailer, err := vr.WrapBody(bytes.NewReader(wire))
			if err != nil {
				t.Fatalf("WrapBody(%s): %v", tc.name, err)
			}
			v, _ := storage.NewChecksumValidator(storage.ChecksumSpec{Algorithm: vr.TrailerAlgorithm, ResolveTrailer: resolveTrailer})
			got, readErr := io.ReadAll(io.TeeReader(rc, v.Writer()))
			_ = rc.Close()
			if readErr != nil || !bytes.Equal(got, payload) {
				t.Fatalf("unsigned stream(%s) read failed: err=%v", tc.name, readErr)
			}
			if _, err := v.Verify(md5Sum[:], shaSum[:]); !errors.Is(err, tc.wantErr) {
				t.Fatalf("unsigned trailer(%s) Verify err = %v, want %v", tc.name, err, tc.wantErr)
			}
		}
	})

	t.Run("zero-byte chunked upload succeeds", func(t *testing.T) {
		seedSig := strings.Repeat("1", 64)
		wire := buildSignedChunkedStream(amzDate, scope, secret, seedSig, nil, nil, false)
		cr, err := NewChunkReader(bytes.NewReader(wire), ChunkedConfig{
			Mode:                 PayloadStreamingSigned,
			AmzDate:              amzDate,
			Scope:                scope,
			SeedSignature:        seedSig,
			Secret:               []byte(secret),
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

func flipHexAfter(wire []byte, marker string) []byte {
	idx := bytes.Index(wire, []byte(marker)) + len(marker)
	corrupted := append([]byte(nil), wire...)
	if corrupted[idx] == 'a' {
		corrupted[idx] = 'b'
	} else {
		corrupted[idx] = 'a'
	}
	return corrupted
}

func assertChunkReadError(t *testing.T, wire []byte, cfg ChunkedConfig, wantErr error) {
	t.Helper()
	cr, err := NewChunkReader(bytes.NewReader(wire), cfg)
	if err != nil {
		t.Fatalf("NewChunkReader: %v", err)
	}
	if _, err := io.ReadAll(cr); !errors.Is(err, wantErr) {
		t.Fatalf("ReadAll err = %v, want %v", err, wantErr)
	}
}

func TestAWSChunkedAttacksAndDoSCaps(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)
	amzDate := now.Format(ISO8601BasicFormat)
	scope := Scope{Date: now.Format(DateScopeFormat), Region: awsTestRegion, Service: RequiredService}
	secret := "chunked-attack-secret"
	seedSig := strings.Repeat("a", 64)
	goodCRC := computeChecksumBase64(t, storage.ChecksumCRC32C, []byte("hello"))

	signedCfg := func(decodedLen int64, withTrailer bool) ChunkedConfig {
		cfg := ChunkedConfig{
			Mode:                 PayloadStreamingSigned,
			AmzDate:              amzDate,
			Scope:                scope,
			SeedSignature:        seedSig,
			Secret:               []byte(secret),
			DecodedContentLength: decodedLen,
		}
		if withTrailer {
			cfg.Mode = PayloadStreamingSignedTrailer
			cfg.DeclaredTrailers = []string{"x-amz-checksum-crc32c"}
		}
		return cfg
	}
	unsignedTrailerCfg := ChunkedConfig{
		Mode:                 PayloadStreamingUnsignedTrailer,
		DeclaredTrailers:     []string{"x-amz-checksum-crc32c"},
		DecodedContentLength: 0,
	}

	signedWire := buildSignedChunkedStream(amzDate, scope, secret, seedSig, [][]byte{[]byte("hello")}, nil, false)
	trailerWire := buildSignedChunkedStream(amzDate, scope, secret, seedSig, [][]byte{[]byte("hello")},
		map[string]string{"x-amz-checksum-crc32c": goodCRC}, true)

	var excessiveTrailers bytes.Buffer
	excessiveTrailers.WriteString("0\r\n")
	for i := range MaxTrailerCount + 2 {
		fmt.Fprintf(&excessiveTrailers, "x-amz-checksum-crc32c:val%d\r\n", i)
	}
	excessiveTrailers.WriteString("\r\n")

	for _, tc := range []struct {
		name    string
		wire    []byte
		cfg     ChunkedConfig
		wantErr error
	}{
		{"forged chunk signature", flipHexAfter(signedWire, "chunk-signature="), signedCfg(5, false), ErrSignatureDoesNotMatch},
		{"forged 0-chunk signature", flipHexAfter(signedWire, "0;chunk-signature="), signedCfg(5, false), ErrSignatureDoesNotMatch},
		{"forged trailer signature", flipHexAfter(trailerWire, "x-amz-trailer-signature:"), signedCfg(5, true), ErrSignatureDoesNotMatch},
		{"truncated before 0-chunk terminator", signedWire[:bytes.Index(signedWire, []byte("0;chunk-signature="))], signedCfg(5, false), ErrSignatureDoesNotMatch},
		{"truncated mid-chunk", signedWire[:bytes.Index(signedWire, []byte("hello"))+2], signedCfg(5, false), ErrSignatureDoesNotMatch},
		{"decoded content length short", signedWire, signedCfg(10, false), ErrIncompleteBody},
		{"decoded content length overflow", signedWire, signedCfg(3, false), ErrInvalidArgument},
		{"oversized chunk header cap 4 KiB", bytes.Repeat([]byte{'a'}, MaxChunkHeaderBytes+16), signedCfg(-1, false), ErrInvalidArgument},
		{"oversized chunk size cap 64 MiB", []byte(fmt.Sprintf("4000001;chunk-signature=%s\r\n", strings.Repeat("a", 64))), signedCfg(-1, false), ErrInvalidArgument},
		{"oversized trailer block cap 16 KiB", []byte("0\r\nx-amz-checksum-crc32c:" + strings.Repeat("x", MaxTrailerBlockBytes+100) + "\r\n\r\n"), unsignedTrailerCfg, ErrInvalidArgument},
		{"excessive trailer count cap 32", excessiveTrailers.Bytes(), unsignedTrailerCfg, ErrInvalidArgument},
		{"missing declared trailer rejected", []byte("0\r\n\r\n"), unsignedTrailerCfg, ErrInvalidDigest},
		{"bare LF without CR rejected", []byte("0\n\n"), unsignedTrailerCfg, ErrInvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertChunkReadError(t, tc.wire, tc.cfg, tc.wantErr)
		})
	}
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

type postTestFixture struct {
	now      time.Time
	amzDate  string
	scope    Scope
	sessTok  string
	secret   string
	credStr  string
	resolver CredentialResolver
}

func newPostTestFixture(t *testing.T) postTestFixture {
	t.Helper()
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	scope := Scope{Date: now.Format(DateScopeFormat), Region: awsTestRegion, Service: RequiredService}
	sessTok := "post-session-token"
	const secret = "post-secret-key-0123456789"
	cred := newTestCredential(t, "AKIAPOST123456789", secret, &sessTok, true)
	return postTestFixture{
		now:      now,
		amzDate:  now.Format(ISO8601BasicFormat),
		scope:    scope,
		sessTok:  sessTok,
		secret:   secret,
		credStr:  cred.Model.AccessKeyID + "/" + scope.String(),
		resolver: staticResolver(cred),
	}
}

func (f postTestFixture) newSignedPostUploadReq(
	t *testing.T,
	expiresAt time.Time,
	extraConditions []any,
	extraFields []multipartPartSpec,
	fileName string,
	fileBody []byte,
	trailing ...multipartPartSpec,
) *http.Request {
	t.Helper()
	conditions := append([]any{
		map[string]string{"bucket": "uploads"},
		map[string]string{"x-amz-algorithm": Algorithm},
		map[string]string{"x-amz-credential": f.credStr},
		map[string]string{"x-amz-date": f.amzDate},
		map[string]string{"x-amz-security-token": f.sessTok},
	}, extraConditions...)
	policy := map[string]any{
		"expiration": expiresAt.Format(time.RFC3339),
		"conditions": conditions,
	}
	policyB64, sig := signPostPolicy(t, policy, f.scope, f.secret)

	parts := make([]multipartPartSpec, 0, len(extraFields)+7+len(trailing))
	parts = append(parts, extraFields...)
	parts = append(parts,
		multipartPartSpec{name: "X-Amz-Algorithm", body: []byte(Algorithm)},
		multipartPartSpec{name: "X-Amz-Credential", body: []byte(f.credStr)},
		multipartPartSpec{name: "X-Amz-Date", body: []byte(f.amzDate)},
		multipartPartSpec{name: "X-Amz-Security-Token", body: []byte(f.sessTok)},
		multipartPartSpec{name: "policy", body: []byte(policyB64)},
		multipartPartSpec{name: "X-Amz-Signature", body: []byte(sig)},
		multipartPartSpec{name: "file", filename: fileName, body: fileBody},
	)
	parts = append(parts, trailing...)
	return buildMultipartRequest(t, parts)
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

func TestPostPolicyValidStreamingUpload(t *testing.T) {
	t.Parallel()
	f := newPostTestFixture(t)

	req := f.newSignedPostUploadReq(
		t,
		f.now.Add(time.Hour),
		[]any{
			[]any{"starts-with", "$key", "user/alice/"},
			[]any{"eq", "$Content-Type", "image/png"},
			map[string]string{"success_action_redirect": "https://app.example.test/done?ok=1"},
			[]any{"starts-with", "$x-amz-meta-tag", "photo-"},
			[]any{"content-length-range", 4, 32},
		},
		[]multipartPartSpec{
			{name: "key", body: []byte("user/alice/${filename}")},
			{name: "Content-Type", body: []byte("image/png")},
			{name: "success_action_redirect", body: []byte("https://app.example.test/done?ok=1")},
			{name: "X-Amz-Meta-Tag", body: []byte("photo-2026")},
			{name: "x-ignore-submit", body: []byte("Upload")},
		},
		// Adversarial traversal filename must be sanitized to "avatar.png".
		"../../evil/avatar.png",
		[]byte("PNG-IMAGE-BYTES"),
	)

	up, err := ParseAndVerifyPostStream(context.Background(), req, "uploads", f.resolver, PostPolicyOptions{
		Now:            f.now,
		RemainingQuota: 1024,
	})
	if err != nil {
		t.Fatalf("ParseAndVerifyPostStream failed: %v", err)
	}
	defer func() { _ = up.File.Close() }()

	if up.Key != "user/alice/avatar.png" || up.Filename != "avatar.png" ||
		up.SuccessActionRedirect != "https://app.example.test/done?ok=1" || up.UserMetadata["tag"] != "photo-2026" {
		t.Fatalf("unexpected PostUpload: %+v", up)
	}
	data, err := io.ReadAll(up.File)
	if err != nil || string(data) != "PNG-IMAGE-BYTES" {
		t.Fatalf("File ReadAll = (%q, %v)", data, err)
	}
}

func TestPostPolicySizeAndQuotaBounds(t *testing.T) {
	t.Parallel()
	f := newPostTestFixture(t)

	rangeConds := []any{
		map[string]string{"key": "obj.bin"},
		[]any{"content-length-range", 5, 10},
	}
	keyField := []multipartPartSpec{{name: "key", body: []byte("obj.bin")}}

	for _, tc := range []struct {
		name      string
		conds     []any
		fields    []multipartPartSpec
		fileName  string
		fileBody  []byte
		remQuota  int64
		wantErr   error
		wantBytes string
	}{
		{"below min", rangeConds, keyField, "obj.bin", []byte("1234"), 100, ErrEntityTooSmall, ""},
		{"above policy max", rangeConds, keyField, "obj.bin", []byte("0123456789A"), 100, ErrEntityTooLarge, ""},
		{"quota tighter than max", rangeConds, keyField, "obj.bin", []byte("01234567"), 7, storage.ErrQuotaExceeded, ""},
		{"exact boundary succeeds", rangeConds, keyField, "obj.bin", []byte("0123456789"), 10, nil, "0123456789"},
		{"zero quota 0-byte succeeds", []any{map[string]string{"key": "zero.bin"}}, []multipartPartSpec{{name: "key", body: []byte("zero.bin")}}, "zero.bin", nil, 0, nil, ""},
		{"zero quota 1-byte rejected", []any{map[string]string{"key": "zero.bin"}}, []multipartPartSpec{{name: "key", body: []byte("zero.bin")}}, "zero.bin", []byte("x"), 0, storage.ErrQuotaExceeded, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := f.newSignedPostUploadReq(t, f.now.Add(time.Hour), tc.conds, tc.fields, tc.fileName, tc.fileBody)
			up, err := ParseAndVerifyPostStream(context.Background(), req, "uploads", f.resolver, PostPolicyOptions{
				Now:            f.now,
				RemainingQuota: tc.remQuota,
			})
			if err != nil {
				t.Fatalf("ParseAndVerifyPostStream: %v", err)
			}
			got, readErr := io.ReadAll(up.File)
			_ = up.File.Close()
			if !errors.Is(readErr, tc.wantErr) {
				t.Fatalf("ReadAll err = %v, want %v", readErr, tc.wantErr)
			}
			if tc.wantErr == nil && string(got) != tc.wantBytes {
				t.Fatalf("ReadAll = %q, want %q", got, tc.wantBytes)
			}
		})
	}
}

func (f postTestFixture) assertPostError(t *testing.T, label string, req *http.Request, wantErr error) {
	t.Helper()
	if _, err := ParseAndVerifyPostStream(context.Background(), req, "uploads", f.resolver, PostPolicyOptions{Now: f.now}); !errors.Is(err, wantErr) {
		t.Fatalf("%s: got %v, want %v", label, err, wantErr)
	}
}

func TestPostPolicyAuthAndFieldRejections(t *testing.T) {
	t.Parallel()
	f := newPostTestFixture(t)

	// File part before policy fails immediately without reading file payload.
	const boundary = "testboundary123"
	prefix := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"
	fileFirstReq := httptest.NewRequest(http.MethodPost, "http://s3.local/uploads", &failOnReadReader{prefix: []byte(prefix), t: t})
	fileFirstReq.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	f.assertPostError(t, "file before policy", fileFirstReq, ErrInvalidPolicyDocument)

	// Expired policy and uncovered extra form field rejected with ErrAccessDenied.
	expiredReq := f.newSignedPostUploadReq(t, f.now.Add(-time.Second),
		[]any{map[string]string{"key": "obj.bin"}}, []multipartPartSpec{{name: "key", body: []byte("obj.bin")}},
		"obj.bin", []byte("data"))
	f.assertPostError(t, "expired policy", expiredReq, ErrAccessDenied)

	uncoveredReq := f.newSignedPostUploadReq(t, f.now.Add(time.Hour),
		[]any{map[string]string{"key": "obj.bin"}},
		[]multipartPartSpec{{name: "key", body: []byte("obj.bin")}, {name: "acl", body: []byte("public-read")}},
		"obj.bin", []byte("data"))
	f.assertPostError(t, "uncovered extra field", uncoveredReq, ErrAccessDenied)

	// Null values in policy conditions rejected.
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

	// Trailing multipart parts after file rejected on read.
	conds := []any{map[string]string{"key": "obj.bin"}, []any{"content-length-range", 1, 4}}
	fields := []multipartPartSpec{{name: "key", body: []byte("obj.bin")}}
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
			req := f.newSignedPostUploadReq(t, f.now.Add(time.Hour), conds, fields, "obj.bin", tc.fileBody, tc.extra)
			up, err := ParseAndVerifyPostStream(context.Background(), req, "uploads", f.resolver, PostPolicyOptions{Now: f.now, RemainingQuota: -1})
			if err != nil {
				t.Fatalf("ParseAndVerifyPostStream: %v", err)
			}
			defer func() { _ = up.File.Close() }()
			if _, err := io.ReadAll(up.File); !errors.Is(err, ErrInvalidPolicyDocument) {
				t.Fatalf("io.ReadAll(up.File) = %v, want ErrInvalidPolicyDocument", err)
			}
		})
	}
}

func TestPostPolicyRedirectAndFilenameSanitizers(t *testing.T) {
	t.Parallel()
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
	for _, good := range []string{"http://example.com/ok", "https://app.example.test:8443/done?x=1"} {
		if err := ValidateRedirectURL(good); err != nil {
			t.Fatalf("ValidateRedirectURL(%q) unexpected err: %v", good, err)
		}
	}

	if got, err := SanitizePostFilename(`C:\Users\bob\pic.jpg`); err != nil || got != "pic.jpg" {
		t.Fatalf("Windows path sanitize = (%q, %v), want (pic.jpg, nil)", got, err)
	}
	for _, bad := range []string{"", ".", "..", "/", "a\x00b.txt", "a\r\nb.txt", "a\x1fb.txt", "a\x7fb.txt"} {
		if got, err := SanitizePostFilename(bad); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("SanitizePostFilename(%q) = (%q, %v), want ErrInvalidArgument", bad, got, err)
		}
	}
}

func TestPostPolicyPreFileDoSCaps(t *testing.T) {
	t.Parallel()
	f := newPostTestFixture(t)

	// > 64 pre-file parts.
	var many []multipartPartSpec
	for i := range MaxPostPreFileParts + 1 {
		many = append(many, multipartPartSpec{name: fmt.Sprintf("x-ignore-%d", i), body: []byte("v")})
	}
	many = append(many, multipartPartSpec{name: "file", filename: "a.txt", body: []byte("x")})
	f.assertPostError(t, ">64 pre-file parts", buildMultipartRequest(t, many), ErrInvalidPolicyDocument)

	// > 256 KiB pre-file bytes.
	reqHugeFields := buildMultipartRequest(t, []multipartPartSpec{
		{name: "x-ignore-blob", body: bytes.Repeat([]byte("a"), MaxPostPreFileBytes+10)},
		{name: "file", filename: "a.txt", body: []byte("x")},
	})
	f.assertPostError(t, ">256 KiB pre-file bytes", reqHugeFields, ErrInvalidPolicyDocument)

	// > 64 KiB decoded policy JSON.
	hugePolicyJSON := []byte(`{"expiration":"2026-12-06T16:00:00Z","conditions":[{"key":"` + strings.Repeat("k", MaxPostPolicyBytes) + `"}]}`)
	if _, err := parsePostPolicyJSON(hugePolicyJSON); !errors.Is(err, ErrInvalidPolicyDocument) {
		t.Fatalf(">64 KiB policy JSON: got %v, want ErrInvalidPolicyDocument", err)
	}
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
			assertHeaderAuthError(t, req, resolver, now, ErrInvalidArgument)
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
		assertHeaderAuthError(t, req, resolver, now, nil)
	})
}

func TestVerifyPresignedDuplicateSecurityTokenHeaderRejected(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	sessTok := "sts-presign-dup-token"
	cred := newTestCredential(t, "AKIASTSPRESIGN", "secret-presign-key-1234567890", &sessTok, false)
	resolver := staticResolver(cred)

	req := makePresignedRequest(t, http.MethodGet, "s3.example.test", "/bucket/obj.txt", "",
		"AKIASTSPRESIGN", "secret-presign-key-1234567890", "us-east-1", now, 300, sessTok)

	// Matching single header succeeds; duplicate headers (mismatched or identical) fail with ErrInvalidToken.
	okReq := req.Clone(context.Background())
	okReq.Header.Set("X-Amz-Security-Token", sessTok)
	assertPresignedError(t, okReq, resolver, now, nil)

	for _, second := range []string{"bogus-second-token", sessTok} {
		dup := req.Clone(context.Background())
		dup.Header.Add("X-Amz-Security-Token", sessTok)
		dup.Header.Add("X-Amz-Security-Token", second)
		assertPresignedError(t, dup, resolver, now, ErrInvalidToken)
	}
}
