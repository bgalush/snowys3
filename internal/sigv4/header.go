package sigv4

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
)

// HeaderSignature holds the parsed fields from an AWS4-HMAC-SHA256 Authorization header.
type HeaderSignature struct {
	AccessKeyID      string
	Scope            Scope
	SignedHeaders    []string
	SignedHeadersRaw string
	Signature        string
}

// ParseAuthHeader parses and validates the SigV4 Authorization header on r.
// It rejects mixed header+query authentication, duplicate Authorization headers,
// unsupported algorithms, malformed scopes, and invalid SignedHeaders.
func ParseAuthHeader(r *http.Request) (HeaderSignature, error) {
	if r == nil {
		return HeaderSignature{}, ErrInvalidArgument
	}
	_, rawQuery := extractRawPathAndQuery(r)
	if hasPresignQueryParams(rawQuery) {
		return HeaderSignature{}, fmt.Errorf("%w: mixed header and query string authentication is not allowed", ErrInvalidArgument)
	}

	authVals := r.Header.Values("Authorization")
	if len(authVals) == 0 {
		return HeaderSignature{}, fmt.Errorf("%w: missing Authorization header", ErrAuthorizationHeaderMalformed)
	}
	if len(authVals) > 1 {
		return HeaderSignature{}, fmt.Errorf("%w: multiple Authorization headers", ErrAuthorizationHeaderMalformed)
	}

	return ParseAuthHeaderString(authVals[0])
}

// ParseAuthHeaderString parses a raw SigV4 Authorization header value.
func ParseAuthHeaderString(raw string) (HeaderSignature, error) {
	trimmed := strings.TrimSpace(raw)
	prefix := Algorithm + " "
	if !strings.HasPrefix(trimmed, prefix) {
		return HeaderSignature{}, fmt.Errorf("%w: unsupported authorization algorithm", ErrAuthorizationHeaderMalformed)
	}
	rest := strings.TrimSpace(trimmed[len(prefix):])
	if rest == "" {
		return HeaderSignature{}, fmt.Errorf("%w: missing authorization parameters", ErrAuthorizationHeaderMalformed)
	}

	credRaw, signedRaw, sigRaw, err := parseAuthHeaderParams(rest)
	if err != nil {
		return HeaderSignature{}, err
	}

	accessKeyID, scope, err := ParseCredentialScope(credRaw)
	if err != nil {
		return HeaderSignature{}, err
	}
	signedHeaders, err := ParseSignedHeaders(signedRaw)
	if err != nil {
		return HeaderSignature{}, err
	}
	if !isLowerHex64(sigRaw) {
		return HeaderSignature{}, fmt.Errorf("%w: signature must be 64 lowercase hex characters", ErrAuthorizationHeaderMalformed)
	}

	return HeaderSignature{
		AccessKeyID:      accessKeyID,
		Scope:            scope,
		SignedHeaders:    signedHeaders,
		SignedHeadersRaw: signedRaw,
		Signature:        sigRaw,
	}, nil
}

func parseAuthHeaderParams(rest string) (cred, signed, sig string, err error) {
	var hasCred, hasSigned, hasSig bool
	for part := range strings.SplitSeq(rest, ",") {
		token := strings.TrimSpace(part)
		if token == "" {
			return "", "", "", fmt.Errorf("%w: empty parameter in Authorization header", ErrAuthorizationHeaderMalformed)
		}
		k, v, ok := strings.Cut(token, "=")
		if !ok {
			return "", "", "", fmt.Errorf("%w: missing '=' in Authorization parameter", ErrAuthorizationHeaderMalformed)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if v == "" {
			return "", "", "", fmt.Errorf("%w: empty parameter value in Authorization header", ErrAuthorizationHeaderMalformed)
		}

		switch k {
		case "Credential":
			if hasCred {
				return "", "", "", fmt.Errorf("%w: duplicate Credential parameter", ErrAuthorizationHeaderMalformed)
			}
			hasCred, cred = true, v
		case "SignedHeaders":
			if hasSigned {
				return "", "", "", fmt.Errorf("%w: duplicate SignedHeaders parameter", ErrAuthorizationHeaderMalformed)
			}
			hasSigned, signed = true, v
		case "Signature":
			if hasSig {
				return "", "", "", fmt.Errorf("%w: duplicate Signature parameter", ErrAuthorizationHeaderMalformed)
			}
			hasSig, sig = true, v
		default:
			return "", "", "", fmt.Errorf("%w: unexpected parameter in Authorization header", ErrAuthorizationHeaderMalformed)
		}
	}

	if !hasCred || !hasSigned || !hasSig {
		return "", "", "", fmt.Errorf("%w: missing required Authorization parameters", ErrAuthorizationHeaderMalformed)
	}
	return cred, signed, sig, nil
}

// VerifyHeader parses and cryptographically verifies a SigV4 header-authenticated S3 request.
// It checks ±15-minute clock skew, resolves credentials, verifies X-Amz-Security-Token,
// clears raw secret material immediately after signing-key derivation, and validates
// streaming framing headers (x-amz-decoded-content-length, x-amz-trailer) when applicable.
func VerifyHeader(ctx context.Context, r *http.Request, resolver CredentialResolver, opts VerifyOptions) (*VerifiedRequest, error) {
	hdr, err := ParseAuthHeader(r)
	if err != nil {
		return nil, err
	}

	reqTime, amzDateRaw, err := parseRequestDate(r)
	if err != nil {
		return nil, err
	}
	if reqTime.UTC().Format(DateScopeFormat) != hdr.Scope.Date {
		return nil, fmt.Errorf("%w: credential scope date does not match request timestamp", ErrAuthorizationHeaderMalformed)
	}
	if err := VerifyClockSkew(reqTime, opts.resolvedNow(), opts.resolvedSkew()); err != nil {
		return nil, err
	}

	payloadHash, payloadMode, err := parseHeaderPayload(r)
	if err != nil {
		return nil, err
	}

	decodedLen, declaredTrailers, trailerAlg, err := parseStreamingHeaders(r, payloadMode)
	if err != nil {
		return nil, err
	}

	sessionToken, err := singleOptionalHeader(r.Header, "X-Amz-Security-Token")
	if err != nil {
		return nil, ErrInvalidToken
	}

	canonicalRequest, err := buildHeaderCanonicalRequest(r, hdr, payloadHash)
	if err != nil {
		return nil, err
	}
	stringToSign := BuildStringToSign(Algorithm, amzDateRaw, hdr.Scope, sha256Hex([]byte(canonicalRequest)))

	cred, secret, err := resolveAndVerifyCredential(ctx, resolver, hdr.AccessKeyID, sessionToken)
	if err != nil {
		return nil, err
	}
	kSigning := deriveSigningKey(secret, hdr.Scope)
	clear(secret)

	expectedSig := hmacSHA256(kSigning, []byte(stringToSign))
	if err := verifySignatureConstantTime(hdr.Signature, expectedSig); err != nil {
		clear(kSigning)
		return nil, err
	}

	keepKey := payloadMode == PayloadStreamingSigned || payloadMode == PayloadStreamingSignedTrailer
	if !keepKey {
		clear(kSigning)
		kSigning = nil
	}

	return &VerifiedRequest{
		Mode:                 AuthHeader,
		Credential:           cred,
		AccessKeyID:          hdr.AccessKeyID,
		Scope:                hdr.Scope,
		AmzDate:              reqTime,
		AmzDateRaw:           amzDateRaw,
		SignedHeaders:        hdr.SignedHeaders,
		PayloadMode:          payloadMode,
		PayloadHash:          payloadHash,
		DecodedContentLength: decodedLen,
		DeclaredTrailers:     declaredTrailers,
		TrailerAlgorithm:     trailerAlg,
		seedSignature:        hdr.Signature,
		signingKey:           kSigning,
	}, nil
}

func buildHeaderCanonicalRequest(r *http.Request, hdr HeaderSignature, payloadHash string) (string, error) {
	_, rawQuery := extractRawPathAndQuery(r)
	canonicalQuery, err := CanonicalQueryString(rawQuery, "")
	if err != nil {
		return "", err
	}
	canonicalHeaders, err := CanonicalHeaders(r, hdr.SignedHeaders)
	if err != nil {
		return "", err
	}
	return BuildCanonicalRequest(
		r.Method,
		CanonicalURI(r),
		canonicalQuery,
		canonicalHeaders,
		hdr.SignedHeadersRaw,
		payloadHash,
	), nil
}

func parseRequestDate(r *http.Request) (time.Time, string, error) {
	amzVals := r.Header.Values("X-Amz-Date")
	if len(amzVals) > 1 {
		return time.Time{}, "", fmt.Errorf("%w: multiple X-Amz-Date headers", ErrAuthorizationHeaderMalformed)
	}
	if len(amzVals) == 1 {
		raw := strings.TrimSpace(amzVals[0])
		t, err := parseStrictAmzDate(raw)
		if err != nil {
			return time.Time{}, "", err
		}
		return t, raw, nil
	}

	dateVals := r.Header.Values("Date")
	if len(dateVals) == 0 {
		return time.Time{}, "", fmt.Errorf("%w: missing X-Amz-Date or Date header", ErrAuthorizationHeaderMalformed)
	}
	if len(dateVals) > 1 {
		return time.Time{}, "", fmt.Errorf("%w: multiple Date headers", ErrAuthorizationHeaderMalformed)
	}
	t, err := http.ParseTime(strings.TrimSpace(dateVals[0]))
	if err != nil {
		return time.Time{}, "", fmt.Errorf("%w: invalid Date header", ErrAuthorizationHeaderMalformed)
	}
	utc := t.UTC()
	return utc, utc.Format(ISO8601BasicFormat), nil
}

func parseHeaderPayload(r *http.Request) (string, PayloadMode, error) {
	vals := r.Header.Values("X-Amz-Content-Sha256")
	if len(vals) == 0 {
		return "", PayloadUnsigned, fmt.Errorf("%w: missing x-amz-content-sha256 header", ErrAuthorizationHeaderMalformed)
	}
	if len(vals) > 1 {
		return "", PayloadUnsigned, fmt.Errorf("%w: multiple x-amz-content-sha256 headers", ErrAuthorizationHeaderMalformed)
	}
	raw := strings.TrimSpace(vals[0])
	mode, err := parsePayloadMode(raw)
	if err != nil {
		return "", PayloadUnsigned, err
	}
	return raw, mode, nil
}

func parsePayloadMode(raw string) (PayloadMode, error) {
	switch raw {
	case UnsignedPayload:
		return PayloadUnsigned, nil
	case StreamingPayload:
		return PayloadStreamingSigned, nil
	case StreamingPayloadTrailer:
		return PayloadStreamingSignedTrailer, nil
	case StreamingUnsignedPayloadTrailer:
		return PayloadStreamingUnsignedTrailer, nil
	default:
		if isLowerHex64(raw) {
			return PayloadHexSHA256, nil
		}
		return PayloadUnsigned, fmt.Errorf("%w: unsupported x-amz-content-sha256 value", ErrInvalidArgument)
	}
}

func hasAWSChunkedContentEncoding(h http.Header) bool {
	for _, hdr := range h.Values("Content-Encoding") {
		for tok := range strings.SplitSeq(hdr, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "aws-chunked") {
				return true
			}
		}
	}
	return false
}

func parseStreamingHeaders(r *http.Request, mode PayloadMode) (int64, []string, storage.ChecksumAlgorithm, error) {
	switch mode {
	case PayloadUnsigned, PayloadHexSHA256:
		// AWS S3 permits non-streaming requests to carry Content-Encoding: aws-chunked
		// (e.g., "aws-chunked" or "aws-chunked, gzip"); the payload is NOT decoded as
		// chunked framing and the S3 handler strips the aws-chunked token before storing.
		return -1, nil, storage.ChecksumNone, nil

	case PayloadStreamingSigned:
		if !hasAWSChunkedContentEncoding(r.Header) {
			return -1, nil, storage.ChecksumNone, fmt.Errorf("%w: streaming payload mode requires Content-Encoding: aws-chunked", ErrInvalidArgument)
		}
		decodedLen, err := ParseDecodedContentLength(r)
		if err != nil {
			return -1, nil, storage.ChecksumNone, err
		}
		if len(r.Header.Values("X-Amz-Trailer")) > 0 {
			return -1, nil, storage.ChecksumNone, fmt.Errorf("%w: x-amz-trailer is not valid with %s", ErrInvalidArgument, StreamingPayload)
		}
		return decodedLen, nil, storage.ChecksumNone, nil

	case PayloadStreamingSignedTrailer, PayloadStreamingUnsignedTrailer:
		if !hasAWSChunkedContentEncoding(r.Header) {
			return -1, nil, storage.ChecksumNone, fmt.Errorf("%w: streaming payload mode requires Content-Encoding: aws-chunked", ErrInvalidArgument)
		}
		decodedLen, err := ParseDecodedContentLength(r)
		if err != nil {
			return -1, nil, storage.ChecksumNone, err
		}
		trailers, alg, err := ParseTrailerHeader(r.Header)
		if err != nil {
			return -1, nil, storage.ChecksumNone, err
		}
		if len(trailers) == 0 {
			return -1, nil, storage.ChecksumNone, fmt.Errorf("%w: missing x-amz-trailer header", ErrInvalidArgument)
		}
		return decodedLen, trailers, alg, nil

	default:
		return -1, nil, storage.ChecksumNone, ErrInvalidArgument
	}
}

func singleOptionalHeader(h http.Header, name string) (string, error) {
	vals := h.Values(name)
	if len(vals) == 0 {
		return "", nil
	}
	if len(vals) > 1 {
		return "", fmt.Errorf("%w: multiple %s headers", ErrInvalidArgument, name)
	}
	return strings.TrimSpace(vals[0]), nil
}

// ParseDecodedContentLength parses and validates the x-amz-decoded-content-length header.
func ParseDecodedContentLength(r *http.Request) (int64, error) {
	if r == nil {
		return -1, ErrInvalidArgument
	}
	vals := r.Header.Values("X-Amz-Decoded-Content-Length")
	if len(vals) == 0 {
		return -1, fmt.Errorf("%w: missing x-amz-decoded-content-length header", ErrMissingContentLength)
	}
	if len(vals) > 1 {
		return -1, fmt.Errorf("%w: multiple x-amz-decoded-content-length headers", ErrInvalidArgument)
	}
	raw := strings.TrimSpace(vals[0])
	if !isStrictNonNegDigits(raw) {
		return -1, fmt.Errorf("%w: invalid x-amz-decoded-content-length", ErrInvalidArgument)
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return -1, fmt.Errorf("%w: invalid x-amz-decoded-content-length", ErrInvalidArgument)
	}
	return n, nil
}

func isStrictNonNegDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// TrailerNameToAlgorithm maps a lowercase x-amz-checksum-* trailer name to its
// storage.ChecksumAlgorithm.
func TrailerNameToAlgorithm(name string) (storage.ChecksumAlgorithm, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "x-amz-checksum-crc32":
		return storage.ChecksumCRC32, true
	case "x-amz-checksum-crc32c":
		return storage.ChecksumCRC32C, true
	case "x-amz-checksum-sha1":
		return storage.ChecksumSHA1, true
	case "x-amz-checksum-sha256":
		return storage.ChecksumSHA256, true
	case "x-amz-checksum-crc64nvme":
		return storage.ChecksumCRC64NVME, true
	default:
		return storage.ChecksumNone, false
	}
}

// ParseTrailerHeader parses all x-amz-trailer headers into normalized unique trailer names
// and resolves the single allowed S3 checksum algorithm, enforcing MaxTrailerCount.
func ParseTrailerHeader(h http.Header) ([]string, storage.ChecksumAlgorithm, error) {
	vals := h.Values("X-Amz-Trailer")
	if len(vals) == 0 {
		return nil, storage.ChecksumNone, nil
	}

	seen := make(map[string]struct{})
	var trailers []string
	var checksumAlg storage.ChecksumAlgorithm

	for _, hdrVal := range vals {
		for token := range strings.SplitSeq(hdrVal, ",") {
			name := strings.ToLower(strings.TrimSpace(token))
			if name == "" {
				return nil, storage.ChecksumNone, fmt.Errorf("%w: empty trailer name in x-amz-trailer", ErrInvalidArgument)
			}
			alg, ok := TrailerNameToAlgorithm(name)
			if !ok {
				return nil, storage.ChecksumNone, fmt.Errorf("%w: unsupported trailer in x-amz-trailer", ErrInvalidArgument)
			}
			if _, dup := seen[name]; dup {
				return nil, storage.ChecksumNone, fmt.Errorf("%w: duplicate trailer in x-amz-trailer", ErrInvalidArgument)
			}
			if checksumAlg != storage.ChecksumNone {
				return nil, storage.ChecksumNone, fmt.Errorf("%w: multiple checksum trailers are not supported", ErrInvalidArgument)
			}
			seen[name] = struct{}{}
			trailers = append(trailers, name)
			if len(trailers) > MaxTrailerCount {
				return nil, storage.ChecksumNone, fmt.Errorf("%w: too many declared trailers", ErrInvalidArgument)
			}
			checksumAlg = alg
		}
	}

	return trailers, checksumAlg, nil
}

// SHA256VerifyReader wraps an io.Reader and verifies its SHA-256 digest against an
// expected 64-char hex digest upon reaching io.EOF.
type SHA256VerifyReader struct {
	src       io.Reader
	closer    io.Closer
	expected  []byte
	hasher    hash.Hash
	verified  bool
	verifyErr error
}

// NewSHA256VerifyReader creates a reader that verifies the streamed payload's SHA-256
// equals expectedHex (64 lowercase hex characters) before returning io.EOF.
func NewSHA256VerifyReader(r io.Reader, expectedHex string) (*SHA256VerifyReader, error) {
	if !isLowerHex64(expectedHex) {
		return nil, fmt.Errorf("%w: invalid SHA-256 hex digest", ErrInvalidDigest)
	}
	expected, err := hex.DecodeString(expectedHex)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid SHA-256 hex digest", ErrInvalidDigest)
	}
	if r == nil {
		r = http.NoBody
	}
	var c io.Closer
	if rc, ok := r.(io.Closer); ok {
		c = rc
	}
	return &SHA256VerifyReader{
		src:      r,
		closer:   c,
		expected: expected,
		hasher:   sha256.New(),
	}, nil
}

// Read streams bytes from the underlying reader and checks the SHA-256 digest on EOF.
func (r *SHA256VerifyReader) Read(p []byte) (int, error) {
	if r.verifyErr != nil {
		return 0, r.verifyErr
	}
	if r.verified {
		return 0, io.EOF
	}

	n, err := r.src.Read(p)
	if n > 0 {
		_, _ = r.hasher.Write(p[:n])
	}
	if errors.Is(err, io.EOF) {
		r.verified = true
		sum := r.hasher.Sum(nil)
		if subtle.ConstantTimeCompare(sum, r.expected) != 1 {
			r.verifyErr = fmt.Errorf("%w: x-amz-content-sha256 payload mismatch", ErrBadDigest)
			return n, r.verifyErr
		}
		return n, io.EOF
	}
	return n, err
}

// Close closes the underlying reader if it implements io.Closer.
func (r *SHA256VerifyReader) Close() error {
	if r.closer != nil {
		return r.closer.Close()
	}
	return nil
}
