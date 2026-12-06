package sigv4

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// MinPresignExpiresSeconds is the minimum allowed X-Amz-Expires duration (1s).
	MinPresignExpiresSeconds = 1
	// MaxPresignExpiresSeconds is the maximum allowed X-Amz-Expires duration (7 days).
	MaxPresignExpiresSeconds = 604800
)

// PresignedSignature holds parsed query parameters from a SigV4 presigned URL.
type PresignedSignature struct {
	AccessKeyID      string
	Scope            Scope
	AmzDate          time.Time
	AmzDateRaw       string
	Expires          time.Duration
	SignedHeaders    []string
	SignedHeadersRaw string
	Signature        string
	SecurityToken    string
}

// ParsePresigned parses and validates SigV4 presigned URL query parameters on r.
// It rejects mixed header+query auth, duplicate X-Amz-* query parameters (case-insensitive),
// invalid X-Amz-Expires values outside 1..604800, malformed credential scopes, and invalid
// SignedHeaders.
func ParsePresigned(r *http.Request) (PresignedSignature, error) {
	if r == nil {
		return PresignedSignature{}, ErrInvalidArgument
	}
	if len(r.Header.Values("Authorization")) > 0 && strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		return PresignedSignature{}, fmt.Errorf("%w: mixed header and query string authentication is not allowed", ErrInvalidArgument)
	}
	if len(r.Header.Values("Authorization")) > 1 {
		return PresignedSignature{}, fmt.Errorf("%w: mixed header and query string authentication is not allowed", ErrInvalidArgument)
	}

	_, rawQuery := extractRawPathAndQuery(r)
	return ParsePresignedQuery(rawQuery)
}

// ParsePresignedQuery parses and validates SigV4 presigned parameters from a raw query string.
func ParsePresignedQuery(rawQuery string) (PresignedSignature, error) {
	amzParams, err := parseUniqueAmzQueryParams(rawQuery)
	if err != nil {
		return PresignedSignature{}, err
	}

	alg, ok := amzParams["X-Amz-Algorithm"]
	if !ok || alg != Algorithm {
		return PresignedSignature{}, fmt.Errorf("%w: invalid or missing X-Amz-Algorithm", ErrAuthorizationHeaderMalformed)
	}

	credRaw, ok := amzParams["X-Amz-Credential"]
	if !ok {
		return PresignedSignature{}, fmt.Errorf("%w: missing X-Amz-Credential", ErrAuthorizationHeaderMalformed)
	}
	accessKeyID, scope, err := ParseCredentialScope(credRaw)
	if err != nil {
		return PresignedSignature{}, err
	}

	dateRaw, ok := amzParams["X-Amz-Date"]
	if !ok {
		return PresignedSignature{}, fmt.Errorf("%w: missing X-Amz-Date", ErrAuthorizationHeaderMalformed)
	}
	amzDate, err := parseStrictAmzDate(dateRaw)
	if err != nil {
		return PresignedSignature{}, err
	}
	if amzDate.UTC().Format(DateScopeFormat) != scope.Date {
		return PresignedSignature{}, fmt.Errorf("%w: credential scope date does not match X-Amz-Date", ErrAuthorizationHeaderMalformed)
	}

	expiresRaw, ok := amzParams["X-Amz-Expires"]
	if !ok {
		return PresignedSignature{}, fmt.Errorf("%w: missing X-Amz-Expires", ErrAuthorizationHeaderMalformed)
	}
	expires, err := parsePresignExpires(expiresRaw)
	if err != nil {
		return PresignedSignature{}, err
	}

	signedRaw, ok := amzParams["X-Amz-SignedHeaders"]
	if !ok {
		return PresignedSignature{}, fmt.Errorf("%w: missing X-Amz-SignedHeaders", ErrAuthorizationHeaderMalformed)
	}
	signedHeaders, err := ParseSignedHeaders(signedRaw)
	if err != nil {
		return PresignedSignature{}, err
	}

	sigRaw, ok := amzParams["X-Amz-Signature"]
	if !ok || !isLowerHex64(sigRaw) {
		return PresignedSignature{}, fmt.Errorf("%w: invalid or missing X-Amz-Signature", ErrAuthorizationHeaderMalformed)
	}

	return PresignedSignature{
		AccessKeyID:      accessKeyID,
		Scope:            scope,
		AmzDate:          amzDate,
		AmzDateRaw:       dateRaw,
		Expires:          expires,
		SignedHeaders:    signedHeaders,
		SignedHeadersRaw: signedRaw,
		Signature:        sigRaw,
		SecurityToken:    amzParams["X-Amz-Security-Token"],
	}, nil
}

// VerifyPresigned parses and cryptographically verifies a SigV4 presigned URL request
// using UNSIGNED-PAYLOAD. It rejects expired URLs (now > amzDate + expires), future-dated
// timestamps beyond clock skew, invalid credentials/tokens, and mismatched signatures.
func VerifyPresigned(ctx context.Context, r *http.Request, resolver CredentialResolver, opts VerifyOptions) (*VerifiedRequest, error) {
	sig, err := ParsePresigned(r)
	if err != nil {
		return nil, err
	}

	now := opts.resolvedNow()
	if sig.AmzDate.Sub(now) > opts.resolvedSkew() {
		return nil, ErrRequestTimeTooSkewed
	}
	if now.After(sig.AmzDate.Add(sig.Expires)) {
		return nil, fmt.Errorf("%w: request has expired", ErrAccessDenied)
	}

	_, rawQuery := extractRawPathAndQuery(r)
	canonicalQuery, err := CanonicalQueryString(rawQuery, "X-Amz-Signature")
	if err != nil {
		return nil, err
	}
	canonicalHeaders, err := CanonicalHeaders(r, sig.SignedHeaders)
	if err != nil {
		return nil, err
	}
	canonicalRequest := BuildCanonicalRequest(
		r.Method,
		CanonicalURI(r),
		canonicalQuery,
		canonicalHeaders,
		sig.SignedHeadersRaw,
		UnsignedPayload,
	)
	stringToSign := BuildStringToSign(Algorithm, sig.AmzDateRaw, sig.Scope, sha256Hex([]byte(canonicalRequest)))

	hdrTok, err := singleOptionalHeader(r.Header, "X-Amz-Security-Token")
	if err != nil || (hdrTok != "" && hdrTok != sig.SecurityToken) {
		return nil, ErrInvalidToken
	}

	cred, secret, err := resolveAndVerifyCredential(ctx, resolver, sig.AccessKeyID, sig.SecurityToken)
	if err != nil {
		return nil, err
	}
	kSigning := deriveSigningKey(secret, sig.Scope)
	clear(secret)
	defer clear(kSigning)

	expectedSig := hmacSHA256(kSigning, []byte(stringToSign))
	if err := verifySignatureConstantTime(sig.Signature, expectedSig); err != nil {
		return nil, err
	}

	return &VerifiedRequest{
		Mode:                 AuthPresigned,
		Credential:           cred,
		AccessKeyID:          sig.AccessKeyID,
		Scope:                sig.Scope,
		AmzDate:              sig.AmzDate,
		AmzDateRaw:           sig.AmzDateRaw,
		SignedHeaders:        sig.SignedHeaders,
		PayloadMode:          PayloadUnsigned,
		PayloadHash:          UnsignedPayload,
		DecodedContentLength: -1,
		seedSignature:        sig.Signature,
	}, nil
}

func parseUniqueAmzQueryParams(rawQuery string) (map[string]string, error) {
	if rawQuery == "" {
		return nil, fmt.Errorf("%w: missing presigned query parameters", ErrAuthorizationHeaderMalformed)
	}

	amzParams := make(map[string]string)
	seenLower := make(map[string]struct{})

	for seg := range strings.SplitSeq(rawQuery, "&") {
		if seg == "" {
			continue
		}
		rawK, rawV, _ := strings.Cut(seg, "=")
		decK, err := url.QueryUnescape(rawK)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid percent-encoding in query key", ErrAuthorizationHeaderMalformed)
		}
		decV, err := url.QueryUnescape(rawV)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid percent-encoding in query value", ErrAuthorizationHeaderMalformed)
		}

		lowerK := strings.ToLower(decK)
		if !strings.HasPrefix(lowerK, "x-amz-") {
			continue
		}
		if _, dup := seenLower[lowerK]; dup {
			return nil, fmt.Errorf("%w: duplicate %s query parameter", ErrAuthorizationHeaderMalformed, decK)
		}
		seenLower[lowerK] = struct{}{}
		amzParams[decK] = decV
	}

	return amzParams, nil
}

func parsePresignExpires(raw string) (time.Duration, error) {
	if !isStrictNonNegDigits(raw) {
		return 0, fmt.Errorf("%w: invalid X-Amz-Expires %q", ErrAuthorizationHeaderMalformed, raw)
	}
	secs, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || secs < MinPresignExpiresSeconds || secs > MaxPresignExpiresSeconds {
		return 0, fmt.Errorf("%w: X-Amz-Expires must be between %d and %d", ErrAuthorizationHeaderMalformed, MinPresignExpiresSeconds, MaxPresignExpiresSeconds)
	}
	return time.Duration(secs) * time.Second, nil
}

func hasPresignQueryParams(rawQuery string) bool {
	if rawQuery == "" {
		return false
	}
	for seg := range strings.SplitSeq(rawQuery, "&") {
		if seg == "" {
			continue
		}
		rawK, _, _ := strings.Cut(seg, "=")
		decK, err := url.QueryUnescape(rawK)
		if err != nil {
			decK = rawK
		}
		switch strings.ToLower(decK) {
		case "x-amz-algorithm", "x-amz-credential", "x-amz-date",
			"x-amz-expires", "x-amz-signedheaders", "x-amz-signature",
			"x-amz-security-token":
			return true
		}
	}
	return false
}
