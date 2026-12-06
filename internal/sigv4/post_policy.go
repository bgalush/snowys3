package sigv4

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
)

const (
	// MaxPostPreFileParts caps the number of multipart form parts accepted before "file".
	MaxPostPreFileParts = 64
	// MaxPostPreFileBytes caps the combined size of all pre-"file" form field names and values (256 KiB).
	MaxPostPreFileBytes = 256 * 1024
	// MaxPostPolicyBytes caps the decoded POST policy JSON size (64 KiB).
	MaxPostPolicyBytes = 64 * 1024

	maxPostPolicyBase64Bytes = ((MaxPostPolicyBytes+2)/3)*4 + 1024
)

// PostPolicyOptions configures streaming browser POST /{bucket} verification.
type PostPolicyOptions struct {
	// Now overrides the current wall clock when non-zero.
	Now time.Time
	// MaxClockSkew overrides DefaultMaxClockSkew for future X-Amz-Date checks when > 0.
	MaxClockSkew time.Duration
	// RemainingQuota bounds the streaming File reader when >= 0.
	// Negative values disable the quota cap inside PostUpload.File.
	RemainingQuota int64
}

func (o PostPolicyOptions) resolvedNow() time.Time {
	if !o.Now.IsZero() {
		return o.Now.UTC()
	}
	return time.Now().UTC()
}

func (o PostPolicyOptions) resolvedSkew() time.Duration {
	if o.MaxClockSkew > 0 {
		return o.MaxClockSkew
	}
	return DefaultMaxClockSkew
}

// PostUpload holds the verified browser POST /{bucket} metadata and a streaming,
// policy-and-quota-bounded File reader positioned at the multipart "file" part.
type PostUpload struct {
	Credential            *s3auth.Credential
	AccessKeyID           string
	Scope                 Scope
	Bucket                string
	Key                   string
	Filename              string
	ContentType           string
	CacheControl          string
	ContentDisposition    string
	ContentEncoding       string
	ContentLanguage       string
	Expires               string
	ACL                   string
	SuccessActionStatus   int
	SuccessActionRedirect string
	UserMetadata          map[string]string
	Fields                map[string]string
	MinContentLength      int64
	MaxContentLength      int64 // -1 if unconstrained by policy
	File                  io.ReadCloser
}

type postCondOp int

const (
	postCondEq postCondOp = iota
	postCondStartsWith
)

type postCondition struct {
	op    postCondOp
	field string
	value string
}

type parsedPostPolicy struct {
	expiration      time.Time
	conditions      []postCondition
	hasLengthRange  bool
	minContentBytes int64
	maxContentBytes int64
}

type postAuthFields struct {
	rawPolicy     string
	accessKeyID   string
	scope         Scope
	amzDate       time.Time
	signature     string
	securityToken string
}

// ParseAndVerifyPostStream streams a multipart/form-data browser POST /{bucket} upload
// using mime/multipart.Reader. It enforces pre-file ordering and memory bounds, verifies
// the SigV4 policy signature, expiration, and conditions, sanitizes ${filename}, validates
// success_action_redirect, and returns a bounded streaming File reader without buffering
// the uploaded payload.
func ParseAndVerifyPostStream(
	ctx context.Context,
	r *http.Request,
	bucket string,
	resolver CredentialResolver,
	opts PostPolicyOptions,
) (*PostUpload, error) {
	if r == nil || r.Body == nil || strings.TrimSpace(bucket) == "" {
		return nil, ErrInvalidArgument
	}

	boundary, err := extractMultipartBoundary(r.Header.Get("Content-Type"))
	if err != nil {
		return nil, err
	}

	mr := multipart.NewReader(r.Body, boundary)
	fields, filePart, err := readPreFileParts(mr)
	if err != nil {
		return nil, err
	}

	authFields, err := parsePostAuthFields(fields)
	if err != nil {
		return nil, err
	}

	now := opts.resolvedNow()
	if authFields.amzDate.Sub(now) > opts.resolvedSkew() {
		return nil, ErrRequestTimeTooSkewed
	}

	policy, err := decodeAndParsePostPolicy(authFields.rawPolicy)
	if err != nil {
		return nil, err
	}

	cred, err := verifyPostSignature(ctx, resolver, authFields)
	if err != nil {
		return nil, err
	}

	if now.After(policy.expiration) {
		return nil, fmt.Errorf("%w: invalid according to policy: policy expired", ErrAccessDenied)
	}

	if filePart == nil {
		return nil, fmt.Errorf("%w: missing file part in multipart POST upload", ErrInvalidPolicyDocument)
	}

	resolvedKey, cleanFilename, err := resolvePostKey(fields["key"], filePart.FileName())
	if err != nil {
		return nil, err
	}

	redirectURL, err := resolvePostRedirect(fields)
	if err != nil {
		return nil, err
	}

	if err := evaluatePostConditions(policy, bucket, resolvedKey, fields); err != nil {
		return nil, err
	}

	fileReader := newPostFileReader(filePart, mr, policy, opts.RemainingQuota)
	maxLen := int64(-1)
	if policy.hasLengthRange {
		maxLen = policy.maxContentBytes
	}

	fieldsCopy := make(map[string]string, len(fields))
	maps.Copy(fieldsCopy, fields)

	return &PostUpload{
		Credential:            cred,
		AccessKeyID:           authFields.accessKeyID,
		Scope:                 authFields.scope,
		Bucket:                bucket,
		Key:                   resolvedKey,
		Filename:              cleanFilename,
		ContentType:           fields["content-type"],
		CacheControl:          fields["cache-control"],
		ContentDisposition:    fields["content-disposition"],
		ContentEncoding:       fields["content-encoding"],
		ContentLanguage:       fields["content-language"],
		Expires:               fields["expires"],
		ACL:                   fields["acl"],
		SuccessActionStatus:   parseSuccessActionStatus(fields["success_action_status"]),
		SuccessActionRedirect: redirectURL,
		UserMetadata:          extractPostUserMetadata(fields),
		Fields:                fieldsCopy,
		MinContentLength:      policy.minContentBytes,
		MaxContentLength:      maxLen,
		File:                  fileReader,
	}, nil
}

func extractMultipartBoundary(contentType string) (string, error) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.EqualFold(mediaType, "multipart/form-data") {
		return "", fmt.Errorf("%w: POST upload requires multipart/form-data Content-Type", ErrInvalidPolicyDocument)
	}
	boundary := strings.TrimSpace(params["boundary"])
	if boundary == "" {
		return "", fmt.Errorf("%w: missing multipart boundary", ErrInvalidPolicyDocument)
	}
	return boundary, nil
}

func readPreFileParts(mr *multipart.Reader) (map[string]string, *multipart.Part, error) {
	fields := make(map[string]string)
	totalBytes := 0
	partCount := 0

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			return fields, nil, nil
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%w: malformed multipart stream", ErrInvalidPolicyDocument)
		}

		name := strings.ToLower(strings.TrimSpace(part.FormName()))
		if name == "file" {
			return fields, part, nil
		}

		partCount++
		if partCount > MaxPostPreFileParts {
			return nil, nil, fmt.Errorf("%w: pre-file form part count exceeds %d", ErrInvalidPolicyDocument, MaxPostPreFileParts)
		}
		if name == "" {
			return nil, nil, fmt.Errorf("%w: unnamed multipart form field", ErrInvalidPolicyDocument)
		}
		if _, dup := fields[name]; dup {
			return nil, nil, fmt.Errorf("%w: duplicate form field %q", ErrInvalidPolicyDocument, name)
		}

		rem := MaxPostPreFileBytes - totalBytes - len(name)
		if rem < 0 {
			return nil, nil, fmt.Errorf("%w: pre-file form fields exceed %d byte limit", ErrInvalidPolicyDocument, MaxPostPreFileBytes)
		}

		val, readErr := io.ReadAll(io.LimitReader(part, int64(rem)+1))
		if readErr != nil {
			return nil, nil, fmt.Errorf("%w: failed to read form field %q", ErrInvalidPolicyDocument, name)
		}
		if len(val) > rem {
			return nil, nil, fmt.Errorf("%w: pre-file form fields exceed %d byte limit", ErrInvalidPolicyDocument, MaxPostPreFileBytes)
		}

		totalBytes += len(name) + len(val)
		fields[name] = string(val)
	}
}

func parsePostAuthFields(fields map[string]string) (postAuthFields, error) {
	rawPolicy := fields["policy"]
	if rawPolicy == "" {
		return postAuthFields{}, fmt.Errorf("%w: policy field must precede file part", ErrInvalidPolicyDocument)
	}
	sigHex := strings.TrimSpace(fields["x-amz-signature"])
	if !isLowerHex64(sigHex) {
		return postAuthFields{}, fmt.Errorf("%w: X-Amz-Signature must precede file part and be 64 lowercase hex characters", ErrInvalidPolicyDocument)
	}
	alg := strings.TrimSpace(fields["x-amz-algorithm"])
	if alg != Algorithm {
		return postAuthFields{}, fmt.Errorf("%w: X-Amz-Algorithm must be %s and precede file part", ErrInvalidPolicyDocument, Algorithm)
	}
	credRaw := strings.TrimSpace(fields["x-amz-credential"])
	accessKeyID, scope, err := ParseCredentialScope(credRaw)
	if err != nil {
		return postAuthFields{}, fmt.Errorf("%w: invalid X-Amz-Credential", ErrInvalidPolicyDocument)
	}
	dateRaw := strings.TrimSpace(fields["x-amz-date"])
	amzDate, err := parseStrictAmzDate(dateRaw)
	if err != nil {
		return postAuthFields{}, fmt.Errorf("%w: invalid X-Amz-Date", ErrInvalidPolicyDocument)
	}
	if amzDate.UTC().Format(DateScopeFormat) != scope.Date {
		return postAuthFields{}, fmt.Errorf("%w: X-Amz-Credential date does not match X-Amz-Date", ErrInvalidPolicyDocument)
	}

	return postAuthFields{
		rawPolicy:     rawPolicy,
		accessKeyID:   accessKeyID,
		scope:         scope,
		amzDate:       amzDate,
		signature:     sigHex,
		securityToken: fields["x-amz-security-token"],
	}, nil
}

func verifyPostSignature(ctx context.Context, resolver CredentialResolver, auth postAuthFields) (*s3auth.Credential, error) {
	cred, secret, err := resolveAndVerifyCredential(ctx, resolver, auth.accessKeyID, auth.securityToken)
	if err != nil {
		return nil, err
	}
	kSigning := deriveSigningKey(secret, auth.scope)
	clear(secret)
	defer clear(kSigning)

	expected := hmacSHA256(kSigning, []byte(auth.rawPolicy))
	if err := verifySignatureConstantTime(auth.signature, expected); err != nil {
		return nil, err
	}
	return cred, nil
}

type rawPostPolicyJSON struct {
	Expiration *string           `json:"expiration"`
	Conditions []json.RawMessage `json:"conditions"`
}

func decodeAndParsePostPolicy(rawBase64 string) (parsedPostPolicy, error) {
	if len(rawBase64) > maxPostPolicyBase64Bytes {
		return parsedPostPolicy{}, fmt.Errorf("%w: policy exceeds maximum size", ErrInvalidPolicyDocument)
	}
	decoded, err := base64.StdEncoding.DecodeString(rawBase64)
	if err != nil {
		return parsedPostPolicy{}, fmt.Errorf("%w: policy is not valid base64", ErrInvalidPolicyDocument)
	}
	if len(decoded) == 0 || len(decoded) > MaxPostPolicyBytes {
		return parsedPostPolicy{}, fmt.Errorf("%w: decoded policy JSON exceeds %d byte cap", ErrInvalidPolicyDocument, MaxPostPolicyBytes)
	}
	return parsePostPolicyJSON(decoded)
}

func parsePostPolicyJSON(data []byte) (parsedPostPolicy, error) {
	if len(data) == 0 || len(data) > MaxPostPolicyBytes {
		return parsedPostPolicy{}, fmt.Errorf("%w: policy JSON must be between 1 and %d bytes", ErrInvalidPolicyDocument, MaxPostPolicyBytes)
	}

	var doc rawPostPolicyJSON
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return parsedPostPolicy{}, fmt.Errorf("%w: malformed policy JSON", ErrInvalidPolicyDocument)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return parsedPostPolicy{}, fmt.Errorf("%w: trailing content after policy JSON", ErrInvalidPolicyDocument)
	}
	if doc.Expiration == nil || strings.TrimSpace(*doc.Expiration) == "" {
		return parsedPostPolicy{}, fmt.Errorf("%w: policy missing expiration", ErrInvalidPolicyDocument)
	}
	exp, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(*doc.Expiration))
	if err != nil {
		return parsedPostPolicy{}, fmt.Errorf("%w: invalid policy expiration timestamp", ErrInvalidPolicyDocument)
	}
	if doc.Conditions == nil {
		return parsedPostPolicy{}, fmt.Errorf("%w: policy missing conditions array", ErrInvalidPolicyDocument)
	}

	out := parsedPostPolicy{
		expiration: exp.UTC(),
	}
	for _, rawCond := range doc.Conditions {
		if err := parsePostConditionInto(rawCond, &out); err != nil {
			return parsedPostPolicy{}, err
		}
	}
	return out, nil
}

func parsePostConditionInto(raw json.RawMessage, out *parsedPostPolicy) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("%w: empty policy condition", ErrInvalidPolicyDocument)
	}

	switch trimmed[0] {
	case '{':
		return parseObjectCondition(trimmed, out)
	case '[':
		return parseArrayCondition(trimmed, out)
	default:
		return fmt.Errorf("%w: policy condition must be an object or array", ErrInvalidPolicyDocument)
	}
}

func parseStrictJSONString(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", errors.New("not a JSON string")
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", err
	}
	return s, nil
}

func parseObjectCondition(raw []byte, out *parsedPostPolicy) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || len(m) != 1 {
		return fmt.Errorf("%w: object policy condition must contain exactly one key/value pair", ErrInvalidPolicyDocument)
	}
	for k, vRaw := range m {
		val, err := parseStrictJSONString(vRaw)
		if err != nil {
			return fmt.Errorf("%w: object policy condition value must be a string", ErrInvalidPolicyDocument)
		}
		field := strings.ToLower(strings.TrimSpace(k))
		if field == "" || strings.HasPrefix(field, "$") {
			return fmt.Errorf("%w: invalid object policy condition field %q", ErrInvalidPolicyDocument, k)
		}
		out.conditions = append(out.conditions, postCondition{
			op:    postCondEq,
			field: field,
			value: val,
		})
	}
	return nil
}

func parseArrayCondition(raw []byte, out *parsedPostPolicy) error {
	var elems []json.RawMessage
	if err := json.Unmarshal(raw, &elems); err != nil || len(elems) != 3 {
		return fmt.Errorf("%w: array policy condition must have 3 elements", ErrInvalidPolicyDocument)
	}
	op, err := parseStrictJSONString(elems[0])
	if err != nil {
		return fmt.Errorf("%w: array policy condition operator must be a string", ErrInvalidPolicyDocument)
	}

	switch op {
	case "eq", "starts-with":
		return parseStringArrayCondition(op, elems[1], elems[2], out)
	case "content-length-range":
		return parseContentLengthRangeCondition(elems[1], elems[2], out)
	default:
		return fmt.Errorf("%w: unsupported policy condition operator %q", ErrInvalidPolicyDocument, op)
	}
}

func parseStringArrayCondition(op string, rawField, rawVal json.RawMessage, out *parsedPostPolicy) error {
	fieldExpr, err := parseStrictJSONString(rawField)
	if err != nil {
		return fmt.Errorf("%w: policy condition field must be a string", ErrInvalidPolicyDocument)
	}
	val, err := parseStrictJSONString(rawVal)
	if err != nil {
		return fmt.Errorf("%w: policy condition value must be a string", ErrInvalidPolicyDocument)
	}
	if !strings.HasPrefix(fieldExpr, "$") || len(fieldExpr) < 2 {
		return fmt.Errorf("%w: array policy condition field must start with '$'", ErrInvalidPolicyDocument)
	}
	field := strings.ToLower(strings.TrimSpace(fieldExpr[1:]))
	if field == "" {
		return fmt.Errorf("%w: empty policy condition field name", ErrInvalidPolicyDocument)
	}

	condOp := postCondEq
	if op == "starts-with" {
		condOp = postCondStartsWith
	}
	out.conditions = append(out.conditions, postCondition{
		op:    condOp,
		field: field,
		value: val,
	})
	return nil
}

func parseContentLengthRangeCondition(rawMin, rawMax json.RawMessage, out *parsedPostPolicy) error {
	minVal, err := parseNonNegJSONInt64(rawMin)
	if err != nil {
		return fmt.Errorf("%w: invalid content-length-range minimum", ErrInvalidPolicyDocument)
	}
	maxVal, err := parseNonNegJSONInt64(rawMax)
	if err != nil {
		return fmt.Errorf("%w: invalid content-length-range maximum", ErrInvalidPolicyDocument)
	}
	if minVal > maxVal {
		return fmt.Errorf("%w: content-length-range minimum exceeds maximum", ErrInvalidPolicyDocument)
	}

	if !out.hasLengthRange {
		out.hasLengthRange = true
		out.minContentBytes = minVal
		out.maxContentBytes = maxVal
		return nil
	}
	if minVal > out.minContentBytes {
		out.minContentBytes = minVal
	}
	if maxVal < out.maxContentBytes {
		out.maxContentBytes = maxVal
	}
	if out.minContentBytes > out.maxContentBytes {
		return fmt.Errorf("%w: conflicting content-length-range conditions", ErrInvalidPolicyDocument)
	}
	return nil
}

func parseNonNegJSONInt64(raw json.RawMessage) (int64, error) {
	s := strings.TrimSpace(string(raw))
	if !isStrictNonNegDigits(s) {
		return 0, ErrInvalidPolicyDocument
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, ErrInvalidPolicyDocument
	}
	return n, nil
}

func resolvePostKey(rawKey, rawFilename string) (string, string, error) {
	if rawKey == "" {
		return "", "", fmt.Errorf("%w: missing key field in POST upload", ErrInvalidPolicyDocument)
	}
	if strings.Contains(rawKey, "${filename}") {
		cleanName, err := SanitizePostFilename(rawFilename)
		if err != nil {
			return "", "", err
		}
		return strings.ReplaceAll(rawKey, "${filename}", cleanName), cleanName, nil
	}

	var cleanName string
	if rawFilename != "" {
		if name, err := SanitizePostFilename(rawFilename); err == nil {
			cleanName = name
		}
	}
	return rawKey, cleanName, nil
}

// SanitizePostFilename sanitizes a multipart upload filename for ${filename} substitution
// via path.Base (normalizing backslashes) and rejects NUL bytes, ASCII control characters,
// and dot/empty segments.
func SanitizePostFilename(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: missing filename for ${filename} substitution", ErrInvalidArgument)
	}
	for i := range len(raw) {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "", fmt.Errorf("%w: filename contains NUL or control characters", ErrInvalidArgument)
		}
	}
	normalized := strings.ReplaceAll(raw, "\\", "/")
	base := path.Base(normalized)
	if base == "" || base == "." || base == ".." || base == "/" {
		return "", fmt.Errorf("%w: invalid filename %q", ErrInvalidArgument, raw)
	}
	return base, nil
}

func resolvePostRedirect(fields map[string]string) (string, error) {
	raw := fields["success_action_redirect"]
	if raw == "" {
		raw = fields["redirect"]
	}
	if raw == "" {
		return "", nil
	}
	if err := ValidateRedirectURL(raw); err != nil {
		return "", err
	}
	return raw, nil
}

// ValidateRedirectURL checks that raw is an http:// or https:// URL with a non-empty host
// and contains no CR, LF, NUL, or other ASCII control characters.
func ValidateRedirectURL(raw string) error {
	for i := range len(raw) {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return fmt.Errorf("%w: success_action_redirect contains control characters", ErrInvalidArgument)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: invalid success_action_redirect URL", ErrInvalidArgument)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: success_action_redirect must use http:// or https:// with a host", ErrInvalidArgument)
	}
	return nil
}

func evaluatePostConditions(policy parsedPostPolicy, bucket, resolvedKey string, fields map[string]string) error {
	if formBucket, ok := fields["bucket"]; ok && formBucket != bucket {
		return fmt.Errorf("%w: bucket field does not match target bucket", ErrAccessDenied)
	}

	evalFields := make(map[string]string, len(fields)+1)
	maps.Copy(evalFields, fields)
	evalFields["bucket"] = bucket
	evalFields["key"] = resolvedKey

	covered := make(map[string]bool, len(policy.conditions))
	for _, cond := range policy.conditions {
		val, exists := evalFields[cond.field]
		if !exists {
			return fmt.Errorf("%w: policy condition failed: missing field %q", ErrAccessDenied, cond.field)
		}
		if !matchPostCondition(cond, val) {
			return fmt.Errorf("%w: policy condition failed for field %q", ErrAccessDenied, cond.field)
		}
		covered[cond.field] = true
	}

	for fieldName := range evalFields {
		if isExemptPostField(fieldName) {
			continue
		}
		if !covered[fieldName] {
			return fmt.Errorf("%w: extra input field %q not specified in policy", ErrAccessDenied, fieldName)
		}
	}
	return nil
}

func matchPostCondition(cond postCondition, val string) bool {
	switch cond.op {
	case postCondEq:
		return val == cond.value
	case postCondStartsWith:
		return strings.HasPrefix(val, cond.value)
	default:
		return false
	}
}

func isExemptPostField(fieldName string) bool {
	return fieldName == "policy" ||
		fieldName == "x-amz-signature" ||
		fieldName == "file" ||
		strings.HasPrefix(fieldName, "x-ignore-")
}

func parseSuccessActionStatus(raw string) int {
	switch strings.TrimSpace(raw) {
	case "200":
		return http.StatusOK
	case "201":
		return http.StatusCreated
	default:
		return http.StatusNoContent
	}
}

func extractPostUserMetadata(fields map[string]string) map[string]string {
	var meta map[string]string
	for k, v := range fields {
		if suffix, ok := strings.CutPrefix(k, "x-amz-meta-"); ok && suffix != "" {
			if meta == nil {
				meta = make(map[string]string)
			}
			meta[suffix] = v
		}
	}
	return meta
}

type postFileReader struct {
	src         io.Reader
	mr          *multipart.Reader
	minLimit    int64
	hasMaxLimit bool
	maxLimit    int64
	overflowErr error

	read   int64
	eof    bool
	closed bool
	err    error
}

func newPostFileReader(src io.Reader, mr *multipart.Reader, policy parsedPostPolicy, remainingQuota int64) *postFileReader {
	r := &postFileReader{
		src:      src,
		mr:       mr,
		minLimit: policy.minContentBytes,
	}

	switch {
	case policy.hasLengthRange && remainingQuota >= 0:
		r.hasMaxLimit = true
		if remainingQuota < policy.maxContentBytes {
			r.maxLimit = remainingQuota
			r.overflowErr = storage.ErrQuotaExceeded
		} else {
			r.maxLimit = policy.maxContentBytes
			r.overflowErr = ErrEntityTooLarge
		}
	case policy.hasLengthRange:
		r.hasMaxLimit = true
		r.maxLimit = policy.maxContentBytes
		r.overflowErr = ErrEntityTooLarge
	case remainingQuota >= 0:
		r.hasMaxLimit = true
		r.maxLimit = remainingQuota
		r.overflowErr = storage.ErrQuotaExceeded
	}
	return r
}

func (r *postFileReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	if r.err != nil {
		return 0, r.err
	}
	if r.eof {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	if r.hasMaxLimit && r.read >= r.maxLimit {
		return 0, r.probeAtLimit()
	}

	buf := p
	if r.hasMaxLimit {
		rem := r.maxLimit - r.read
		if int64(len(buf)) > rem {
			buf = p[:rem]
		}
	}

	n, err := r.src.Read(buf)
	r.read += int64(n)
	if errors.Is(err, io.EOF) {
		return n, r.finishEOF()
	}
	if err != nil {
		r.err = err
		return n, err
	}
	return n, nil
}

func (r *postFileReader) finishEOF() error {
	r.eof = true
	if r.read < r.minLimit {
		r.err = fmt.Errorf("%w: uploaded file size %d is below policy minimum %d", ErrEntityTooSmall, r.read, r.minLimit)
		return r.err
	}
	if r.mr != nil {
		nextPart, nextErr := r.mr.NextPart()
		if nextPart != nil {
			_ = nextPart.Close()
			r.err = fmt.Errorf("%w: trailing multipart parts after file are not permitted", ErrInvalidPolicyDocument)
			return r.err
		}
		if !errors.Is(nextErr, io.EOF) {
			r.err = fmt.Errorf("%w: malformed trailing multipart stream", ErrInvalidPolicyDocument)
			return r.err
		}
	}
	return io.EOF
}

func (r *postFileReader) probeAtLimit() error {
	var probe [1]byte
	for range 100 {
		n, err := r.src.Read(probe[:])
		if n > 0 {
			r.err = r.overflowErr
			return r.err
		}
		if errors.Is(err, io.EOF) {
			return r.finishEOF()
		}
		if err != nil {
			r.err = err
			return err
		}
	}
	r.err = io.ErrNoProgress
	return r.err
}

// Close marks the reader closed without draining the underlying multipart part.
func (r *postFileReader) Close() error {
	r.closed = true
	return nil
}
