package s3

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

type targetKind int

const (
	targetService targetKind = iota
	targetBucket
	targetObject
)

type subresourceKind int

const (
	subNone subresourceKind = iota
	subListType
	subUploads
	subLocation
	subVersioning
	subVersions
	subTagging
	subLifecycle
	subObjectLock
	subRetention
	subLegalHold
	subEncryption
	subPublicAccessBlock
	subPolicyStatus
	subWebsite
	subNotification
	subPolicy
	subCORS
	subDelete
	subOwnershipControls
	subACL
	subUploadID
	subPartNumber
	subPartNumberUploadID
	subAttributes
	subRenameObject
)

// requestTarget describes the parsed addressing target, query parameters,
// and resolved subresource for an S3 HTTP request.
type requestTarget struct {
	Kind          targetKind
	Bucket        string
	Key           string
	VirtualHosted bool
	RawPath       string
	Query         url.Values
	Subresource   subresourceKind
}

func (t requestTarget) resourcePath() string {
	if t.RawPath != "" {
		return t.RawPath
	}
	if t.Bucket == "" {
		return "/"
	}
	if t.Key == "" {
		return "/" + t.Bucket
	}
	return "/" + t.Bucket + "/" + t.Key
}

// normalizeS3Domain normalizes a configured --s3-domain suffix.
func normalizeS3Domain(raw string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
}

// extractVirtualHostedBucket extracts <bucket> from Host when host ends with .<s3Domain>.
// Matches internal/server.extractVirtualHostedBucket identically.
func extractVirtualHostedBucket(host, s3Domain string) (string, bool) {
	if s3Domain == "" || host == "" {
		return "", false
	}

	hostname := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	}
	hostname = strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(hostname), "]"), "["))
	hostname = strings.TrimRight(hostname, ".")

	bucket, ok := strings.CutSuffix(hostname, "."+s3Domain)
	if !ok || bucket == "" {
		return "", false
	}
	return bucket, true
}

// parseTarget extracts path-style or virtual-hosted-style bucket and object key
// directly from the uncleaned raw request path without path.Clean normalization.
func parseTarget(r *http.Request, s3Domain string) (requestTarget, error) {
	rawPath, rawQuery, encoded := extractRawPathAndQuery(r)
	query, err := parseStrictQuery(rawQuery)
	if err != nil {
		return requestTarget{}, err
	}

	if vhBucket, ok := extractVirtualHostedBucket(r.Host, s3Domain); ok {
		return buildVirtualHostedTarget(vhBucket, rawPath, encoded, query)
	}
	return buildPathStyleTarget(rawPath, encoded, query)
}

func buildVirtualHostedTarget(bucket, rawPath string, encoded bool, query url.Values) (requestTarget, error) {
	rawKey := strings.TrimPrefix(rawPath, "/")
	if rawKey == "" {
		return requestTarget{
			Kind:          targetBucket,
			Bucket:        bucket,
			VirtualHosted: true,
			RawPath:       rawPath,
			Query:         query,
		}, nil
	}

	key, err := decodeTargetKey(rawKey, encoded)
	if err != nil {
		return requestTarget{}, err
	}
	return requestTarget{
		Kind:          targetObject,
		Bucket:        bucket,
		Key:           key,
		VirtualHosted: true,
		RawPath:       rawPath,
		Query:         query,
	}, nil
}

func buildPathStyleTarget(rawPath string, encoded bool, query url.Values) (requestTarget, error) {
	trimmed := strings.TrimPrefix(rawPath, "/")
	if trimmed == "" {
		return requestTarget{
			Kind:    targetService,
			RawPath: rawPath,
			Query:   query,
		}, nil
	}

	rawBucket, rawKey, _ := strings.Cut(trimmed, "/")
	if rawBucket == "" {
		return requestTarget{}, WrapError(http.StatusBadRequest, "InvalidBucketName", "The specified bucket is not valid.", ErrInvalidArgument)
	}

	bucket := rawBucket
	if encoded {
		unescaped, err := url.PathUnescape(rawBucket)
		if err != nil || unescaped == "" {
			return requestTarget{}, WrapError(http.StatusBadRequest, "InvalidBucketName", "The specified bucket is not valid.", ErrInvalidArgument)
		}
		bucket = unescaped
	}

	if rawKey == "" {
		return requestTarget{
			Kind:    targetBucket,
			Bucket:  bucket,
			RawPath: rawPath,
			Query:   query,
		}, nil
	}

	key, err := decodeTargetKey(rawKey, encoded)
	if err != nil {
		return requestTarget{}, err
	}
	return requestTarget{
		Kind:    targetObject,
		Bucket:  bucket,
		Key:     key,
		RawPath: rawPath,
		Query:   query,
	}, nil
}

func decodeTargetKey(rawKey string, encoded bool) (string, error) {
	key := rawKey
	if encoded {
		unescaped, err := url.PathUnescape(rawKey)
		if err != nil {
			return "", invalidArgError("Object key contains invalid URL percent-encoding.")
		}
		key = unescaped
	}
	if !utf8.ValidString(key) || strings.ContainsRune(key, 0) {
		return "", WrapError(http.StatusBadRequest, "InvalidKey", "The specified key is not valid.", ErrInvalidArgument)
	}
	if len(key) > MaxObjectKeyBytes {
		return "", WrapError(http.StatusBadRequest, "KeyTooLongError", "Your key is too long.", ErrKeyTooLong)
	}
	return key, nil
}

// extractRawPathAndQuery returns the uncleaned path, raw query string, and whether
// the path is still percent-encoded (true for RequestURI and URL.RawPath, false for URL.Path).
func extractRawPathAndQuery(r *http.Request) (rawPath, rawQuery string, encoded bool) {
	if r == nil {
		return "/", "", false
	}
	if r.RequestURI != "" {
		target := r.RequestURI
		if beforeFrag, _, found := strings.Cut(target, "#"); found {
			target = beforeFrag
		}
		p, q, _ := strings.Cut(target, "?")
		if idx := strings.Index(p, "://"); idx >= 0 {
			rest := p[idx+3:]
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				p = rest[slash:]
			} else {
				p = "/"
			}
		}
		if p == "" {
			p = "/"
		}
		return p, q, true
	}

	if r.URL == nil {
		return "/", "", false
	}
	if r.URL.RawPath != "" {
		return r.URL.RawPath, r.URL.RawQuery, true
	}
	if r.URL.Path == "" {
		return "/", r.URL.RawQuery, false
	}
	return r.URL.Path, r.URL.RawQuery, false
}

func parseStrictQuery(rawQuery string) (url.Values, error) {
	if rawQuery == "" {
		return url.Values{}, nil
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, invalidArgError("Malformed query string encoding.")
	}
	return vals, nil
}

var allowedSubresourceParams = map[string]subresourceKind{
	"list-type":         subListType,
	"uploads":           subUploads,
	"location":          subLocation,
	"versioning":        subVersioning,
	"versions":          subVersions,
	"tagging":           subTagging,
	"lifecycle":         subLifecycle,
	"object-lock":       subObjectLock,
	"retention":         subRetention,
	"legal-hold":        subLegalHold,
	"encryption":        subEncryption,
	"publicAccessBlock": subPublicAccessBlock,
	"policyStatus":      subPolicyStatus,
	"website":           subWebsite,
	"notification":      subNotification,
	"policy":            subPolicy,
	"cors":              subCORS,
	"delete":            subDelete,
	"ownershipControls": subOwnershipControls,
	"acl":               subACL,
	"uploadId":          subUploadID,
	"attributes":        subAttributes,
	"renameObject":      subRenameObject,
}

var allowedListingParams = map[string]struct{}{
	"prefix":             {},
	"delimiter":          {},
	"marker":             {},
	"continuation-token": {},
	"start-after":        {},
	"fetch-owner":        {},
	"encoding-type":      {},
	"key-marker":         {},
	"version-id-marker":  {},
	"upload-id-marker":   {},
	"part-number-marker": {},
	"max-buckets":        {},
	"max-keys":           {},
	"max-uploads":        {},
	"max-parts":          {},
}

var allowedResponseOverrideParams = map[string]struct{}{
	"response-content-type":        {},
	"response-content-language":    {},
	"response-expires":             {},
	"response-cache-control":       {},
	"response-content-disposition": {},
	"response-content-encoding":    {},
}

// validateAndResolveSubresource enforces the closed S3 subresource allowlist,
// returning 501 NotImplemented for any unrecognized query parameter or subresource
// and resolving the active subresource kind.
func validateAndResolveSubresource(q url.Values) (subresourceKind, error) {
	if len(q) == 0 {
		return subNone, nil
	}

	var (
		active        = subNone
		hasPartNumber = false
		hasUploadID   = false
	)

	for key := range q {
		if key == "partNumber" {
			hasPartNumber = true
			continue
		}
		if sub, ok := allowedSubresourceParams[key]; ok {
			if key == "uploadId" {
				hasUploadID = true
			}
			if active != subNone && active != sub {
				return subNone, invalidArgError("Conflicting subresource query parameters.")
			}
			active = sub
			continue
		}
		if isAllowedNonSubresourceParam(key) {
			continue
		}
		return subNone, WrapError(
			http.StatusNotImplemented,
			"NotImplemented",
			fmt.Sprintf("The query parameter %q is not implemented.", key),
			ErrNotImplemented,
		)
	}

	if hasPartNumber {
		if hasUploadID {
			if active != subUploadID {
				return subNone, invalidArgError("Conflicting subresource query parameters.")
			}
			return subPartNumberUploadID, nil
		}
		if active != subNone {
			return subNone, invalidArgError("Conflicting subresource query parameters.")
		}
		return subPartNumber, nil
	}
	return active, nil
}

// AllowedSubresources returns a sorted defensive copy of the closed S3
// subresource query parameter allowlist enforced by SnowyS3.
func AllowedSubresources() []string {
	out := make([]string, 0, len(allowedSubresourceParams)+2)
	for name := range allowedSubresourceParams {
		out = append(out, name)
	}
	out = append(out, "partNumber", "versionId")
	slices.Sort(out)
	return out
}

func isAllowedNonSubresourceParam(key string) bool {
	if key == "x-id" || key == "versionId" {
		return true
	}
	if _, ok := allowedListingParams[key]; ok {
		return true
	}
	if _, ok := allowedResponseOverrideParams[key]; ok {
		return true
	}
	return strings.HasPrefix(strings.ToLower(key), "x-amz-")
}
