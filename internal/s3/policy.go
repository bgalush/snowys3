package s3

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/storage"
)

const (
	// MaxPolicyJSONBytes caps PutBucketPolicy JSON bodies at 64 KiB.
	MaxPolicyJSONBytes int64 = 64 << 10

	// MaxPolicyJSONDepth caps JSON container nesting depth in policy and CORS JSON parsers.
	MaxPolicyJSONDepth = 32

	policyVersion2012 = "2012-10-17"
	policyVersion2008 = "2008-10-17"
)

type policyCapabilities struct {
	getObject         bool
	listBucket        bool
	getBucketLocation bool
}

// ParseBucketPolicy strictly validates a PutBucketPolicy JSON body (<= 64 KiB) for
// bucketName and maps it cleanly to storage.AccessDownload or storage.AccessPublic.
// Any unsupported policy (Deny, Condition, NotPrincipal/NotAction/NotResource,
// specific user ARNs, write/delete/wildcard actions, key-prefix restrictions,
// other buckets, or partial action combinations) is rejected with 400 MalformedPolicy
// without silent downgrades or privilege widening.
func ParseBucketPolicy(bucketName string, r io.Reader) (storage.AnonymousAccess, error) {
	if !naming.ValidBucketName(bucketName) {
		return "", WrapError(http.StatusBadRequest, "InvalidBucketName", "The specified bucket is not valid.", storage.ErrInvalidBucketName)
	}
	if r == nil {
		return "", malformedPolicyError("Bucket policy document must not be empty.")
	}

	data, err := io.ReadAll(io.LimitReader(r, MaxPolicyJSONBytes+1))
	if err != nil {
		return "", malformedPolicyError("Failed to read bucket policy document.")
	}
	if int64(len(data)) > MaxPolicyJSONBytes {
		return "", malformedPolicyError("Bucket policy document exceeds maximum allowed size of 64 KiB.")
	}
	if len(bytes.TrimSpace(data)) == 0 || !utf8.Valid(data) {
		return "", malformedPolicyError("Bucket policy must be valid non-empty UTF-8 JSON.")
	}

	if err := validateJSONStructure(data, MaxPolicyJSONDepth, '{'); err != nil {
		return "", malformedPolicyError(err.Error())
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return "", malformedPolicyError("Bucket policy must be a JSON object.")
	}

	rawStatements, err := extractPolicyStatements(top)
	if err != nil {
		return "", err
	}

	bucketARN := "arn:aws:s3:::" + bucketName
	objectWildcardARN := bucketARN + "/*"

	var caps policyCapabilities
	for _, rawStmt := range rawStatements {
		stmtCaps, err := validatePolicyStatement(rawStmt, bucketARN, objectWildcardARN)
		if err != nil {
			return "", err
		}
		caps.getObject = caps.getObject || stmtCaps.getObject
		caps.listBucket = caps.listBucket || stmtCaps.listBucket
		caps.getBucketLocation = caps.getBucketLocation || stmtCaps.getBucketLocation
	}

	return resolvePolicyAccess(caps)
}

func extractPolicyStatements(top map[string]json.RawMessage) ([]json.RawMessage, error) {
	for k := range top {
		switch k {
		case "Version", "Id", "Statement":
		default:
			return nil, malformedPolicyError(fmt.Sprintf("Unsupported bucket policy field %q.", k))
		}
	}

	if rawVer, ok := top["Version"]; ok {
		ver, err := decodeStrictJSONString(rawVer)
		if err != nil || (ver != policyVersion2012 && ver != policyVersion2008) {
			return nil, malformedPolicyError("Unsupported bucket policy Version.")
		}
	}
	if rawID, ok := top["Id"]; ok {
		if _, err := decodeStrictJSONString(rawID); err != nil {
			return nil, malformedPolicyError("Bucket policy Id must be a string.")
		}
	}

	rawStmtField, ok := top["Statement"]
	if !ok {
		return nil, malformedPolicyError("Bucket policy must include a Statement field.")
	}
	trimmed := bytes.TrimSpace(rawStmtField)
	if len(trimmed) == 0 {
		return nil, malformedPolicyError("Bucket policy Statement must not be empty.")
	}

	switch trimmed[0] {
	case '{':
		return []json.RawMessage{trimmed}, nil
	case '[':
		var stmts []json.RawMessage
		if err := json.Unmarshal(trimmed, &stmts); err != nil || len(stmts) == 0 {
			return nil, malformedPolicyError("Bucket policy Statement must be a non-empty array of statement objects.")
		}
		return stmts, nil
	default:
		return nil, malformedPolicyError("Bucket policy Statement must be an object or array of objects.")
	}
}

func validatePolicyStatement(rawStmt json.RawMessage, bucketARN, objectWildcardARN string) (policyCapabilities, error) {
	trimmed := bytes.TrimSpace(rawStmt)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return policyCapabilities{}, malformedPolicyError("Each policy statement must be a JSON object.")
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return policyCapabilities{}, malformedPolicyError("Invalid policy statement object.")
	}

	if err := validateStatementKeys(fields); err != nil {
		return policyCapabilities{}, err
	}

	effect, err := decodeStrictJSONString(fields["Effect"])
	if err != nil || effect != "Allow" {
		return policyCapabilities{}, malformedPolicyError("Only Effect 'Allow' statements are supported.")
	}

	if err := validateWildcardPrincipal(fields["Principal"]); err != nil {
		return policyCapabilities{}, err
	}

	caps, err := validateStatementActions(fields["Action"])
	if err != nil {
		return policyCapabilities{}, err
	}

	if err := validateStatementResources(fields["Resource"], caps, bucketARN, objectWildcardARN); err != nil {
		return policyCapabilities{}, err
	}

	return caps, nil
}

func validateStatementKeys(fields map[string]json.RawMessage) error {
	for k := range fields {
		switch k {
		case "Sid", "Effect", "Principal", "Action", "Resource":
		default:
			return malformedPolicyError(fmt.Sprintf("Unsupported statement field %q.", k))
		}
	}
	if rawSid, ok := fields["Sid"]; ok {
		if _, err := decodeStrictJSONString(rawSid); err != nil {
			return malformedPolicyError("Statement Sid must be a string.")
		}
	}
	for _, required := range []string{"Effect", "Principal", "Action", "Resource"} {
		if _, ok := fields[required]; !ok {
			return malformedPolicyError(fmt.Sprintf("Statement is missing required field %q.", required))
		}
	}
	return nil
}

func validateWildcardPrincipal(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return malformedPolicyError("Principal is required and must be '*'.")
	}

	if trimmed[0] == '"' {
		val, err := decodeStrictJSONString(trimmed)
		if err != nil || val != "*" {
			return malformedPolicyError("Only anonymous Principal '*' is supported.")
		}
		return nil
	}

	if trimmed[0] != '{' {
		return malformedPolicyError("Only anonymous Principal '*' is supported.")
	}

	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || len(obj) != 1 {
		return malformedPolicyError("Only anonymous Principal '*' or {\"AWS\": \"*\"} is supported.")
	}
	awsVal, ok := obj["AWS"]
	if !ok {
		return malformedPolicyError("Only anonymous Principal '*' or {\"AWS\": \"*\"} is supported.")
	}
	entries, err := decodeStrictStringOrSlice(awsVal)
	if err != nil || len(entries) != 1 || entries[0] != "*" {
		return malformedPolicyError("Specific IAM principals or ARNs are not supported in bucket policies.")
	}
	return nil
}

func validateStatementActions(raw json.RawMessage) (policyCapabilities, error) {
	actions, err := decodeStrictStringOrSlice(raw)
	if err != nil || len(actions) == 0 {
		return policyCapabilities{}, malformedPolicyError("Statement Action must be a non-empty string or array of strings.")
	}

	var caps policyCapabilities
	for _, act := range actions {
		switch strings.ToLower(act) {
		case "s3:getobject":
			caps.getObject = true
		case "s3:listbucket":
			caps.listBucket = true
		case "s3:getbucketlocation":
			caps.getBucketLocation = true
		default:
			return policyCapabilities{}, malformedPolicyError(fmt.Sprintf("Unsupported policy action %q.", act))
		}
	}
	return caps, nil
}

func validateStatementResources(raw json.RawMessage, caps policyCapabilities, bucketARN, objectWildcardARN string) error {
	resources, err := decodeStrictStringOrSlice(raw)
	if err != nil || len(resources) == 0 {
		return malformedPolicyError("Statement Resource must be a non-empty string or array of strings.")
	}

	hasBucketARN := false
	hasObjectWildcardARN := false
	for _, res := range resources {
		switch res {
		case bucketARN:
			hasBucketARN = true
		case objectWildcardARN:
			hasObjectWildcardARN = true
		default:
			return malformedPolicyError("Unsupported or prefix-scoped Resource ARN in bucket policy.")
		}
	}

	needsObjectARN := caps.getObject
	needsBucketARN := caps.listBucket || caps.getBucketLocation

	if needsObjectARN != hasObjectWildcardARN {
		return malformedPolicyError("s3:GetObject requires the bucket-wide object resource ARN 'arn:aws:s3:::<bucket>/*'.")
	}
	if needsBucketARN != hasBucketARN {
		return malformedPolicyError("s3:ListBucket and s3:GetBucketLocation require the bucket resource ARN 'arn:aws:s3:::<bucket>'.")
	}
	return nil
}

func resolvePolicyAccess(caps policyCapabilities) (storage.AnonymousAccess, error) {
	if caps.getObject && !caps.listBucket && !caps.getBucketLocation {
		return storage.AccessDownload, nil
	}
	if caps.getObject && caps.listBucket {
		return storage.AccessPublic, nil
	}
	return "", malformedPolicyError("Bucket policy must map cleanly to download (s3:GetObject) or public (s3:GetObject + s3:ListBucket).")
}

type renderedBucketPolicy struct {
	Version   string                    `json:"Version"`
	Statement []renderedPolicyStatement `json:"Statement"`
}

type renderedPolicyStatement struct {
	Sid       string   `json:"Sid"`
	Effect    string   `json:"Effect"`
	Principal string   `json:"Principal"`
	Action    []string `json:"Action"`
	Resource  []string `json:"Resource"`
}

// RenderBucketPolicy renders the canonical S3 bucket policy JSON corresponding to
// bucketName's anonymous_access mode, returning 404 NoSuchBucketPolicy for private buckets.
func RenderBucketPolicy(bucketName string, access storage.AnonymousAccess) ([]byte, error) {
	if !naming.ValidBucketName(bucketName) {
		return nil, WrapError(http.StatusBadRequest, "InvalidBucketName", "The specified bucket is not valid.", storage.ErrInvalidBucketName)
	}

	bucketARN := "arn:aws:s3:::" + bucketName
	objectWildcardARN := bucketARN + "/*"

	var doc renderedBucketPolicy
	switch access {
	case storage.AccessPrivate:
		return nil, WrapError(http.StatusNotFound, "NoSuchBucketPolicy", "The bucket policy does not exist.", ErrNoSuchBucketPolicy)
	case storage.AccessDownload:
		doc = renderedBucketPolicy{
			Version: policyVersion2012,
			Statement: []renderedPolicyStatement{
				{
					Sid:       "SnowyAnonymousDownload",
					Effect:    "Allow",
					Principal: "*",
					Action:    []string{"s3:GetObject"},
					Resource:  []string{objectWildcardARN},
				},
			},
		}
	case storage.AccessPublic:
		doc = renderedBucketPolicy{
			Version: policyVersion2012,
			Statement: []renderedPolicyStatement{
				{
					Sid:       "SnowyAnonymousPublicRead",
					Effect:    "Allow",
					Principal: "*",
					Action:    []string{"s3:GetObject"},
					Resource:  []string{objectWildcardARN},
				},
				{
					Sid:       "SnowyAnonymousPublicList",
					Effect:    "Allow",
					Principal: "*",
					Action:    []string{"s3:ListBucket", "s3:GetBucketLocation"},
					Resource:  []string{bucketARN},
				},
			},
		}
	default:
		return nil, malformedPolicyError("Invalid bucket anonymous access mode.")
	}

	return json.Marshal(doc)
}

func decodeStrictJSONString(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", errors.New("expected JSON string")
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", err
	}
	return s, nil
}

func decodeStrictStringOrSlice(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty JSON value")
	}
	if trimmed[0] == '"' {
		s, err := decodeStrictJSONString(trimmed)
		if err != nil {
			return nil, err
		}
		return []string{s}, nil
	}
	if trimmed[0] != '[' {
		return nil, errors.New("expected JSON string or array of strings")
	}
	var rawItems []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawItems); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rawItems))
	for _, item := range rawItems {
		s, err := decodeStrictJSONString(item)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

type jsonContainer struct {
	isObject  bool
	expectKey bool
	seenKeys  map[string]struct{}
}

// validateJSONStructure validates JSON syntax, root container delimiter ('{' or '['),
// nesting depth <= maxDepth, absence of duplicate keys in any object, and absence
// of trailing tokens after the root value.
func validateJSONStructure(data []byte, maxDepth int, expectedRoot json.Delim) error {
	if !json.Valid(data) {
		return errors.New("invalid JSON syntax")
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	var stack []jsonContainer
	rootSeen := false

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return errors.New("invalid JSON token")
		}

		if err := advanceJSONState(tok, &stack, &rootSeen, maxDepth, expectedRoot); err != nil {
			return err
		}
	}

	if !rootSeen || len(stack) != 0 {
		return errors.New("incomplete JSON document")
	}
	return nil
}

func advanceJSONState(tok json.Token, stack *[]jsonContainer, rootSeen *bool, maxDepth int, expectedRoot json.Delim) error {
	if len(*stack) == 0 {
		if *rootSeen {
			return errors.New("unexpected trailing JSON data")
		}
		delim, ok := tok.(json.Delim)
		if !ok || delim != expectedRoot {
			return errors.New("unexpected JSON root type")
		}
		*rootSeen = true
		pushJSONContainer(stack, delim)
		return nil
	}

	top := &(*stack)[len(*stack)-1]
	if delim, ok := tok.(json.Delim); ok {
		return handleJSONDelim(delim, top, stack, maxDepth)
	}

	if top.isObject && top.expectKey {
		key, ok := tok.(string)
		if !ok {
			return errors.New("expected JSON object key string")
		}
		lowerKey := strings.ToLower(key)
		if _, dup := top.seenKeys[lowerKey]; dup {
			return fmt.Errorf("duplicate JSON key %q", key)
		}
		top.seenKeys[lowerKey] = struct{}{}
		top.expectKey = false
		return nil
	}

	if top.isObject {
		top.expectKey = true
	}
	return nil
}

func handleJSONDelim(delim json.Delim, top *jsonContainer, stack *[]jsonContainer, maxDepth int) error {
	switch delim {
	case '{', '[':
		if top.isObject && top.expectKey {
			return errors.New("expected JSON object key")
		}
		if top.isObject {
			top.expectKey = true
		}
		if len(*stack)+1 > maxDepth {
			return errors.New("exceeded maximum JSON nesting depth")
		}
		pushJSONContainer(stack, delim)
		return nil
	case '}', ']':
		if (delim == '}' && !top.isObject) || (delim == ']' && top.isObject) {
			return errors.New("mismatched JSON closing delimiter")
		}
		*stack = (*stack)[:len(*stack)-1]
		return nil
	default:
		return errors.New("unexpected JSON delimiter")
	}
}

func pushJSONContainer(stack *[]jsonContainer, delim json.Delim) {
	if delim == '{' {
		*stack = append(*stack, jsonContainer{
			isObject:  true,
			expectKey: true,
			seenKeys:  make(map[string]struct{}),
		})
		return
	}
	*stack = append(*stack, jsonContainer{isObject: false})
}

func malformedPolicyError(msg string) *APIError {
	return WrapError(http.StatusBadRequest, "MalformedPolicy", msg, ErrMalformedPolicy)
}
