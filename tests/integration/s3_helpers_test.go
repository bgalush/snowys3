package integration_test

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/bgalush/snowys3/internal/storage"
)

type s3Helper struct {
	t      *testing.T
	ctx    context.Context
	client *s3.Client
}

func newS3Helper(t *testing.T, client *s3.Client) *s3Helper {
	t.Helper()
	return &s3Helper{t: t, ctx: t.Context(), client: client}
}

func (e *testEnv) s3(client *s3.Client) *s3Helper {
	e.t.Helper()
	return newS3Helper(e.t, client)
}

func (h *s3Helper) withT(t *testing.T) *s3Helper {
	t.Helper()
	return newS3Helper(t, h.client)
}

func (h *s3Helper) mustCreateBucket(bucket string, mutate ...func(*s3.CreateBucketInput)) *s3.CreateBucketOutput {
	h.t.Helper()
	in := &s3.CreateBucketInput{Bucket: aws.String(bucket)}
	for _, fn := range mutate {
		fn(in)
	}
	out, err := h.client.CreateBucket(h.ctx, in)
	if err != nil {
		h.t.Fatalf("CreateBucket(%s): %v", bucket, err)
	}
	return out
}

func (h *s3Helper) mustDeleteBucket(bucket string) {
	h.t.Helper()
	if _, err := h.client.DeleteBucket(h.ctx, &s3.DeleteBucketInput{Bucket: aws.String(bucket)}); err != nil {
		h.t.Fatalf("DeleteBucket(%s): %v", bucket, err)
	}
}

func (h *s3Helper) mustPut(bucket, key string, body []byte, mutate ...func(*s3.PutObjectInput)) *s3.PutObjectOutput {
	h.t.Helper()
	in := &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
		Body:   bytes.NewReader(body),
	}
	for _, fn := range mutate {
		fn(in)
	}
	out, err := h.client.PutObject(h.ctx, in)
	if err != nil {
		h.t.Fatalf("PutObject(%s/%s): %v", bucket, key, err)
	}
	return out
}

func (h *s3Helper) mustGet(bucket, key string, mutate ...func(*s3.GetObjectInput)) (*s3.GetObjectOutput, []byte) {
	h.t.Helper()
	in := &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	}
	for _, fn := range mutate {
		fn(in)
	}
	out, err := h.client.GetObject(h.ctx, in)
	if err != nil {
		h.t.Fatalf("GetObject(%s/%s): %v", bucket, key, err)
	}
	return out, readAllClose(h.t, out.Body)
}

func (h *s3Helper) mustGetBytes(bucket, key string, mutate ...func(*s3.GetObjectInput)) []byte {
	h.t.Helper()
	_, data := h.mustGet(bucket, key, mutate...)
	return data
}

func (h *s3Helper) mustHead(bucket, key string, mutate ...func(*s3.HeadObjectInput)) *s3.HeadObjectOutput {
	h.t.Helper()
	in := &s3.HeadObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	}
	for _, fn := range mutate {
		fn(in)
	}
	out, err := h.client.HeadObject(h.ctx, in)
	if err != nil {
		h.t.Fatalf("HeadObject(%s/%s): %v", bucket, key, err)
	}
	return out
}

func (h *s3Helper) mustDelete(bucket, key string, mutate ...func(*s3.DeleteObjectInput)) *s3.DeleteObjectOutput {
	h.t.Helper()
	in := &s3.DeleteObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	}
	for _, fn := range mutate {
		fn(in)
	}
	out, err := h.client.DeleteObject(h.ctx, in)
	if err != nil {
		h.t.Fatalf("DeleteObject(%s/%s): %v", bucket, key, err)
	}
	return out
}

func (h *s3Helper) mustCopy(dstBucket, dstKey, copySource string, mutate ...func(*s3.CopyObjectInput)) *s3.CopyObjectOutput {
	h.t.Helper()
	in := &s3.CopyObjectInput{
		Bucket:     aws.String(dstBucket),
		Key:        aws.String(dstKey),
		CopySource: aws.String(copySource),
	}
	for _, fn := range mutate {
		fn(in)
	}
	out, err := h.client.CopyObject(h.ctx, in)
	if err != nil {
		h.t.Fatalf("CopyObject(%s -> %s/%s): %v", copySource, dstBucket, dstKey, err)
	}
	return out
}

func (h *s3Helper) mustEnableVersioning(bucket string) {
	h.t.Helper()
	if _, err := h.client.PutBucketVersioning(h.ctx, &s3.PutBucketVersioningInput{
		Bucket: aws.String(bucket),
		VersioningConfiguration: &types.VersioningConfiguration{
			Status: types.BucketVersioningStatusEnabled,
		},
	}); err != nil {
		h.t.Fatalf("PutBucketVersioning(%s, Enabled): %v", bucket, err)
	}
}

func (h *s3Helper) mustPutLifecycle(bucket string, rules ...types.LifecycleRule) {
	h.t.Helper()
	if _, err := h.client.PutBucketLifecycleConfiguration(h.ctx, &s3.PutBucketLifecycleConfigurationInput{
		Bucket:                 aws.String(bucket),
		LifecycleConfiguration: &types.BucketLifecycleConfiguration{Rules: rules},
	}); err != nil {
		h.t.Fatalf("PutBucketLifecycleConfiguration(%s): %v", bucket, err)
	}
}

type multipartUploadFixture struct {
	key             string
	versionID       string
	etag            string
	parts           [][]byte
	partChecksums   []string
	objectChecksum  string
	checksumAlg     storage.ChecksumAlgorithm
	sdkChecksumType types.ChecksumType
	completeOut     *s3.CompleteMultipartUploadOutput
}

type multipartConfig struct {
	sdkAlg         types.ChecksumAlgorithm
	storageAlg     storage.ChecksumAlgorithm
	sdkType        types.ChecksumType
	mutateCreate   func(*s3.CreateMultipartUploadInput)
	mutatePart     func(int32, *s3.UploadPartInput)
	mutateComplete func(*s3.CompleteMultipartUploadInput)
}

type multipartOption func(*multipartConfig)

func withMultipartChecksum(sdkAlg types.ChecksumAlgorithm, storageAlg storage.ChecksumAlgorithm, sdkType types.ChecksumType) multipartOption {
	return func(c *multipartConfig) {
		c.sdkAlg = sdkAlg
		c.storageAlg = storageAlg
		c.sdkType = sdkType
	}
}

func withMultipartCreate(fn func(*s3.CreateMultipartUploadInput)) multipartOption {
	return func(c *multipartConfig) { c.mutateCreate = fn }
}

func withMultipartComplete(fn func(*s3.CompleteMultipartUploadInput)) multipartOption {
	return func(c *multipartConfig) { c.mutateComplete = fn }
}

func (h *s3Helper) mustPutMultipart(bucket, key string, parts [][]byte, opts ...multipartOption) multipartUploadFixture {
	h.t.Helper()
	var cfg multipartConfig
	for _, opt := range opts {
		opt(&cfg)
	}

	createIn := &s3.CreateMultipartUploadInput{
		Bucket:            aws.String(bucket),
		Key:               aws.String(key),
		ChecksumAlgorithm: cfg.sdkAlg,
		ChecksumType:      cfg.sdkType,
	}
	if cfg.mutateCreate != nil {
		cfg.mutateCreate(createIn)
	}
	createOut, err := h.client.CreateMultipartUpload(h.ctx, createIn)
	if err != nil {
		h.t.Fatalf("CreateMultipartUpload(%s/%s): %v", bucket, key, err)
	}

	completedParts := make([]types.CompletedPart, len(parts))
	partChecksums := make([]string, len(parts))
	for i, payload := range parts {
		partNum := int32(i + 1)
		upIn := &s3.UploadPartInput{
			Bucket:            aws.String(bucket),
			Key:               aws.String(key),
			UploadId:          createOut.UploadId,
			PartNumber:        aws.Int32(partNum),
			Body:              bytes.NewReader(payload),
			ChecksumAlgorithm: cfg.sdkAlg,
		}
		if cfg.mutatePart != nil {
			cfg.mutatePart(partNum, upIn)
		}
		upOut, upErr := h.client.UploadPart(h.ctx, upIn)
		if upErr != nil {
			h.t.Fatalf("UploadPart(%s/%s part=%d): %v", bucket, key, partNum, upErr)
		}
		cp := types.CompletedPart{
			PartNumber: aws.Int32(partNum),
			ETag:       upOut.ETag,
		}
		partChecksums[i] = checksumsFromUploadPart(upOut).value(cfg.storageAlg)
		setCompletedPartChecksum(&cp, cfg.storageAlg, partChecksums[i])
		completedParts[i] = cp
	}

	compIn := &s3.CompleteMultipartUploadInput{
		Bucket:          aws.String(bucket),
		Key:             aws.String(key),
		UploadId:        createOut.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: completedParts},
	}
	if cfg.mutateComplete != nil {
		cfg.mutateComplete(compIn)
	}
	compOut, err := h.client.CompleteMultipartUpload(h.ctx, compIn)
	if err != nil {
		h.t.Fatalf("CompleteMultipartUpload(%s/%s): %v", bucket, key, err)
	}

	return multipartUploadFixture{
		key:             key,
		versionID:       aws.ToString(compOut.VersionId),
		etag:            aws.ToString(compOut.ETag),
		parts:           parts,
		partChecksums:   partChecksums,
		objectChecksum:  checksumsFromComplete(compOut).value(cfg.storageAlg),
		checksumAlg:     cfg.storageAlg,
		sdkChecksumType: cfg.sdkType,
		completeOut:     compOut,
	}
}

func (h *s3Helper) mustListV2Keys(bucket string, mutate ...func(*s3.ListObjectsV2Input)) []string {
	h.t.Helper()
	const maxPages = 1000
	var keys []string
	var token *string
	seenTokens := make(map[string]struct{})
	for page := range maxPages {
		in := &s3.ListObjectsV2Input{Bucket: aws.String(bucket), ContinuationToken: token}
		for _, fn := range mutate {
			fn(in)
		}
		out, err := h.client.ListObjectsV2(h.ctx, in)
		if err != nil {
			h.t.Fatalf("ListObjectsV2(%s) page %d: %v", bucket, page, err)
		}
		for _, obj := range out.Contents {
			keys = append(keys, aws.ToString(obj.Key))
		}
		if !aws.ToBool(out.IsTruncated) {
			return keys
		}
		next := aws.ToString(out.NextContinuationToken)
		if next == "" {
			h.t.Fatalf("ListObjectsV2(%s) page %d returned IsTruncated=true with empty NextContinuationToken", bucket, page)
		}
		if _, dup := seenTokens[next]; dup {
			h.t.Fatalf("ListObjectsV2(%s) page %d repeated NextContinuationToken %q", bucket, page, next)
		}
		seenTokens[next] = struct{}{}
		token = out.NextContinuationToken
	}
	h.t.Fatalf("ListObjectsV2(%s) exceeded %d pages without terminating", bucket, maxPages)
	return nil
}

func (h *s3Helper) mustListVersions(bucket string, mutate ...func(*s3.ListObjectVersionsInput)) *s3.ListObjectVersionsOutput {
	h.t.Helper()
	in := &s3.ListObjectVersionsInput{Bucket: aws.String(bucket)}
	for _, fn := range mutate {
		fn(in)
	}
	out, err := h.client.ListObjectVersions(h.ctx, in)
	if err != nil {
		h.t.Fatalf("ListObjectVersions(%s): %v", bucket, err)
	}
	return out
}

func (h *s3Helper) assertNotFound(bucket, key string) {
	h.t.Helper()
	_, err := h.client.HeadObject(h.ctx, &s3.HeadObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	assertS3Error(h.t, err, http.StatusNotFound, "")
}

type checksumFields struct {
	CRC32, CRC32C, SHA1, SHA256, CRC64NVME *string
	Type                                   types.ChecksumType
}

func checksumsFromPut(out *s3.PutObjectOutput) checksumFields {
	return checksumFields{out.ChecksumCRC32, out.ChecksumCRC32C, out.ChecksumSHA1, out.ChecksumSHA256, out.ChecksumCRC64NVME, out.ChecksumType}
}

func checksumsFromHead(out *s3.HeadObjectOutput) checksumFields {
	return checksumFields{out.ChecksumCRC32, out.ChecksumCRC32C, out.ChecksumSHA1, out.ChecksumSHA256, out.ChecksumCRC64NVME, out.ChecksumType}
}

func checksumsFromGet(out *s3.GetObjectOutput) checksumFields {
	return checksumFields{out.ChecksumCRC32, out.ChecksumCRC32C, out.ChecksumSHA1, out.ChecksumSHA256, out.ChecksumCRC64NVME, out.ChecksumType}
}

func checksumsFromUploadPart(out *s3.UploadPartOutput) checksumFields {
	return checksumFields{out.ChecksumCRC32, out.ChecksumCRC32C, out.ChecksumSHA1, out.ChecksumSHA256, out.ChecksumCRC64NVME, ""}
}

func checksumsFromComplete(out *s3.CompleteMultipartUploadOutput) checksumFields {
	return checksumFields{out.ChecksumCRC32, out.ChecksumCRC32C, out.ChecksumSHA1, out.ChecksumSHA256, out.ChecksumCRC64NVME, out.ChecksumType}
}

func checksumsFromCopy(out *s3.CopyObjectOutput) checksumFields {
	if out.CopyObjectResult == nil {
		return checksumFields{}
	}
	r := out.CopyObjectResult
	return checksumFields{r.ChecksumCRC32, r.ChecksumCRC32C, r.ChecksumSHA1, r.ChecksumSHA256, r.ChecksumCRC64NVME, r.ChecksumType}
}

func (c checksumFields) value(alg storage.ChecksumAlgorithm) string {
	switch alg {
	case storage.ChecksumCRC32:
		return aws.ToString(c.CRC32)
	case storage.ChecksumCRC32C:
		return aws.ToString(c.CRC32C)
	case storage.ChecksumSHA1:
		return aws.ToString(c.SHA1)
	case storage.ChecksumSHA256:
		return aws.ToString(c.SHA256)
	case storage.ChecksumCRC64NVME:
		return aws.ToString(c.CRC64NVME)
	case storage.ChecksumNone:
		return ""
	default:
		return ""
	}
}

func (c checksumFields) assertNone(t *testing.T, label string) {
	t.Helper()
	if c.CRC32 != nil || c.CRC32C != nil || c.SHA1 != nil || c.SHA256 != nil || c.CRC64NVME != nil || c.Type != "" {
		t.Fatalf("%s unexpectedly returned checksums: %+v", label, c)
	}
}

func setCompletedPartChecksum(cp *types.CompletedPart, alg storage.ChecksumAlgorithm, val string) {
	if val == "" {
		return
	}
	switch alg {
	case storage.ChecksumCRC32:
		cp.ChecksumCRC32 = aws.String(val)
	case storage.ChecksumCRC32C:
		cp.ChecksumCRC32C = aws.String(val)
	case storage.ChecksumSHA1:
		cp.ChecksumSHA1 = aws.String(val)
	case storage.ChecksumSHA256:
		cp.ChecksumSHA256 = aws.String(val)
	case storage.ChecksumCRC64NVME:
		cp.ChecksumCRC64NVME = aws.String(val)
	case storage.ChecksumNone:
	}
}

func forEachBackend(t *testing.T, kinds []storage.StorageType, fn func(t *testing.T, kind storage.StorageType)) {
	t.Helper()
	for _, kind := range kinds {
		t.Run(string(kind), func(t *testing.T) {
			fn(t, kind)
		})
	}
}

func assertRawS3Error(t *testing.T, resp rawHTTPResp, body []byte, wantStatus int, wantCode string) {
	t.Helper()
	if resp.StatusCode != wantStatus {
		t.Fatalf("HTTP status = %d, want %d (body=%s)", resp.StatusCode, wantStatus, string(body))
	}
	if wantCode != "" && !strings.Contains(string(body), "<Code>"+wantCode+"</Code>") {
		t.Fatalf("expected S3 error code %q, got body=%s", wantCode, string(body))
	}
}
