package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
)

const (
	emptyPayloadSHA256   = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	s3DefaultConcurrency = 4
	s3MaxConcurrency     = 64
)

// s3MultipartChunkSize is the streaming chunk size for stdin `-` uploads (5 MiB S3 minimum part size).
// Declared as a var so unit tests can exercise multi-part boundaries cleanly.
var s3MultipartChunkSize = 5 * 1024 * 1024

// s3MultipartUploadThreshold is the local file size above which seekable local uploads
// use concurrent multipart upload (default 64 MiB). Overridable in unit tests.
var s3MultipartUploadThreshold int64 = 64 * 1024 * 1024

// s3MultipartUploadPartSize is the target part size for concurrent local multipart uploads
// (default 16 MiB). Overridable in unit tests.
var s3MultipartUploadPartSize int64 = 16 * 1024 * 1024

var completeS3MetadataDirectives = completeEnum("COPY", "REPLACE")

type httpClientCloser struct {
	client *http.Client
}

func (c *httpClientCloser) Close() {
	if c != nil && c.client != nil {
		c.client.CloseIdleConnections()
	}
}

type s3TransferFlags struct {
	recursive             bool
	versionID             string
	tags                  []string
	checksumAlg           string
	lockMode              string
	lockRetainUntil       string
	lockLegalHold         string
	sseAlg                string
	sseCKey               string
	sseCKeyFile           string
	sseCCopySourceKey     string
	sseCCopySourceKeyFile string
	websiteRedirect       string
	contentType           string
	cacheControl          string
	contentDisposition    string
	contentEncoding       string
	contentLanguage       string
	expires               string
	metadata              []string
	metadataDirective     string
	noGuessMimeType       bool
	concurrency           int
	dryRun                bool
	includes              []string
	excludes              []string
	byteRange             string
	partNumber            int32
	ifMatch               string
	ifNoneMatch           string
	verifyChecksum        bool
}

func (f *s3TransferFlags) bindUploadAndCopyFlags(cmd *cobra.Command) {
	fs := cmd.Flags()
	fs.StringSliceVar(&f.tags, "tags", nil, "Attach S3 object tags on upload or copy (k1=v1[,k2=v2], repeatable)")
	fs.StringVar(&f.checksumAlg, "checksum-algorithm", "", "Compute and persist an S3 checksum on upload or copy (CRC32, CRC32C, SHA1, SHA256, CRC64NVME)")
	fs.StringVar(&f.lockMode, "lock-mode", "", "Object Lock retention mode on upload or copy: GOVERNANCE or COMPLIANCE")
	fs.StringVar(&f.lockRetainUntil, "lock-retain-until", "", "Object Lock retention expiration timestamp in RFC3339 format (UTC)")
	fs.StringVar(&f.lockLegalHold, "lock-legal-hold", "", "Object Lock legal hold status on upload or copy: ON or OFF")
	fs.StringVar(&f.sseAlg, "sse", "", "Server-side encryption algorithm on upload or copy (AES256)")
	fs.StringVar(&f.sseCKey, "sse-c-key", "", "Base64-encoded 32-byte AES-256 customer key for SSE-C (prefer --sse-c-key-file to avoid process-list exposure)")
	fs.StringVar(&f.sseCKeyFile, "sse-c-key-file", "", "Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for SSE-C")
	fs.StringVar(&f.sseCCopySourceKey, "sse-c-copy-source-key", "", "Base64-encoded 32-byte AES-256 customer key for decrypting an SSE-C copy source (prefer --sse-c-copy-source-key-file)")
	fs.StringVar(&f.sseCCopySourceKeyFile, "sse-c-copy-source-key-file", "", "Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for decrypting an SSE-C copy source")
	fs.StringVar(&f.websiteRedirect, "website-redirect", "", "Set x-amz-website-redirect-location on upload or copy (must start with /, http://, or https://)")
	fs.StringVar(&f.contentType, "content-type", "", "Set Content-Type header on upload or copy (disables extension MIME auto-detection)")
	fs.StringVar(&f.cacheControl, "cache-control", "", "Set Cache-Control header on upload or copy")
	fs.StringVar(&f.contentDisposition, "content-disposition", "", "Set Content-Disposition header on upload or copy")
	fs.StringVar(&f.contentEncoding, "content-encoding", "", "Set Content-Encoding header on upload or copy")
	fs.StringVar(&f.contentLanguage, "content-language", "", "Set Content-Language header on upload or copy")
	fs.StringVar(&f.expires, "expires", "", "Set Expires header on upload or copy (RFC3339 or HTTP-date)")
	fs.StringArrayVar(&f.metadata, "metadata", nil, "Set user metadata on upload or copy (k=v, repeatable)")
	fs.StringVar(&f.metadataDirective, "metadata-directive", "", "Metadata behavior on S3-to-S3 copy: COPY or REPLACE")
	fs.BoolVar(&f.noGuessMimeType, "no-guess-mime-type", false, "Disable extension-based Content-Type auto-detection on local uploads")

	_ = cmd.RegisterFlagCompletionFunc("checksum-algorithm", completeEnum("CRC32", "CRC32C", "SHA1", "SHA256", "CRC64NVME"))
	_ = cmd.RegisterFlagCompletionFunc("lock-mode", completeObjectLockModes)
	_ = cmd.RegisterFlagCompletionFunc("lock-legal-hold", completeLegalHoldStatuses)
	_ = cmd.RegisterFlagCompletionFunc("sse", completeS3SSEAlgorithms)
	_ = cmd.RegisterFlagCompletionFunc("metadata-directive", completeS3MetadataDirectives)
	_ = cmd.MarkFlagFilename("sse-c-key-file")
	_ = cmd.MarkFlagFilename("sse-c-copy-source-key-file")
	registerNoFileFlagCompletions(
		cmd,
		"tags", "lock-retain-until", "sse-c-key", "sse-c-copy-source-key", "website-redirect",
		"content-type", "cache-control", "content-disposition", "content-encoding", "content-language",
		"expires", "metadata",
	)
}

func (f *s3TransferFlags) bindTransferCommonFlags(cmd *cobra.Command, rt *s3Runtime, move bool) {
	fs := cmd.Flags()
	recDesc := "Recursively copy directories or S3 prefixes"
	if move {
		recDesc = "Recursively move directories or S3 prefixes"
	}
	fs.BoolVarP(&f.recursive, "recursive", "r", false, recDesc)
	fs.StringVar(&f.versionID, "version-id", "", "Download or copy a specific S3 object version ID")
	fs.IntVar(&f.concurrency, "concurrency", s3DefaultConcurrency, "Maximum concurrent part uploads or recursive transfers (1-64)")
	fs.BoolVar(&f.dryRun, "dry-run", false, "Preview transfers without modifying source or destination")
	fs.StringArrayVar(&f.includes, "include", nil, "Only include relative paths matching glob pattern on recursive transfers (repeatable)")
	fs.StringArrayVar(&f.excludes, "exclude", nil, "Exclude relative paths matching glob pattern on recursive transfers (repeatable)")
	fs.StringVar(&f.ifMatch, "if-match", "", "Require matching ETag precondition on download, upload, or copy")
	fs.StringVar(&f.ifNoneMatch, "if-none-match", "", "Require non-matching ETag precondition (or '*') on download, upload, or copy")

	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	registerNoFileFlagCompletions(cmd, "concurrency", "include", "exclude", "if-match", "if-none-match")
}

func (f *s3TransferFlags) bindDownloadFlags(cmd *cobra.Command) {
	fs := cmd.Flags()
	fs.StringVar(&f.byteRange, "range", "", "Download a byte range (e.g. bytes=0-1023, bytes=100-, bytes=-512)")
	fs.Int32Var(&f.partNumber, "part-number", 0, "Download a specific 1-based part of a multipart object (1-10000)")
	fs.BoolVar(&f.verifyChecksum, "verify-checksum", false, "Request and verify stored S3 object checksums on download")
	registerNoFileFlagCompletions(cmd, "range", "part-number")
}

func (f *s3TransferFlags) toOptions(cmd *cobra.Command, move, isSync bool) s3TransferOptions {
	fs := cmd.Flags()
	return s3TransferOptions{
		recursive:                f.recursive,
		move:                     move,
		isSync:                   isSync,
		versionID:                strings.TrimSpace(f.versionID),
		tags:                     f.tags,
		hasTags:                  fs.Changed("tags"),
		checksumAlg:              f.checksumAlg,
		hasChecksumAlg:           fs.Changed("checksum-algorithm"),
		lockMode:                 f.lockMode,
		hasLockMode:              fs.Changed("lock-mode"),
		lockRetainUntil:          f.lockRetainUntil,
		hasLockRetainUntil:       fs.Changed("lock-retain-until"),
		lockLegalHold:            f.lockLegalHold,
		hasLockLegalHold:         fs.Changed("lock-legal-hold"),
		sseAlg:                   f.sseAlg,
		hasSSE:                   fs.Changed("sse"),
		sseCKey:                  f.sseCKey,
		hasSSECKey:               fs.Changed("sse-c-key"),
		sseCKeyFile:              f.sseCKeyFile,
		hasSSECKeyFile:           fs.Changed("sse-c-key-file"),
		sseCCopySourceKey:        f.sseCCopySourceKey,
		hasSSECCopySourceKey:     fs.Changed("sse-c-copy-source-key"),
		sseCCopySourceKeyFile:    f.sseCCopySourceKeyFile,
		hasSSECCopySourceKeyFile: fs.Changed("sse-c-copy-source-key-file"),
		websiteRedirect:          f.websiteRedirect,
		hasWebsiteRedirect:       fs.Changed("website-redirect"),
		contentType:              f.contentType,
		hasContentType:           fs.Changed("content-type"),
		cacheControl:             f.cacheControl,
		hasCacheControl:          fs.Changed("cache-control"),
		contentDisposition:       f.contentDisposition,
		hasContentDisposition:    fs.Changed("content-disposition"),
		contentEncoding:          f.contentEncoding,
		hasContentEncoding:       fs.Changed("content-encoding"),
		contentLanguage:          f.contentLanguage,
		hasContentLanguage:       fs.Changed("content-language"),
		expires:                  f.expires,
		hasExpires:               fs.Changed("expires"),
		metadata:                 f.metadata,
		hasMetadata:              fs.Changed("metadata"),
		metadataDirective:        f.metadataDirective,
		hasMetadataDirective:     fs.Changed("metadata-directive"),
		noGuessMimeType:          f.noGuessMimeType,
		concurrency:              f.concurrency,
		hasConcurrency:           fs.Changed("concurrency"),
		dryRun:                   f.dryRun,
		includes:                 f.includes,
		excludes:                 f.excludes,
		byteRange:                f.byteRange,
		hasRange:                 fs.Changed("range"),
		partNumber:               f.partNumber,
		hasPartNumber:            fs.Changed("part-number"),
		ifMatch:                  f.ifMatch,
		hasIfMatch:               fs.Changed("if-match"),
		ifNoneMatch:              f.ifNoneMatch,
		hasIfNoneMatch:           fs.Changed("if-none-match"),
		verifyChecksum:           f.verifyChecksum,
	}
}

type s3TransferOptions struct {
	recursive                bool
	move                     bool
	isSync                   bool
	versionID                string
	tags                     []string
	hasTags                  bool
	checksumAlg              string
	hasChecksumAlg           bool
	lockMode                 string
	hasLockMode              bool
	lockRetainUntil          string
	hasLockRetainUntil       bool
	lockLegalHold            string
	hasLockLegalHold         bool
	sseAlg                   string
	hasSSE                   bool
	sseCKey                  string
	hasSSECKey               bool
	sseCKeyFile              string
	hasSSECKeyFile           bool
	sseCCopySourceKey        string
	hasSSECCopySourceKey     bool
	sseCCopySourceKeyFile    string
	hasSSECCopySourceKeyFile bool
	websiteRedirect          string
	hasWebsiteRedirect       bool
	contentType              string
	hasContentType           bool
	cacheControl             string
	hasCacheControl          bool
	contentDisposition       string
	hasContentDisposition    bool
	contentEncoding          string
	hasContentEncoding       bool
	contentLanguage          string
	hasContentLanguage       bool
	expires                  string
	hasExpires               bool
	metadata                 []string
	hasMetadata              bool
	metadataDirective        string
	hasMetadataDirective     bool
	noGuessMimeType          bool
	concurrency              int
	hasConcurrency           bool
	dryRun                   bool
	includes                 []string
	excludes                 []string
	byteRange                string
	hasRange                 bool
	partNumber               int32
	hasPartNumber            bool
	ifMatch                  string
	hasIfMatch               bool
	ifNoneMatch              string
	hasIfNoneMatch           bool
	verifyChecksum           bool
}

func newS3CpCmd(rt *s3Runtime) *cobra.Command {
	var flags s3TransferFlags

	cmd := &cobra.Command{
		Use:   "cp <src> <dst>",
		Short: "Copy files or streams between local storage and S3",
		Long: "Copy local files, directories (--recursive), stdin/stdout streams ('-'), or S3\n" +
			"objects between local paths and s3:// URIs, with HTTP headers, user metadata,\n" +
			"MIME auto-detection, tags, checksums, Object Lock, SSE-S3/SSE-C, range/part\n" +
			"downloads, conditional preconditions, glob filters, and concurrent multipart uploads.",
		Example: "  snowy s3 cp ./guide.pdf s3://docs/guide.pdf\n" +
			"  snowy s3 cp s3://docs/guide.pdf ./guide.pdf --verify-checksum\n" +
			"  snowy s3 cp - s3://logs/stdin.txt < ./data.txt\n" +
			"  snowy s3 cp ./site/ s3://docs/ -r --cache-control \"max-age=3600\" --metadata env=prod\n" +
			"  snowy s3 cp --checksum-algorithm CRC32C --sse AES256 ./a.bin s3://vault/a.bin -o json",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: rt.completeS3OrLocal(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runS3Transfer(cmd, rt, args[0], args[1], flags.toOptions(cmd, false, false))
		},
	}
	flags.bindTransferCommonFlags(cmd, rt, false)
	flags.bindUploadAndCopyFlags(cmd)
	flags.bindDownloadFlags(cmd)
	return cmd
}

func newS3MvCmd(rt *s3Runtime) *cobra.Command {
	var flags s3TransferFlags

	cmd := &cobra.Command{
		Use:   "mv <src> <dst>",
		Short: "Move files between local storage and S3",
		Long: "Move files or prefixes (--recursive) between local paths and s3:// URIs.\n" +
			"Within a single unversioned bucket without destination modifiers, uses atomic\n" +
			"RenameObject and automatically falls back to CopyObject + DeleteObject on\n" +
			"versioned buckets or when destination metadata, SSE, lock, or tag flags are passed.",
		Example: "  snowy s3 mv s3://docs/draft.md s3://docs/published.md\n" +
			"  snowy s3 mv ./staging/ s3://uploads/staging/ --recursive -o json\n" +
			"  snowy s3 mv s3://docs/a.bin s3://vault/a.bin --sse AES256 --metadata tier=archive",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: rt.completeS3OrLocal(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runS3Transfer(cmd, rt, args[0], args[1], flags.toOptions(cmd, true, false))
		},
	}
	flags.bindTransferCommonFlags(cmd, rt, true)
	flags.bindUploadAndCopyFlags(cmd)
	return cmd
}

type s3TransferRecord struct {
	Action      string `json:"action" yaml:"action"`
	Source      string `json:"source" yaml:"source"`
	Destination string `json:"destination" yaml:"destination"`
	Bytes       int64  `json:"bytes,omitempty" yaml:"bytes,omitempty"`
	ETag        string `json:"etag,omitempty" yaml:"etag,omitempty"`
	VersionID   string `json:"version_id,omitempty" yaml:"version_id,omitempty"`
	DryRun      bool   `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
	hasSize     bool
}

type parsedTransferMetadata struct {
	contentType        string
	cacheControl       string
	contentDisposition string
	contentEncoding    string
	contentLanguage    string
	expires            *time.Time
	metadata           map[string]string
	metadataDirective  types.MetadataDirective
	hasAnyModifier     bool
}

type s3TransferContext struct {
	ctx                context.Context
	cfg                S3ClientConfig
	client             *s3.Client
	httpCli            *http.Client
	in                 io.Reader
	out                io.Writer
	deleteSrc          bool
	dryRun             bool
	concurrency        int
	versionID          string
	tagging            string
	hasTags            bool
	checksumAlgorithm  types.ChecksumAlgorithm
	lockMode           types.ObjectLockMode
	lockRetainUntil    *time.Time
	lockLegalHold      types.ObjectLockLegalHoldStatus
	sseAlgorithm       types.ServerSideEncryption
	sseCustomerKey     *cliSSECustomerKey
	sseCopySourceKey   *cliSSECustomerKey
	websiteRedirect    string
	meta               parsedTransferMetadata
	noGuessMimeType    bool
	byteRange          string
	partNumber         int32
	ifMatch            string
	ifNoneMatch        string
	verifyChecksum     bool
	filter             *s3PathFilter
	ioSem              chan struct{}
	requirePutChecksum atomic.Bool
	renameUnsupported  atomic.Bool
	recursive          bool
	prog               *ttyProgress
	mu                 sync.Mutex
	batchFiles         int
	batchBytes         int64
	records            []s3TransferRecord
}

func (tc *s3TransferContext) transferVerb() string {
	if tc.deleteSrc {
		return "Moving"
	}
	return "Copying"
}

func (tc *s3TransferContext) reportByteProgress(action, label string, done, total int64) {
	if !tc.prog.Enabled() {
		return
	}
	if tc.recursive {
		tc.mu.Lock()
		files := tc.batchFiles + 1
		bytesDone := tc.batchBytes + done
		tc.mu.Unlock()
		if total > 0 {
			tc.prog.Updatef("%s %d files (%s): %s (%s / %s)",
				action, files, FormatIECBytes(bytesDone), label, FormatIECBytes(done), FormatIECBytes(total))
			return
		}
		tc.prog.Updatef("%s %d files (%s): %s", action, files, FormatIECBytes(bytesDone), label)
		return
	}
	if total > 0 {
		tc.prog.Updatef("%s %s (%s / %s)...", action, label, FormatIECBytes(done), FormatIECBytes(total))
		return
	}
	tc.prog.Updatef("%s %s (%s)...", action, label, FormatIECBytes(done))
}

func (tc *s3TransferContext) recordTransfer(src, dst string, size int64, hasSize bool, etag, versionID string) {
	action := "cp"
	if tc.deleteSrc {
		action = "mv"
	}
	tc.mu.Lock()
	tc.batchFiles++
	if hasSize && size > 0 {
		tc.batchBytes += size
	}
	files := tc.batchFiles
	totalBytes := tc.batchBytes
	tc.records = append(tc.records, s3TransferRecord{
		Action:      action,
		Source:      src,
		Destination: dst,
		Bytes:       size,
		ETag:        strings.Trim(etag, "\""),
		VersionID:   versionID,
		DryRun:      tc.dryRun,
		hasSize:     hasSize,
	})
	tc.mu.Unlock()

	if tc.recursive && tc.prog.Enabled() {
		tc.prog.Updatef("%s %d files (%s): %s", tc.transferVerb(), files, FormatIECBytes(totalBytes), dst)
	}
}

func (tc *s3TransferContext) acquireIO(ctx context.Context) error {
	if tc.ioSem == nil {
		return nil
	}
	select {
	case tc.ioSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (tc *s3TransferContext) releaseIO() {
	if tc.ioSem == nil {
		return
	}
	<-tc.ioSem
}

func (tc *s3TransferContext) effectiveUploadChecksumAlgorithm() types.ChecksumAlgorithm {
	if tc.checksumAlgorithm != "" {
		return tc.checksumAlgorithm
	}
	if tc.hasObjectLock() || tc.requirePutChecksum.Load() {
		return types.ChecksumAlgorithmCrc32
	}
	return ""
}

func (tc *s3TransferContext) hasObjectLock() bool {
	return tc.lockMode != "" || tc.lockRetainUntil != nil || tc.lockLegalHold != ""
}

func (tc *s3TransferContext) hasDestModifiers() bool {
	return tc.hasTags ||
		tc.checksumAlgorithm != "" ||
		tc.hasObjectLock() ||
		tc.sseAlgorithm != "" ||
		tc.sseCustomerKey != nil ||
		tc.sseCopySourceKey != nil ||
		tc.websiteRedirect != "" ||
		tc.meta.hasAnyModifier ||
		tc.meta.metadataDirective != "" ||
		tc.versionID != "" ||
		tc.ifMatch != "" ||
		tc.ifNoneMatch != ""
}

func (tc *s3TransferContext) resolveUploadContentType(localPath string) string {
	if tc.meta.contentType != "" {
		return tc.meta.contentType
	}
	if localPath == "" || tc.noGuessMimeType {
		return ""
	}
	return detectLocalContentType(localPath)
}

func detectLocalContentType(localPath string) string {
	if ext := filepath.Ext(localPath); ext != "" {
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
	}
	return "application/octet-stream"
}

func (tc *s3TransferContext) applyPutObjectOptions(input *s3.PutObjectInput, contentType string) {
	if contentType != "" {
		input.ContentType = aws.String(contentType)
	}
	if tc.meta.cacheControl != "" {
		input.CacheControl = aws.String(tc.meta.cacheControl)
	}
	if tc.meta.contentDisposition != "" {
		input.ContentDisposition = aws.String(tc.meta.contentDisposition)
	}
	if tc.meta.contentEncoding != "" {
		input.ContentEncoding = aws.String(tc.meta.contentEncoding)
	}
	if tc.meta.contentLanguage != "" {
		input.ContentLanguage = aws.String(tc.meta.contentLanguage)
	}
	if tc.meta.expires != nil {
		input.Expires = aws.Time(*tc.meta.expires)
	}
	if len(tc.meta.metadata) > 0 {
		input.Metadata = tc.meta.metadata
	}
	if tc.ifMatch != "" {
		input.IfMatch = aws.String(tc.ifMatch)
	}
	if tc.ifNoneMatch != "" {
		input.IfNoneMatch = aws.String(tc.ifNoneMatch)
	}
	tc.applyPutObjectSecurityAndLockOptions(input)
}

func (tc *s3TransferContext) applyPutObjectSecurityAndLockOptions(input *s3.PutObjectInput) {
	if tc.hasTags {
		input.Tagging = aws.String(tc.tagging)
	}
	if tc.lockMode != "" {
		input.ObjectLockMode = tc.lockMode
	}
	if tc.lockRetainUntil != nil {
		input.ObjectLockRetainUntilDate = aws.Time(*tc.lockRetainUntil)
	}
	if tc.lockLegalHold != "" {
		input.ObjectLockLegalHoldStatus = tc.lockLegalHold
	}
	if tc.sseAlgorithm != "" {
		input.ServerSideEncryption = tc.sseAlgorithm
	}
	if tc.sseCustomerKey != nil {
		input.SSECustomerAlgorithm = aws.String(sse.AlgorithmAES256)
		input.SSECustomerKey = aws.String(tc.sseCustomerKey.Base64())
		input.SSECustomerKeyMD5 = aws.String(tc.sseCustomerKey.keyMD5)
	}
	if tc.websiteRedirect != "" {
		input.WebsiteRedirectLocation = aws.String(tc.websiteRedirect)
	}
	if alg := tc.effectiveUploadChecksumAlgorithm(); alg != "" {
		input.ChecksumAlgorithm = alg
	}
}

func (tc *s3TransferContext) buildCreateMultipartUploadInput(dst S3URI, contentType string, checksumAlg types.ChecksumAlgorithm) *s3.CreateMultipartUploadInput {
	input := &s3.CreateMultipartUploadInput{
		Bucket: aws.String(dst.Bucket),
		Key:    aws.String(dst.Key),
	}
	if contentType != "" {
		input.ContentType = aws.String(contentType)
	}
	if tc.meta.cacheControl != "" {
		input.CacheControl = aws.String(tc.meta.cacheControl)
	}
	if tc.meta.contentDisposition != "" {
		input.ContentDisposition = aws.String(tc.meta.contentDisposition)
	}
	if tc.meta.contentEncoding != "" {
		input.ContentEncoding = aws.String(tc.meta.contentEncoding)
	}
	if tc.meta.contentLanguage != "" {
		input.ContentLanguage = aws.String(tc.meta.contentLanguage)
	}
	if tc.meta.expires != nil {
		input.Expires = aws.Time(*tc.meta.expires)
	}
	if len(tc.meta.metadata) > 0 {
		input.Metadata = tc.meta.metadata
	}
	tc.applyCreateMultipartSecurityOptions(input, checksumAlg)
	return input
}

func (tc *s3TransferContext) applyCreateMultipartSecurityOptions(input *s3.CreateMultipartUploadInput, checksumAlg types.ChecksumAlgorithm) {
	if tc.hasTags {
		input.Tagging = aws.String(tc.tagging)
	}
	if tc.lockMode != "" {
		input.ObjectLockMode = tc.lockMode
	}
	if tc.lockRetainUntil != nil {
		input.ObjectLockRetainUntilDate = aws.Time(*tc.lockRetainUntil)
	}
	if tc.lockLegalHold != "" {
		input.ObjectLockLegalHoldStatus = tc.lockLegalHold
	}
	if tc.sseAlgorithm != "" {
		input.ServerSideEncryption = tc.sseAlgorithm
	}
	if tc.sseCustomerKey != nil {
		input.SSECustomerAlgorithm = aws.String(sse.AlgorithmAES256)
		input.SSECustomerKey = aws.String(tc.sseCustomerKey.Base64())
		input.SSECustomerKeyMD5 = aws.String(tc.sseCustomerKey.keyMD5)
	}
	if tc.websiteRedirect != "" {
		input.WebsiteRedirectLocation = aws.String(tc.websiteRedirect)
	}
	if checksumAlg != "" {
		input.ChecksumAlgorithm = checksumAlg
		if checksumAlg == types.ChecksumAlgorithmCrc64nvme {
			input.ChecksumType = types.ChecksumTypeFullObject
		}
	}
}

func (tc *s3TransferContext) applyGetObjectOptions(input *s3.GetObjectInput) {
	if tc.sseCustomerKey != nil {
		input.SSECustomerAlgorithm = aws.String(sse.AlgorithmAES256)
		input.SSECustomerKey = aws.String(tc.sseCustomerKey.Base64())
		input.SSECustomerKeyMD5 = aws.String(tc.sseCustomerKey.keyMD5)
	}
	if tc.byteRange != "" {
		input.Range = aws.String(tc.byteRange)
	}
	if tc.partNumber > 0 {
		input.PartNumber = aws.Int32(tc.partNumber)
	}
	if tc.ifMatch != "" {
		input.IfMatch = aws.String(tc.ifMatch)
	}
	if tc.ifNoneMatch != "" {
		input.IfNoneMatch = aws.String(tc.ifNoneMatch)
	}
	if tc.verifyChecksum {
		input.ChecksumMode = types.ChecksumModeEnabled
	}
}

func (tc *s3TransferContext) getObject(ctx context.Context, input *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
	if tc.verifyChecksum {
		return tc.client.GetObject(ctx, input, func(o *s3.Options) {
			o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenSupported
		})
	}
	return tc.client.GetObject(ctx, input)
}

func isMissingObjectLockChecksumError(err error) bool {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	if apiErr.ErrorCode() != "InvalidRequest" {
		return false
	}
	msg := apiErr.ErrorMessage()
	return strings.Contains(msg, "Content-MD5") || strings.Contains(msg, "x-amz-checksum-")
}

func parseS3ChecksumAlgorithm(raw string) (types.ChecksumAlgorithm, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRC32":
		return types.ChecksumAlgorithmCrc32, nil
	case "CRC32C":
		return types.ChecksumAlgorithmCrc32c, nil
	case "SHA1":
		return types.ChecksumAlgorithmSha1, nil
	case "SHA256":
		return types.ChecksumAlgorithmSha256, nil
	case "CRC64NVME":
		return types.ChecksumAlgorithmCrc64nvme, nil
	default:
		return "", usageErrorf("invalid --checksum-algorithm %q: expected CRC32, CRC32C, SHA1, SHA256, or CRC64NVME", raw)
	}
}

func parseS3MetadataDirective(raw string) (types.MetadataDirective, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "COPY":
		return types.MetadataDirectiveCopy, nil
	case "REPLACE":
		return types.MetadataDirectiveReplace, nil
	default:
		return "", usageErrorf("invalid --metadata-directive %q: expected COPY or REPLACE", raw)
	}
}

func parseS3Expires(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" || hasHTTPControlChar(s) {
		return time.Time{}, usageErrorf("invalid --expires %q: expected RFC3339 or HTTP-date", raw)
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, time.RFC1123Z} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	if t, err := http.ParseTime(s); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, usageErrorf("invalid --expires %q: expected RFC3339 or HTTP-date", raw)
}

func parseS3MetadataPairs(raw []string) (map[string]string, error) {
	out := make(map[string]string, len(raw))
	for _, entry := range raw {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, usageErrorf("invalid --metadata %q: expected key=value", entry)
		}
		normKey := strings.ToLower(strings.TrimSpace(k))
		normKey = strings.TrimPrefix(normKey, "x-amz-meta-")
		if normKey == "" || !isValidMetadataKey(normKey) {
			return nil, usageErrorf("invalid --metadata key %q: must be a valid non-empty HTTP header token", k)
		}
		if !utf8.ValidString(v) || hasHTTPControlChar(v) {
			return nil, usageErrorf("invalid --metadata value for %q: contains invalid control characters", normKey)
		}
		if _, dup := out[normKey]; dup {
			return nil, usageErrorf("duplicate --metadata key %q", normKey)
		}
		out[normKey] = v
	}
	normalized, err := storage.NormalizeAndValidateUserMetadata(out)
	if err != nil {
		return nil, usageErrorf("invalid --metadata: %v", err)
	}
	return normalized, nil
}

func hasHTTPControlChar(s string) bool {
	for i := range len(s) {
		c := s[i]
		if c < 0x20 && c != '\t' || c == 0x7f {
			return true
		}
	}
	return false
}

func isValidMetadataKey(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		isTokenPunct := strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !isAlphaNum && !isTokenPunct {
			return false
		}
	}
	return true
}

type parsedTransferLock struct {
	mode        types.ObjectLockMode
	retainUntil *time.Time
	legalHold   types.ObjectLockLegalHoldStatus
}

func validateS3TransferLockOptions(opts s3TransferOptions, dstIsS3 bool) (parsedTransferLock, error) {
	if !opts.hasLockMode && !opts.hasLockRetainUntil && !opts.hasLockLegalHold {
		return parsedTransferLock{}, nil
	}
	if !dstIsS3 {
		return parsedTransferLock{}, usageError("--lock-* flags require an s3:// destination URI")
	}
	if opts.hasLockMode != opts.hasLockRetainUntil {
		return parsedTransferLock{}, usageError("--lock-mode and --lock-retain-until must be specified together")
	}
	var out parsedTransferLock
	if opts.hasLockMode {
		mode, err := parseObjectLockMode("--lock-mode", opts.lockMode)
		if err != nil {
			return parsedTransferLock{}, err
		}
		retainUntil, err := parseObjectLockRetainUntil("--lock-retain-until", opts.lockRetainUntil)
		if err != nil {
			return parsedTransferLock{}, err
		}
		out.mode = mode
		out.retainUntil = &retainUntil
	}
	if opts.hasLockLegalHold {
		lh, err := parseObjectLockLegalHoldStatus("--lock-legal-hold", opts.lockLegalHold)
		if err != nil {
			return parsedTransferLock{}, err
		}
		out.legalHold = lh
	}
	return out, nil
}

func validateHeaderStringFlag(name, val string, changed, dstIsS3 bool) (string, error) {
	if !changed {
		return "", nil
	}
	if !dstIsS3 {
		return "", usageErrorf("%s requires an s3:// destination URI", name)
	}
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return "", usageErrorf("%s must not be empty", name)
	}
	if !utf8.ValidString(trimmed) || hasHTTPControlChar(trimmed) {
		return "", usageErrorf("invalid %s: contains invalid control characters", name)
	}
	return trimmed, nil
}

func validateS3TransferHTTPHeaders(opts s3TransferOptions, dstIsS3 bool) (parsedTransferMetadata, error) {
	var out parsedTransferMetadata
	headerChecks := []struct {
		flagName string
		val      string
		changed  bool
		dst      *string
	}{
		{"--content-type", opts.contentType, opts.hasContentType, &out.contentType},
		{"--cache-control", opts.cacheControl, opts.hasCacheControl, &out.cacheControl},
		{"--content-disposition", opts.contentDisposition, opts.hasContentDisposition, &out.contentDisposition},
		{"--content-encoding", opts.contentEncoding, opts.hasContentEncoding, &out.contentEncoding},
		{"--content-language", opts.contentLanguage, opts.hasContentLanguage, &out.contentLanguage},
	}
	for _, hc := range headerChecks {
		v, err := validateHeaderStringFlag(hc.flagName, hc.val, hc.changed, dstIsS3)
		if err != nil {
			return parsedTransferMetadata{}, err
		}
		*hc.dst = v
	}
	return out, nil
}

func validateS3TransferMetadataOptions(opts s3TransferOptions, srcIsS3, dstIsS3 bool) (parsedTransferMetadata, error) {
	out, err := validateS3TransferHTTPHeaders(opts, dstIsS3)
	if err != nil {
		return parsedTransferMetadata{}, err
	}
	if opts.hasExpires {
		if !dstIsS3 {
			return parsedTransferMetadata{}, usageError("--expires requires an s3:// destination URI")
		}
		t, err := parseS3Expires(opts.expires)
		if err != nil {
			return parsedTransferMetadata{}, err
		}
		out.expires = &t
	}
	if opts.hasMetadata {
		if !dstIsS3 {
			return parsedTransferMetadata{}, usageError("--metadata requires an s3:// destination URI")
		}
		m, err := parseS3MetadataPairs(opts.metadata)
		if err != nil {
			return parsedTransferMetadata{}, err
		}
		out.metadata = m
	}

	out.hasAnyModifier = opts.hasContentType || opts.hasCacheControl || opts.hasContentDisposition ||
		opts.hasContentEncoding || opts.hasContentLanguage || opts.hasExpires || opts.hasMetadata

	dir, err := resolveS3MetadataDirective(opts, srcIsS3, dstIsS3, out.hasAnyModifier)
	if err != nil {
		return parsedTransferMetadata{}, err
	}
	out.metadataDirective = dir
	return out, nil
}

func resolveS3MetadataDirective(opts s3TransferOptions, srcIsS3, dstIsS3, hasAnyModifier bool) (types.MetadataDirective, error) {
	if !opts.hasMetadataDirective {
		if srcIsS3 && dstIsS3 && hasAnyModifier {
			return types.MetadataDirectiveReplace, nil
		}
		return "", nil
	}
	if !srcIsS3 || !dstIsS3 {
		return "", usageError("--metadata-directive requires both source and destination to be s3:// URIs")
	}
	dir, err := parseS3MetadataDirective(opts.metadataDirective)
	if err != nil {
		return "", err
	}
	if dir == types.MetadataDirectiveCopy && hasAnyModifier {
		return "", usageError("--metadata-directive COPY cannot be combined with metadata or HTTP header flags; use REPLACE")
	}
	return dir, nil
}

func validateS3TransferDownloadAndCondOptions(opts s3TransferOptions, srcIsS3, dstIsS3 bool) (string, string, string, error) {
	isDownload := srcIsS3 && !dstIsS3
	var normRange string
	if opts.hasRange {
		if !isDownload {
			return "", "", "", usageError("--range requires an s3:// source and a local or stdout ('-') destination")
		}
		if opts.recursive {
			return "", "", "", usageError("--range cannot be combined with --recursive")
		}
		if opts.hasPartNumber {
			return "", "", "", usageError("--range and --part-number are mutually exclusive")
		}
		trimmed := strings.TrimSpace(opts.byteRange)
		if _, err := storage.ParseHTTPRange(trimmed); err != nil {
			return "", "", "", usageErrorf("invalid --range %q: expected bytes=start-end, bytes=start-, or bytes=-N", opts.byteRange)
		}
		normRange = trimmed
	}
	if opts.hasPartNumber {
		if !isDownload {
			return "", "", "", usageError("--part-number requires an s3:// source and a local or stdout ('-') destination")
		}
		if opts.recursive {
			return "", "", "", usageError("--part-number cannot be combined with --recursive")
		}
		if opts.partNumber < 1 || opts.partNumber > s3MaxPartNumber {
			return "", "", "", usageErrorf("invalid --part-number %d: must be between 1 and %d", opts.partNumber, s3MaxPartNumber)
		}
	}
	if opts.verifyChecksum && !isDownload {
		return "", "", "", usageError("--verify-checksum requires an s3:// source and a local or stdout ('-') destination")
	}
	ifMatch, ifNoneMatch, err := validateS3ConditionalFlags(opts)
	if err != nil {
		return "", "", "", err
	}
	return normRange, ifMatch, ifNoneMatch, nil
}

func validateS3ConditionalFlags(opts s3TransferOptions) (string, string, error) {
	if (opts.hasIfMatch || opts.hasIfNoneMatch) && opts.recursive {
		return "", "", usageError("--if-match and --if-none-match cannot be combined with --recursive")
	}
	var ifMatch, ifNoneMatch string
	if opts.hasIfMatch {
		ifMatch = strings.TrimSpace(opts.ifMatch)
		if ifMatch == "" || hasHTTPControlChar(ifMatch) {
			return "", "", usageError("invalid --if-match: must be a non-empty ETag value")
		}
	}
	if opts.hasIfNoneMatch {
		ifNoneMatch = strings.TrimSpace(opts.ifNoneMatch)
		if ifNoneMatch == "" || hasHTTPControlChar(ifNoneMatch) {
			return "", "", usageError("invalid --if-none-match: must be a non-empty ETag value or '*'")
		}
	}
	return ifMatch, ifNoneMatch, nil
}

func validateS3Concurrency(val int, changed bool) (int, error) {
	if !changed && val == 0 {
		return s3DefaultConcurrency, nil
	}
	if val < 1 || val > s3MaxConcurrency {
		return 0, usageErrorf("invalid --concurrency %d: must be between 1 and %d", val, s3MaxConcurrency)
	}
	return val, nil
}

type validatedTransferParams struct {
	srcIsS3       bool
	dstIsS3       bool
	taggingHeader string
	checksumAlg   types.ChecksumAlgorithm
	lockOpts      parsedTransferLock
	sseOpts       parsedTransferSSE
	metaOpts      parsedTransferMetadata
	concurrency   int
	filter        *s3PathFilter
	byteRange     string
	ifMatch       string
	ifNoneMatch   string
}

func validateS3TransferEndpoints(src, dst string, opts s3TransferOptions, format OutputFormat) (bool, bool, error) {
	srcIsS3 := IsS3URI(src)
	dstIsS3 := IsS3URI(dst)
	if !srcIsS3 && !dstIsS3 {
		return false, false, usageError("at least one of source or destination must be an s3:// URI")
	}
	if opts.isSync && (src == "-" || dst == "-") {
		return false, false, usageError("sync does not support stdin or stdout ('-')")
	}
	if opts.move && (src == "-" || dst == "-") {
		return false, false, usageError("mv does not support stdin or stdout ('-')")
	}
	if opts.recursive && (src == "-" || dst == "-") {
		return false, false, usageError("--recursive cannot be used with stdin or stdout ('-')")
	}
	if dst == "-" && format != OutputTable {
		return false, false, usageError("structured output (-o json/yaml) cannot be combined with stdout destination ('-')")
	}
	if opts.versionID != "" {
		if opts.recursive {
			return false, false, usageError("--version-id cannot be combined with --recursive")
		}
		if !srcIsS3 {
			return false, false, usageError("--version-id requires an s3:// source URI")
		}
	}
	if !opts.isSync && !opts.recursive && (len(opts.includes) > 0 || len(opts.excludes) > 0) {
		return false, false, usageError("--include and --exclude require --recursive")
	}
	return srcIsS3, dstIsS3, nil
}

func validateS3TransferParams(src, dst string, opts s3TransferOptions, format OutputFormat) (validatedTransferParams, error) {
	srcIsS3, dstIsS3, err := validateS3TransferEndpoints(src, dst, opts, format)
	if err != nil {
		return validatedTransferParams{}, err
	}

	params := validatedTransferParams{
		srcIsS3: srcIsS3,
		dstIsS3: dstIsS3,
	}
	if params.concurrency, err = validateS3Concurrency(opts.concurrency, opts.hasConcurrency); err != nil {
		return validatedTransferParams{}, err
	}
	if params.filter, err = newS3PathFilter(opts.includes, opts.excludes); err != nil {
		return validatedTransferParams{}, err
	}
	if err := validateS3TransferTagsAndChecksum(&params, opts, dstIsS3); err != nil {
		return validatedTransferParams{}, err
	}
	if params.lockOpts, err = validateS3TransferLockOptions(opts, dstIsS3); err != nil {
		return validatedTransferParams{}, err
	}
	if params.metaOpts, err = validateS3TransferMetadataOptions(opts, srcIsS3, dstIsS3); err != nil {
		return validatedTransferParams{}, err
	}
	if params.byteRange, params.ifMatch, params.ifNoneMatch, err = validateS3TransferDownloadAndCondOptions(opts, srcIsS3, dstIsS3); err != nil {
		return validatedTransferParams{}, err
	}
	if params.sseOpts, err = validateS3TransferSSEOptions(opts, srcIsS3, dstIsS3); err != nil {
		return validatedTransferParams{}, err
	}
	if err := validateS3TransferWebsiteRedirect(opts, dstIsS3); err != nil {
		params.sseOpts.Clear()
		return validatedTransferParams{}, err
	}
	return params, nil
}

func validateS3TransferTagsAndChecksum(params *validatedTransferParams, opts s3TransferOptions, dstIsS3 bool) error {
	if opts.hasTags {
		if !dstIsS3 {
			return usageError("--tags requires an s3:// destination URI")
		}
		parsedTags, err := parseTagPairs(opts.tags)
		if err != nil {
			return err
		}
		params.taggingHeader = encodeTaggingHeader(parsedTags)
	}
	if opts.hasChecksumAlg {
		if !dstIsS3 {
			return usageError("--checksum-algorithm requires an s3:// destination URI")
		}
		parsedAlg, err := parseS3ChecksumAlgorithm(opts.checksumAlg)
		if err != nil {
			return err
		}
		params.checksumAlg = parsedAlg
	}
	return nil
}

func validateS3TransferWebsiteRedirect(opts s3TransferOptions, dstIsS3 bool) error {
	if !opts.hasWebsiteRedirect {
		return nil
	}
	if !dstIsS3 {
		return usageError("--website-redirect requires an s3:// destination URI")
	}
	if opts.websiteRedirect == "" {
		return usageError("--website-redirect must not be empty")
	}
	if err := storage.ValidateWebsiteRedirectLocation(opts.websiteRedirect); err != nil {
		return usageErrorf("invalid --website-redirect: %v", err)
	}
	return nil
}

// s3PathFilter applies repeatable --include and --exclude glob patterns to
// POSIX slash-separated relative paths.
type s3PathFilter struct {
	includes []string
	excludes []string
}

func newS3PathFilter(includes, excludes []string) (*s3PathFilter, error) {
	inc := make([]string, 0, len(includes))
	for _, p := range includes {
		norm, err := validateGlobPattern("--include", p)
		if err != nil {
			return nil, err
		}
		inc = append(inc, norm)
	}
	exc := make([]string, 0, len(excludes))
	for _, p := range excludes {
		norm, err := validateGlobPattern("--exclude", p)
		if err != nil {
			return nil, err
		}
		exc = append(exc, norm)
	}
	if len(inc) == 0 && len(exc) == 0 {
		return nil, nil
	}
	return &s3PathFilter{includes: inc, excludes: exc}, nil
}

func validateGlobPattern(flagName, raw string) (string, error) {
	if raw == "" {
		return "", usageErrorf("invalid %s pattern: must not be empty", flagName)
	}
	norm := strings.ReplaceAll(raw, "\\", "/")
	for seg := range strings.SplitSeq(norm, "/") {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, ""); err != nil {
			return "", usageErrorf("invalid %s glob pattern %q: %v", flagName, raw, err)
		}
	}
	return norm, nil
}

func (f *s3PathFilter) Active() bool {
	return f != nil && (len(f.includes) > 0 || len(f.excludes) > 0)
}

func (f *s3PathFilter) Match(rel string) bool {
	if f == nil {
		return true
	}
	norm := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	if len(f.includes) > 0 {
		matched := false
		for _, p := range f.includes {
			if matchGlobPattern(p, norm) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
		for _, p := range f.excludes {
			// Treat bare "*" / "**" as the AWS-CLI catch-all prelude when paired with --include.
			if p == "*" || p == "**" {
				continue
			}
			if matchGlobPattern(p, norm) {
				return false
			}
		}
		return true
	}
	for _, p := range f.excludes {
		if matchGlobPattern(p, norm) {
			return false
		}
	}
	return true
}

func matchGlobPattern(pattern, rel string) bool {
	if pattern == "**" {
		return true
	}
	if !strings.Contains(pattern, "/") {
		if ok, _ := path.Match(pattern, path.Base(rel)); ok {
			return true
		}
		ok, _ := path.Match(pattern, rel)
		return ok
	}
	return matchGlobSegmentsDP(strings.Split(pattern, "/"), strings.Split(rel, "/"))
}

func matchGlobSegmentsDP(patSegs, pathSegs []string) bool {
	pLen, kLen := len(patSegs), len(pathSegs)
	prev := make([]bool, kLen+1)
	prev[0] = true
	for i := 1; i <= pLen; i++ {
		cur := make([]bool, kLen+1)
		pat := patSegs[i-1]
		if pat == "**" {
			cur[0] = prev[0]
			for j := 1; j <= kLen; j++ {
				cur[j] = prev[j] || cur[j-1]
			}
		} else {
			for j := 1; j <= kLen; j++ {
				if prev[j-1] {
					ok, _ := path.Match(pat, pathSegs[j-1])
					cur[j] = ok
				}
			}
		}
		prev = cur
	}
	return prev[kLen]
}

func runSequentialTasks(ctx context.Context, count int, fn func(context.Context, int) error) error {
	for i := range count {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fn(ctx, i); err != nil {
			return err
		}
	}
	return nil
}

func runConcurrentTasks(ctx context.Context, concurrency, count int, fn func(context.Context, int) error) error {
	if count <= 0 {
		return nil
	}
	if concurrency <= 1 || count == 1 {
		return runSequentialTasks(ctx, count, fn)
	}

	workers := min(concurrency, count)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan int, workers)
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	recordErr := func(err error) {
		errOnce.Do(func() {
			firstErr = err
			cancel()
		})
	}

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if runCtx.Err() != nil {
					return
				}
				if err := fn(runCtx, idx); err != nil {
					recordErr(err)
					return
				}
			}
		}()
	}

	enqueueTaskIndices(runCtx, jobs, count)
	close(jobs)
	wg.Wait()
	return firstErr
}

func enqueueTaskIndices(ctx context.Context, jobs chan<- int, count int) {
	for i := range count {
		select {
		case <-ctx.Done():
			return
		case jobs <- i:
		}
	}
}

func newS3TransferContext(
	cmd *cobra.Command,
	cfg S3ClientConfig,
	client *s3.Client,
	httpCli *http.Client,
	opts s3TransferOptions,
	params validatedTransferParams,
	prog *ttyProgress,
) *s3TransferContext {
	return &s3TransferContext{
		ctx:               cmd.Context(),
		cfg:               cfg,
		client:            client,
		httpCli:           httpCli,
		in:                cmd.InOrStdin(),
		out:               cmd.OutOrStdout(),
		deleteSrc:         opts.move,
		dryRun:            opts.dryRun,
		concurrency:       params.concurrency,
		recursive:         opts.recursive,
		prog:              prog,
		versionID:         opts.versionID,
		tagging:           params.taggingHeader,
		hasTags:           opts.hasTags,
		checksumAlgorithm: params.checksumAlg,
		lockMode:          params.lockOpts.mode,
		lockRetainUntil:   params.lockOpts.retainUntil,
		lockLegalHold:     params.lockOpts.legalHold,
		sseAlgorithm:      params.sseOpts.algorithm,
		sseCustomerKey:    params.sseOpts.customerKey,
		sseCopySourceKey:  params.sseOpts.copySourceKey,
		websiteRedirect:   opts.websiteRedirect,
		meta:              params.metaOpts,
		noGuessMimeType:   opts.noGuessMimeType,
		byteRange:         params.byteRange,
		partNumber:        opts.partNumber,
		ifMatch:           params.ifMatch,
		ifNoneMatch:       params.ifNoneMatch,
		verifyChecksum:    opts.verifyChecksum,
		filter:            params.filter,
		ioSem:             make(chan struct{}, max(1, params.concurrency)),
	}
}

func runS3Transfer(cmd *cobra.Command, rt *s3Runtime, src, dst string, opts s3TransferOptions) error {
	format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
	if err != nil {
		return err
	}
	if dst == "-" && format != OutputTable {
		return usageError("cannot combine stdout destination '-' with -o json or -o yaml")
	}
	params, err := validateS3TransferParams(src, dst, opts, format)
	if err != nil {
		return err
	}
	defer params.sseOpts.Clear()

	cfg, client, hc, err := rt.connectWithHTTP(cmd)
	if err != nil {
		return err
	}
	defer hc.Close()

	prog := newTTYProgress(cmd, format, isQuiet(cmd))
	defer prog.Done()

	tc := newS3TransferContext(cmd, cfg, client, hc.client, opts, params, prog)

	switch {
	case params.srcIsS3 && params.dstIsS3:
		err = tc.transferS3ToS3(src, dst, opts.recursive)
	case !params.srcIsS3 && params.dstIsS3:
		err = tc.transferLocalToS3(src, dst, opts.recursive)
	default:
		err = tc.transferS3ToLocal(src, dst, opts.recursive)
	}
	prog.Done()
	if err != nil {
		return err
	}
	if opts.recursive {
		sort.Slice(tc.records, func(i, j int) bool {
			if tc.records[i].Source != tc.records[j].Source {
				return tc.records[i].Source < tc.records[j].Source
			}
			return tc.records[i].Destination < tc.records[j].Destination
		})
	}
	return renderS3TransferOutput(cmd, format, dst, opts.recursive, tc.records)
}

func renderS3TransferOutput(cmd *cobra.Command, format OutputFormat, dst string, recursive bool, records []s3TransferRecord) error {
	if format != OutputTable {
		if !recursive && len(records) == 1 {
			return WriteStructured(cmd.OutOrStdout(), format, records[0])
		}
		if records == nil {
			records = []s3TransferRecord{}
		}
		return WriteStructured(cmd.OutOrStdout(), format, records)
	}
	if isQuiet(cmd) {
		return nil
	}
	out := cmd.OutOrStdout()
	if dst == "-" {
		out = cmd.ErrOrStderr()
	}
	for _, rec := range records {
		prefix, verb := transferRecordVerb(rec)
		if rec.hasSize {
			if _, err := fmt.Fprintf(out, "%s%s %s -> %s (%s)\n", prefix, verb, sanitizeDisplayText(rec.Source), sanitizeDisplayText(rec.Destination), FormatIECBytes(rec.Bytes)); err != nil {
				return err
			}
			continue
		}
		if _, err := fmt.Fprintf(out, "%s%s %s -> %s\n", prefix, verb, sanitizeDisplayText(rec.Source), sanitizeDisplayText(rec.Destination)); err != nil {
			return err
		}
	}
	return nil
}

func transferRecordVerb(rec s3TransferRecord) (string, string) {
	if rec.DryRun {
		if rec.Action == "mv" {
			return "(dry-run) ", "Would move"
		}
		return "(dry-run) ", "Would copy"
	}
	if rec.Action == "mv" {
		return "", "Moved"
	}
	return "", "Copied"
}

func (tc *s3TransferContext) transferLocalToS3(src, dst string, recursive bool) error {
	dstURI, err := ParseS3URI(dst)
	if err != nil {
		return err
	}

	if src == "-" {
		if dstURI.Key == "" || strings.HasSuffix(dstURI.Key, "/") {
			return usageErrorf("destination %q must specify a full object key when reading from stdin", dst)
		}
		if tc.dryRun {
			tc.recordTransfer("-", dstURI.String(), 0, false, "", "")
			return nil
		}
		return tc.uploadStdinStream(dstURI)
	}

	if recursive {
		return tc.transferLocalDirToS3(src, dstURI)
	}

	cleanSrc := filepath.Clean(src)
	info, err := os.Stat(cleanSrc)
	if err != nil {
		return fmt.Errorf("stat %s: %w", src, err)
	}
	if info.IsDir() {
		return usageErrorf("%s is a directory; pass --recursive to transfer directories", src)
	}

	targetURI := resolveDstKeyForFile(dstURI, filepath.Base(cleanSrc))
	if tc.dryRun {
		tc.recordTransfer(cleanSrc, targetURI.String(), info.Size(), true, "", "")
		return nil
	}
	if err := tc.uploadLocalFile(cleanSrc, targetURI); err != nil {
		return err
	}
	if tc.deleteSrc {
		if err := os.Remove(cleanSrc); err != nil {
			return fmt.Errorf("remove local source %s after upload: %w", cleanSrc, err)
		}
	}
	return nil
}

type localUploadItem struct {
	osRel       string
	displayPath string
	target      S3URI
	size        int64
}

func (tc *s3TransferContext) transferLocalDirToS3(srcDir string, dstURI S3URI) error {
	cleanRoot := filepath.Clean(srcDir)
	info, err := os.Stat(cleanRoot)
	if err != nil {
		return fmt.Errorf("stat %s: %w", srcDir, err)
	}
	if !info.IsDir() {
		return usageErrorf("%s is not a directory", srcDir)
	}

	srcRoot, err := os.OpenRoot(cleanRoot)
	if err != nil {
		return fmt.Errorf("open source directory %s: %w", srcDir, err)
	}
	defer func() { _ = srcRoot.Close() }()

	prefix := normalizeDirPrefix(dstURI.Key)
	items, err := tc.collectLocalDirUploadItems(srcRoot, cleanRoot, dstURI.Bucket, prefix)
	if err != nil {
		return err
	}
	if tc.dryRun {
		for _, item := range items {
			tc.recordTransfer(item.displayPath, item.target.String(), item.size, true, "", "")
		}
		return nil
	}

	return runConcurrentTasks(tc.ctx, tc.concurrency, len(items), func(ctx context.Context, idx int) error {
		item := items[idx]
		if err := tc.uploadLocalRootFileCtx(ctx, srcRoot, item.osRel, item.displayPath, item.target); err != nil {
			return err
		}
		if tc.deleteSrc {
			if err := srcRoot.Remove(item.osRel); err != nil {
				return fmt.Errorf("remove local source %s after upload: %w", item.displayPath, err)
			}
		}
		return nil
	})
}

func (tc *s3TransferContext) collectLocalDirUploadItems(srcRoot *os.Root, cleanRoot, bucket, prefix string) ([]localUploadItem, error) {
	items := make([]localUploadItem, 0)
	err := fs.WalkDir(srcRoot.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		if !tc.filter.Match(rel) {
			return nil
		}
		osRel := filepath.FromSlash(rel)
		var size int64
		if fi, statErr := d.Info(); statErr == nil {
			size = fi.Size()
		}
		items = append(items, localUploadItem{
			osRel:       osRel,
			displayPath: filepath.Join(cleanRoot, osRel),
			target:      S3URI{Bucket: bucket, Key: prefix + rel},
			size:        size,
		})
		return nil
	})
	return items, err
}

func (tc *s3TransferContext) uploadLocalRootFileCtx(ctx context.Context, root *os.Root, relPath, displayPath string, dst S3URI) error {
	f, err := root.Open(relPath)
	if err != nil {
		return fmt.Errorf("open %s: %w", displayPath, err)
	}
	defer func() { _ = f.Close() }()
	return tc.uploadOpenedFileCtx(ctx, f, displayPath, dst)
}

func (tc *s3TransferContext) uploadLocalFile(localPath string, dst S3URI) error {
	f, err := os.Open(filepath.Clean(localPath)) //nolint:gosec // G304: user-specified local source path
	if err != nil {
		return fmt.Errorf("open %s: %w", localPath, err)
	}
	defer func() { _ = f.Close() }()
	return tc.uploadOpenedFileCtx(tc.ctx, f, localPath, dst)
}

func (tc *s3TransferContext) uploadOpenedFileCtx(ctx context.Context, f *os.File, displayPath string, dst S3URI) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", displayPath, err)
	}
	size := info.Size()
	contentType := tc.resolveUploadContentType(displayPath)

	threshold := s3MultipartUploadThreshold
	if threshold <= 0 {
		threshold = 64 * 1024 * 1024
	}
	if size > threshold {
		return tc.uploadLocalMultipart(ctx, f, displayPath, dst, size, contentType)
	}

	var body io.ReadSeeker = f
	if tc.prog.Enabled() && size > 0 {
		body = &progressReadSeeker{
			rs: f,
			onProgress: func(cur int64) {
				tc.reportByteProgress("Uploading", dst.String(), cur, size)
			},
		}
	}

	if err := tc.acquireIO(ctx); err != nil {
		return err
	}
	defer tc.releaseIO()

	input := &s3.PutObjectInput{
		Bucket:        aws.String(dst.Bucket),
		Key:           aws.String(dst.Key),
		Body:          body,
		ContentLength: aws.Int64(size),
	}
	tc.applyPutObjectOptions(input, contentType)
	resp, err := tc.client.PutObject(ctx, input)
	if err != nil {
		if input.ChecksumAlgorithm == "" && isMissingObjectLockChecksumError(err) {
			if _, seekErr := body.Seek(0, io.SeekStart); seekErr == nil {
				tc.requirePutChecksum.Store(true)
				input.ChecksumAlgorithm = types.ChecksumAlgorithmCrc32
				retryResp, retryErr := tc.client.PutObject(ctx, input)
				if retryErr != nil {
					return formatS3ErrorValue(retryErr)
				}
				tc.recordTransfer(displayPath, dst.String(), size, true, aws.ToString(retryResp.ETag), aws.ToString(retryResp.VersionId))
				return nil
			}
		}
		return formatS3ErrorValue(err)
	}
	tc.recordTransfer(displayPath, dst.String(), size, true, aws.ToString(resp.ETag), aws.ToString(resp.VersionId))
	return nil
}

func (tc *s3TransferContext) abortMultipartUpload(dst S3URI, uploadID string) {
	abortCtx, cancel := context.WithTimeout(context.WithoutCancel(tc.ctx), 5*time.Second)
	defer cancel()
	_, _ = tc.client.AbortMultipartUpload(abortCtx, &s3.AbortMultipartUploadInput{
		Bucket:   aws.String(dst.Bucket),
		Key:      aws.String(dst.Key),
		UploadId: aws.String(uploadID),
	})
}

func computeMultipartPartSize(totalSize int64) int64 {
	partSize := s3MultipartUploadPartSize
	if partSize <= 0 {
		partSize = 16 * 1024 * 1024
	}
	minPartSize := (totalSize + s3MaxPartNumber - 1) / s3MaxPartNumber
	if partSize < minPartSize {
		partSize = minPartSize
	}
	return partSize
}

func (tc *s3TransferContext) uploadLocalMultipart(ctx context.Context, f *os.File, displayPath string, dst S3URI, size int64, contentType string) error {
	checksumAlg := tc.effectiveUploadChecksumAlgorithm()
	createInput := tc.buildCreateMultipartUploadInput(dst, contentType, checksumAlg)
	createResp, err := tc.client.CreateMultipartUpload(ctx, createInput)
	if err != nil {
		return formatS3ErrorValue(err)
	}
	uploadID := aws.ToString(createResp.UploadId)

	partSize := computeMultipartPartSize(size)
	numParts := int((size + partSize - 1) / partSize)
	completed := make([]types.CompletedPart, numParts)
	var uploadedBytes atomic.Int64

	partErr := runConcurrentTasks(ctx, tc.concurrency, numParts, func(partCtx context.Context, idx int) error {
		offset := int64(idx) * partSize
		partLen := min(partSize, size-offset)
		partNum := int32(idx + 1) //nolint:gosec // G115: bounded by s3MaxPartNumber (10000)
		cp, err := tc.uploadLocalMultipartPart(partCtx, f, dst, uploadID, partNum, offset, partLen, size, checksumAlg, &uploadedBytes)
		if err != nil {
			return err
		}
		completed[idx] = cp
		return nil
	})
	if partErr != nil {
		tc.abortMultipartUpload(dst, uploadID)
		return partErr
	}

	completeInput := &s3.CompleteMultipartUploadInput{
		Bucket:   aws.String(dst.Bucket),
		Key:      aws.String(dst.Key),
		UploadId: aws.String(uploadID),
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: completed,
		},
	}
	if checksumAlg != "" && createResp.ChecksumType != "" {
		completeInput.ChecksumType = createResp.ChecksumType
	}
	if tc.ifMatch != "" {
		completeInput.IfMatch = aws.String(tc.ifMatch)
	}
	if tc.ifNoneMatch != "" {
		completeInput.IfNoneMatch = aws.String(tc.ifNoneMatch)
	}
	completeResp, err := tc.client.CompleteMultipartUpload(ctx, completeInput)
	if err != nil {
		tc.abortMultipartUpload(dst, uploadID)
		return formatS3ErrorValue(err)
	}
	tc.recordTransfer(displayPath, dst.String(), size, true, aws.ToString(completeResp.ETag), aws.ToString(completeResp.VersionId))
	return nil
}

func (tc *s3TransferContext) uploadLocalMultipartPart(
	ctx context.Context,
	f *os.File,
	dst S3URI,
	uploadID string,
	partNum int32,
	offset, partLen, totalSize int64,
	checksumAlg types.ChecksumAlgorithm,
	uploadedBytes *atomic.Int64,
) (types.CompletedPart, error) {
	if err := tc.acquireIO(ctx); err != nil {
		return types.CompletedPart{}, err
	}
	defer tc.releaseIO()

	section := io.NewSectionReader(f, offset, partLen)
	var body io.ReadSeeker = section
	if tc.prog.Enabled() {
		var prev int64
		body = &progressReadSeeker{
			rs: section,
			onProgress: func(cur int64) {
				if delta := cur - prev; delta > 0 {
					prev = cur
					tc.reportByteProgress("Uploading", dst.String(), uploadedBytes.Add(delta), totalSize)
				}
			},
		}
	}

	partInput := &s3.UploadPartInput{
		Bucket:        aws.String(dst.Bucket),
		Key:           aws.String(dst.Key),
		UploadId:      aws.String(uploadID),
		PartNumber:    aws.Int32(partNum),
		Body:          body,
		ContentLength: aws.Int64(partLen),
	}
	if checksumAlg != "" {
		partInput.ChecksumAlgorithm = checksumAlg
	}
	if tc.sseCustomerKey != nil {
		partInput.SSECustomerAlgorithm = aws.String(sse.AlgorithmAES256)
		partInput.SSECustomerKey = aws.String(tc.sseCustomerKey.Base64())
		partInput.SSECustomerKeyMD5 = aws.String(tc.sseCustomerKey.keyMD5)
	}
	resp, err := tc.client.UploadPart(ctx, partInput)
	if err != nil {
		return types.CompletedPart{}, formatS3ErrorValue(err)
	}
	return types.CompletedPart{
		ETag:              resp.ETag,
		PartNumber:        aws.Int32(partNum),
		ChecksumCRC32:     resp.ChecksumCRC32,
		ChecksumCRC32C:    resp.ChecksumCRC32C,
		ChecksumSHA1:      resp.ChecksumSHA1,
		ChecksumSHA256:    resp.ChecksumSHA256,
		ChecksumCRC64NVME: resp.ChecksumCRC64NVME,
	}, nil
}

// uploadStdinStream streams tc.in to S3 using a single PutObject when total size <= s3MultipartChunkSize
// and a bounded-memory multipart upload when larger.
func (tc *s3TransferContext) uploadStdinStream(dst S3URI) error {
	chunkSize := s3MultipartChunkSize
	if chunkSize <= 0 {
		chunkSize = 5 * 1024 * 1024
	}
	buf := make([]byte, chunkSize)

	n, err := io.ReadFull(tc.in, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("read stdin: %w", err)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return tc.putBytes(dst, buf[:n])
	}

	// Exactly chunkSize bytes read; peek 1 byte to decide PutObject vs MultipartUpload.
	var extra [1]byte
	en, eerr := tc.in.Read(extra[:])
	if eerr != nil && !errors.Is(eerr, io.EOF) {
		return fmt.Errorf("read stdin: %w", eerr)
	}
	if en == 0 {
		return tc.putBytes(dst, buf[:n])
	}

	return tc.uploadMultipartFromFirstChunk(dst, buf[:n], extra[:en])
}

func (tc *s3TransferContext) putBytes(dst S3URI, data []byte) error {
	input := &s3.PutObjectInput{
		Bucket:        aws.String(dst.Bucket),
		Key:           aws.String(dst.Key),
		Body:          bytes.NewReader(data),
		ContentLength: aws.Int64(int64(len(data))),
	}
	tc.applyPutObjectOptions(input, tc.meta.contentType)
	resp, err := tc.client.PutObject(tc.ctx, input)
	if err != nil {
		if input.ChecksumAlgorithm == "" && isMissingObjectLockChecksumError(err) {
			tc.requirePutChecksum.Store(true)
			input.Body = bytes.NewReader(data)
			input.ChecksumAlgorithm = types.ChecksumAlgorithmCrc32
			retryResp, retryErr := tc.client.PutObject(tc.ctx, input)
			if retryErr != nil {
				return formatS3ErrorValue(retryErr)
			}
			tc.recordTransfer("-", dst.String(), int64(len(data)), true, aws.ToString(retryResp.ETag), aws.ToString(retryResp.VersionId))
			return nil
		}
		return formatS3ErrorValue(err)
	}
	tc.recordTransfer("-", dst.String(), int64(len(data)), true, aws.ToString(resp.ETag), aws.ToString(resp.VersionId))
	return nil
}

func (tc *s3TransferContext) uploadMultipartFromFirstChunk(dst S3URI, firstChunk, pending []byte) error {
	checksumAlg := tc.effectiveUploadChecksumAlgorithm()
	createInput := tc.buildCreateMultipartUploadInput(dst, tc.meta.contentType, checksumAlg)
	createResp, err := tc.client.CreateMultipartUpload(tc.ctx, createInput)
	if err != nil {
		return formatS3ErrorValue(err)
	}
	uploadID := aws.ToString(createResp.UploadId)

	totalBytes := int64(0)
	var completed []types.CompletedPart
	uploadPart := func(partNum int32, payload []byte) error {
		totalBytes += int64(len(payload))
		tc.prog.Updatef("Uploading %s (%s, part %d)...", dst.String(), FormatIECBytes(totalBytes), partNum)
		partInput := &s3.UploadPartInput{
			Bucket:        aws.String(dst.Bucket),
			Key:           aws.String(dst.Key),
			UploadId:      aws.String(uploadID),
			PartNumber:    aws.Int32(partNum),
			Body:          bytes.NewReader(payload),
			ContentLength: aws.Int64(int64(len(payload))),
		}
		if checksumAlg != "" {
			partInput.ChecksumAlgorithm = checksumAlg
		}
		if tc.sseCustomerKey != nil {
			partInput.SSECustomerAlgorithm = aws.String(sse.AlgorithmAES256)
			partInput.SSECustomerKey = aws.String(tc.sseCustomerKey.Base64())
			partInput.SSECustomerKeyMD5 = aws.String(tc.sseCustomerKey.keyMD5)
		}
		resp, err := tc.client.UploadPart(tc.ctx, partInput)
		if err != nil {
			return formatS3ErrorValue(err)
		}
		completed = append(completed, types.CompletedPart{
			ETag:              resp.ETag,
			PartNumber:        aws.Int32(partNum),
			ChecksumCRC32:     resp.ChecksumCRC32,
			ChecksumCRC32C:    resp.ChecksumCRC32C,
			ChecksumSHA1:      resp.ChecksumSHA1,
			ChecksumSHA256:    resp.ChecksumSHA256,
			ChecksumCRC64NVME: resp.ChecksumCRC64NVME,
		})
		return nil
	}

	if err := uploadPart(1, firstChunk); err != nil {
		tc.abortMultipartUpload(dst, uploadID)
		return err
	}

	buf := make([]byte, len(firstChunk))
	partNum := int32(2)
	offset := copy(buf, pending)

	for {
		n, rerr := io.ReadFull(tc.in, buf[offset:])
		total := offset + n
		offset = 0

		if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
			tc.abortMultipartUpload(dst, uploadID)
			return fmt.Errorf("read stdin: %w", rerr)
		}
		if total > 0 {
			if err := uploadPart(partNum, buf[:total]); err != nil {
				tc.abortMultipartUpload(dst, uploadID)
				return err
			}
			partNum++
		}
		if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
			break
		}
	}

	completeInput := &s3.CompleteMultipartUploadInput{
		Bucket:   aws.String(dst.Bucket),
		Key:      aws.String(dst.Key),
		UploadId: aws.String(uploadID),
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: completed,
		},
	}
	if checksumAlg != "" && createResp.ChecksumType != "" {
		completeInput.ChecksumType = createResp.ChecksumType
	}
	if tc.ifMatch != "" {
		completeInput.IfMatch = aws.String(tc.ifMatch)
	}
	if tc.ifNoneMatch != "" {
		completeInput.IfNoneMatch = aws.String(tc.ifNoneMatch)
	}
	completeResp, err := tc.client.CompleteMultipartUpload(tc.ctx, completeInput)
	if err != nil {
		tc.abortMultipartUpload(dst, uploadID)
		return formatS3ErrorValue(err)
	}
	tc.recordTransfer("-", dst.String(), totalBytes, true, aws.ToString(completeResp.ETag), aws.ToString(completeResp.VersionId))
	return nil
}

func (tc *s3TransferContext) transferS3ToLocal(src, dst string, recursive bool) error {
	if dst == "-" {
		srcURI, err := ParseS3ObjectURI(src)
		if err != nil {
			return err
		}
		if tc.dryRun {
			tc.recordTransfer(srcURI.String(), "-", 0, false, "", "")
			return nil
		}
		if err := tc.downloadToWriter(srcURI, tc.out); err != nil {
			return err
		}
		if tc.deleteSrc {
			return tc.deleteS3ObjectCtx(tc.ctx, srcURI)
		}
		return nil
	}

	if recursive {
		srcURI, err := ParseS3URI(src)
		if err != nil {
			return err
		}
		return tc.transferS3PrefixToLocalDir(srcURI, dst)
	}

	srcURI, err := ParseS3ObjectURI(src)
	if err != nil {
		return err
	}

	targetPath, err := resolveLocalTargetPath(dst, srcURI.Key)
	if err != nil {
		return err
	}
	if tc.dryRun {
		tc.recordTransfer(srcURI.String(), targetPath, 0, false, "", "")
		return nil
	}
	if err := tc.downloadToLocalFile(srcURI, targetPath); err != nil {
		return err
	}
	if tc.deleteSrc {
		return tc.deleteS3ObjectCtx(tc.ctx, srcURI)
	}
	return nil
}

type s3DownloadItem struct {
	uri         S3URI
	safeRel     string
	displayPath string
	size        int64
	hasSize     bool
}

func (tc *s3TransferContext) transferS3PrefixToLocalDir(srcURI S3URI, dstDir string) error {
	cleanDst := filepath.Clean(dstDir)
	items, err := tc.collectS3PrefixDownloadItems(srcURI, cleanDst)
	if err != nil {
		return err
	}
	if tc.dryRun {
		for _, item := range items {
			tc.recordTransfer(item.uri.String(), item.displayPath, item.size, item.hasSize, "", "")
		}
		return nil
	}

	if err := os.MkdirAll(cleanDst, 0o750); err != nil {
		return fmt.Errorf("create destination directory %s: %w", cleanDst, err)
	}
	dstRoot, err := os.OpenRoot(cleanDst)
	if err != nil {
		return fmt.Errorf("open destination directory %s: %w", cleanDst, err)
	}
	defer func() { _ = dstRoot.Close() }()

	return runConcurrentTasks(tc.ctx, tc.concurrency, len(items), func(ctx context.Context, idx int) error {
		item := items[idx]
		if _, err := tc.downloadToRootFileCtx(ctx, dstRoot, item.uri, item.safeRel, item.displayPath); err != nil {
			return err
		}
		if tc.deleteSrc {
			return tc.deleteS3ObjectCtx(ctx, item.uri)
		}
		return nil
	})
}

func (tc *s3TransferContext) collectS3PrefixDownloadItems(srcURI S3URI, cleanDst string) ([]s3DownloadItem, error) {
	basePrefix := normalizeDirPrefix(srcURI.Key)
	input := &s3.ListObjectsV2Input{Bucket: aws.String(srcURI.Bucket)}
	if basePrefix != "" {
		input.Prefix = aws.String(basePrefix)
	}

	items := make([]s3DownloadItem, 0)
	paginator := s3.NewListObjectsV2Paginator(tc.client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(tc.ctx)
		if err != nil {
			return nil, formatS3ErrorValue(err)
		}
		for _, obj := range page.Contents {
			key := aws.ToString(obj.Key)
			if key == "" || strings.HasSuffix(key, "/") {
				continue
			}
			rel := strings.TrimPrefix(key, basePrefix)
			if rel == "" {
				rel = path.Base(key)
			}
			if !tc.filter.Match(rel) {
				continue
			}
			safeRel, err := safeLocalRelPath(rel)
			if err != nil {
				return nil, err
			}
			items = append(items, s3DownloadItem{
				uri:         S3URI{Bucket: srcURI.Bucket, Key: key},
				safeRel:     safeRel,
				displayPath: filepath.Join(cleanDst, safeRel),
				size:        aws.ToInt64(obj.Size),
				hasSize:     obj.Size != nil,
			})
		}
	}
	return items, nil
}

func (tc *s3TransferContext) downloadToRootFileCtx(ctx context.Context, root *os.Root, src S3URI, relPath, displayPath string) (time.Time, error) {
	parentRel := filepath.Dir(relPath)
	if parentRel != "." && parentRel != "" {
		if err := root.MkdirAll(parentRel, 0o750); err != nil {
			return time.Time{}, fmt.Errorf("create destination subdirectory for %s: %w", displayPath, err)
		}
	}
	if info, err := root.Lstat(relPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return time.Time{}, fmt.Errorf("refusing to overwrite symlink %s", displayPath)
		}
		if info.IsDir() {
			return time.Time{}, fmt.Errorf("refusing to overwrite directory %s with object %s", displayPath, src.String())
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return time.Time{}, fmt.Errorf("stat destination %s: %w", displayPath, err)
	}

	getInput := &s3.GetObjectInput{
		Bucket: aws.String(src.Bucket),
		Key:    aws.String(src.Key),
	}
	tc.applyGetObjectOptions(getInput)
	resp, err := tc.getObject(ctx, getInput)
	if err != nil {
		return time.Time{}, formatS3ErrorValue(err)
	}
	defer func() { _ = resp.Body.Close() }()

	tmpFile, tmpRel, err := createRootTempFile(root, parentRel)
	if err != nil {
		return time.Time{}, fmt.Errorf("create temp file for %s: %w", displayPath, err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = root.Remove(tmpRel)
		}
	}()

	var body io.Reader = resp.Body
	if tc.prog.Enabled() {
		total := aws.ToInt64(resp.ContentLength)
		body = &progressReader{
			r: resp.Body,
			onProgress: func(cur int64) {
				tc.reportByteProgress("Downloading", src.String(), cur, total)
			},
		}
	}

	n, err := io.Copy(tmpFile, body)
	if err != nil {
		_ = tmpFile.Close()
		return time.Time{}, fmt.Errorf("write %s: %w", displayPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return time.Time{}, fmt.Errorf("close %s: %w", displayPath, err)
	}
	if err := root.Rename(tmpRel, relPath); err != nil {
		return time.Time{}, fmt.Errorf("move downloaded file to %s: %w", displayPath, err)
	}
	cleanupTmp = false
	tc.recordTransfer(src.String(), displayPath, n, true, aws.ToString(resp.ETag), aws.ToString(resp.VersionId))
	if resp.LastModified != nil {
		return resp.LastModified.UTC(), nil
	}
	return time.Time{}, nil
}

func createRootTempFile(root *os.Root, parentRel string) (*os.File, string, error) {
	var rnd [8]byte
	for range 16 {
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, "", err
		}
		name := ".snowy-dl-" + hex.EncodeToString(rnd[:]) + ".tmp"
		rel := name
		if parentRel != "." && parentRel != "" {
			rel = filepath.Join(parentRel, name)
		}
		f, err := root.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return nil, "", err
		}
		return f, rel, nil
	}
	return nil, "", errors.New("exhausted temp file name retries")
}

func (tc *s3TransferContext) downloadToWriter(src S3URI, w io.Writer) error {
	input := &s3.GetObjectInput{
		Bucket: aws.String(src.Bucket),
		Key:    aws.String(src.Key),
	}
	if tc.versionID != "" {
		input.VersionId = aws.String(tc.versionID)
	}
	tc.applyGetObjectOptions(input)
	resp, err := tc.getObject(tc.ctx, input)
	if err != nil {
		return formatS3ErrorValue(err)
	}
	defer func() { _ = resp.Body.Close() }()

	var body io.Reader = resp.Body
	if tc.prog.Enabled() {
		total := aws.ToInt64(resp.ContentLength)
		body = &progressReader{
			r: resp.Body,
			onProgress: func(cur int64) {
				tc.reportByteProgress("Downloading", src.String(), cur, total)
			},
		}
	}

	n, err := io.Copy(w, body)
	if err != nil {
		return fmt.Errorf("stream %s: %w", src.String(), err)
	}
	tc.recordTransfer(src.String(), "-", n, true, aws.ToString(resp.ETag), aws.ToString(resp.VersionId))
	return nil
}

func (tc *s3TransferContext) downloadToLocalFile(src S3URI, dstPath string) error {
	parent := filepath.Dir(dstPath)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return fmt.Errorf("create parent directory %s: %w", parent, err)
	}

	input := &s3.GetObjectInput{
		Bucket: aws.String(src.Bucket),
		Key:    aws.String(src.Key),
	}
	if tc.versionID != "" {
		input.VersionId = aws.String(tc.versionID)
	}
	tc.applyGetObjectOptions(input)
	resp, err := tc.getObject(tc.ctx, input)
	if err != nil {
		return formatS3ErrorValue(err)
	}
	defer func() { _ = resp.Body.Close() }()

	tmpFile, err := os.CreateTemp(parent, ".snowy-dl-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", parent, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	var body io.Reader = resp.Body
	if tc.prog.Enabled() {
		total := aws.ToInt64(resp.ContentLength)
		body = &progressReader{
			r: resp.Body,
			onProgress: func(cur int64) {
				tc.reportByteProgress("Downloading", src.String(), cur, total)
			},
		}
	}

	n, err := io.Copy(tmpFile, body)
	if err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write %s: %w", dstPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close %s: %w", dstPath, err)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return fmt.Errorf("move downloaded file to %s: %w", dstPath, err)
	}
	cleanupTmp = false
	tc.recordTransfer(src.String(), dstPath, n, true, aws.ToString(resp.ETag), aws.ToString(resp.VersionId))
	return nil
}

func (tc *s3TransferContext) transferS3ToS3(src, dst string, recursive bool) error {
	if recursive {
		srcURI, err := ParseS3URI(src)
		if err != nil {
			return err
		}
		dstURI, err := ParseS3URI(dst)
		if err != nil {
			return err
		}
		return tc.transferS3PrefixToS3(srcURI, dstURI)
	}

	srcURI, err := ParseS3ObjectURI(src)
	if err != nil {
		return err
	}
	dstURI, err := ParseS3URI(dst)
	if err != nil {
		return err
	}
	targetURI := resolveDstKeyForFile(dstURI, path.Base(srcURI.Key))
	return tc.transferSingleS3ObjectCtx(tc.ctx, srcURI, targetURI, 0, false)
}

type s3CopyItem struct {
	from    S3URI
	to      S3URI
	size    int64
	hasSize bool
}

func (tc *s3TransferContext) transferS3PrefixToS3(srcURI, dstURI S3URI) error {
	srcBase := normalizeDirPrefix(srcURI.Key)
	dstPrefix := normalizeDirPrefix(dstURI.Key)
	if srcURI.Bucket == dstURI.Bucket &&
		(srcBase == "" || dstPrefix == srcBase || strings.HasPrefix(dstPrefix, srcBase)) {
		return usageErrorf("cannot recursively transfer %s into overlapping destination %s", srcURI.String(), dstURI.String())
	}

	items, err := tc.collectS3PrefixCopyItems(srcURI, dstURI, srcBase, dstPrefix)
	if err != nil {
		return err
	}
	if tc.dryRun {
		for _, item := range items {
			tc.recordTransfer(item.from.String(), item.to.String(), item.size, item.hasSize, "", "")
		}
		return nil
	}

	return runConcurrentTasks(tc.ctx, tc.concurrency, len(items), func(ctx context.Context, idx int) error {
		item := items[idx]
		return tc.transferSingleS3ObjectCtx(ctx, item.from, item.to, item.size, item.hasSize)
	})
}

func (tc *s3TransferContext) collectS3PrefixCopyItems(srcURI, dstURI S3URI, srcBase, dstPrefix string) ([]s3CopyItem, error) {
	input := &s3.ListObjectsV2Input{Bucket: aws.String(srcURI.Bucket)}
	if srcBase != "" {
		input.Prefix = aws.String(srcBase)
	}

	items := make([]s3CopyItem, 0)
	paginator := s3.NewListObjectsV2Paginator(tc.client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(tc.ctx)
		if err != nil {
			return nil, formatS3ErrorValue(err)
		}
		for _, obj := range page.Contents {
			key := aws.ToString(obj.Key)
			if key == "" {
				continue
			}
			rel := strings.TrimPrefix(key, srcBase)
			dstKey := dstPrefix + rel
			if rel == "" {
				if dstPrefix == "" {
					continue
				}
				dstKey = dstPrefix
			} else if !tc.filter.Match(rel) {
				continue
			}
			items = append(items, s3CopyItem{
				from:    S3URI{Bucket: srcURI.Bucket, Key: key},
				to:      S3URI{Bucket: dstURI.Bucket, Key: dstKey},
				size:    aws.ToInt64(obj.Size),
				hasSize: obj.Size != nil,
			})
		}
	}
	return items, nil
}

func (tc *s3TransferContext) probeS3ObjectMetaCtx(ctx context.Context, dst S3URI, versionID string) (size int64, hasSize bool, etag, vid string) {
	input := &s3.HeadObjectInput{
		Bucket: aws.String(dst.Bucket),
		Key:    aws.String(dst.Key),
	}
	if versionID != "" {
		input.VersionId = aws.String(versionID)
	}
	applyHeadObjectSSEC(input, tc.sseCustomerKey)
	resp, err := tc.client.HeadObject(ctx, input)
	if err != nil {
		return 0, false, "", ""
	}
	if resp.ContentLength != nil {
		size = *resp.ContentLength
		hasSize = true
	}
	return size, hasSize, strings.Trim(aws.ToString(resp.ETag), "\""), aws.ToString(resp.VersionId)
}

func (tc *s3TransferContext) transferSingleS3ObjectCtx(ctx context.Context, src, dst S3URI, knownSize int64, hasKnownSize bool) error {
	if tc.dryRun {
		tc.recordTransfer(src.String(), dst.String(), knownSize, hasKnownSize, "", "")
		return nil
	}
	if tc.deleteSrc && src.Bucket == dst.Bucket && !tc.renameUnsupported.Load() && !tc.hasDestModifiers() {
		etag, err := tc.renameS3ObjectCtx(ctx, src.Bucket, src.Key, dst.Key)
		if err == nil {
			size, hasSize, resolvedETag, vid := tc.resolveTransferredS3MetaCtx(ctx, dst, knownSize, hasKnownSize, etag, "")
			tc.recordTransfer(src.String(), dst.String(), size, hasSize, resolvedETag, vid)
			return nil
		}
		if !isInvalidBucketStateError(err) {
			return err
		}
		tc.renameUnsupported.Store(true)
	}
	etag, vid, err := tc.copyS3ObjectCtx(ctx, src, dst)
	if err != nil {
		return err
	}
	if tc.deleteSrc && (src.Bucket != dst.Bucket || src.Key != dst.Key) {
		if err := tc.deleteS3ObjectCtx(ctx, src); err != nil {
			return err
		}
	}
	size, hasSize, resolvedETag, resolvedVID := tc.resolveTransferredS3MetaCtx(ctx, dst, knownSize, hasKnownSize, etag, vid)
	tc.recordTransfer(src.String(), dst.String(), size, hasSize, resolvedETag, resolvedVID)
	return nil
}

func (tc *s3TransferContext) resolveTransferredS3MetaCtx(ctx context.Context, dst S3URI, knownSize int64, hasKnownSize bool, etag, vid string) (int64, bool, string, string) {
	size, hasSize := knownSize, hasKnownSize
	if !hasSize || etag == "" {
		pSize, pHasSize, pETag, pVID := tc.probeS3ObjectMetaCtx(ctx, dst, vid)
		if pHasSize {
			size, hasSize = pSize, true
		}
		if etag == "" {
			etag = pETag
		}
		if vid == "" {
			vid = pVID
		}
	}
	return size, hasSize, etag, vid
}

func (tc *s3TransferContext) copyS3ObjectCtx(ctx context.Context, src, dst S3URI) (string, string, error) {
	copySrc := encodeCopySource(src.Bucket, src.Key)
	if tc.versionID != "" {
		copySrc += "?versionId=" + encodeS3Segment(tc.versionID)
	}
	input := &s3.CopyObjectInput{
		Bucket:     aws.String(dst.Bucket),
		Key:        aws.String(dst.Key),
		CopySource: aws.String(copySrc),
	}
	tc.applyCopyObjectMetadataOptions(input)
	tc.applyCopyObjectSecurityOptions(input)
	resp, err := tc.client.CopyObject(ctx, input)
	if err != nil {
		return "", "", formatS3ErrorValue(err)
	}
	var etag string
	if resp.CopyObjectResult != nil {
		etag = strings.Trim(aws.ToString(resp.CopyObjectResult.ETag), "\"")
	}
	return etag, aws.ToString(resp.VersionId), nil
}

func (tc *s3TransferContext) applyCopyObjectMetadataOptions(input *s3.CopyObjectInput) {
	if tc.meta.metadataDirective != "" {
		input.MetadataDirective = tc.meta.metadataDirective
	}
	if tc.meta.contentType != "" {
		input.ContentType = aws.String(tc.meta.contentType)
	}
	if tc.meta.cacheControl != "" {
		input.CacheControl = aws.String(tc.meta.cacheControl)
	}
	if tc.meta.contentDisposition != "" {
		input.ContentDisposition = aws.String(tc.meta.contentDisposition)
	}
	if tc.meta.contentEncoding != "" {
		input.ContentEncoding = aws.String(tc.meta.contentEncoding)
	}
	if tc.meta.contentLanguage != "" {
		input.ContentLanguage = aws.String(tc.meta.contentLanguage)
	}
	if tc.meta.expires != nil {
		input.Expires = aws.Time(*tc.meta.expires)
	}
	if len(tc.meta.metadata) > 0 {
		input.Metadata = tc.meta.metadata
	}
	if tc.ifMatch != "" {
		input.IfMatch = aws.String(tc.ifMatch)
	}
	if tc.ifNoneMatch != "" {
		input.IfNoneMatch = aws.String(tc.ifNoneMatch)
	}
}

func (tc *s3TransferContext) applyCopyObjectSecurityOptions(input *s3.CopyObjectInput) {
	if tc.hasTags {
		input.Tagging = aws.String(tc.tagging)
		input.TaggingDirective = types.TaggingDirectiveReplace
	}
	if tc.checksumAlgorithm != "" {
		input.ChecksumAlgorithm = tc.checksumAlgorithm
	}
	if tc.lockMode != "" {
		input.ObjectLockMode = tc.lockMode
	}
	if tc.lockRetainUntil != nil {
		input.ObjectLockRetainUntilDate = aws.Time(*tc.lockRetainUntil)
	}
	if tc.lockLegalHold != "" {
		input.ObjectLockLegalHoldStatus = tc.lockLegalHold
	}
	if tc.sseAlgorithm != "" {
		input.ServerSideEncryption = tc.sseAlgorithm
	}
	if tc.sseCustomerKey != nil {
		input.SSECustomerAlgorithm = aws.String(sse.AlgorithmAES256)
		input.SSECustomerKey = aws.String(tc.sseCustomerKey.Base64())
		input.SSECustomerKeyMD5 = aws.String(tc.sseCustomerKey.keyMD5)
	}
	if tc.sseCopySourceKey != nil {
		input.CopySourceSSECustomerAlgorithm = aws.String(sse.AlgorithmAES256)
		input.CopySourceSSECustomerKey = aws.String(tc.sseCopySourceKey.Base64())
		input.CopySourceSSECustomerKeyMD5 = aws.String(tc.sseCopySourceKey.keyMD5)
	}
	if tc.websiteRedirect != "" {
		input.WebsiteRedirectLocation = aws.String(tc.websiteRedirect)
	}
}

func (tc *s3TransferContext) deleteS3ObjectCtx(ctx context.Context, target S3URI) error {
	_, err := tc.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(target.Bucket),
		Key:    aws.String(target.Key),
	})
	if err != nil {
		return formatS3ErrorValue(err)
	}
	return nil
}

// renameS3ObjectCtx invokes SnowyS3's atomic same-bucket RenameObject operation:
// `PUT /{bucket}/{dstKey}?renameObject` with `x-amz-rename-source` signed with SigV4.
func (tc *s3TransferContext) renameS3ObjectCtx(ctx context.Context, bucket, srcKey, dstKey string) (string, error) {
	encodedDstPath := "/" + encodeS3Segment(bucket) + "/" + encodeS3Path(dstKey)
	rawURL := tc.cfg.Addr + encodedDstPath + "?renameObject"

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, rawURL, http.NoBody)
	if err != nil {
		return "", fmt.Errorf("build rename request: %w", err)
	}
	req.URL.RawPath = encodedDstPath
	req.Header.Set("x-amz-rename-source", encodeS3Path(srcKey))
	req.Header.Set("x-amz-content-sha256", emptyPayloadSHA256)

	if err := signS3HTTPRequest(ctx, tc.cfg, req, emptyPayloadSHA256); err != nil {
		return "", fmt.Errorf("sign rename request: %w", err)
	}

	resp, err := tc.httpCli.Do(req) //nolint:gosec // G704: user-configured SnowyS3 endpoint
	if err != nil {
		return "", formatS3ErrorValue(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, resp.Body)
		return strings.Trim(resp.Header.Get("ETag"), "\""), nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return "", formatRawS3HTTPError(resp.StatusCode, body)
}

func resolveDstKeyForFile(dst S3URI, baseName string) S3URI {
	if dst.Key == "" {
		return S3URI{Bucket: dst.Bucket, Key: baseName}
	}
	if strings.HasSuffix(dst.Key, "/") {
		return S3URI{Bucket: dst.Bucket, Key: dst.Key + baseName}
	}
	return dst
}

func resolveLocalTargetPath(dst, srcKey string) (string, error) {
	if strings.HasSuffix(dst, "/") || strings.HasSuffix(dst, string(filepath.Separator)) {
		baseName, err := validateLocalBaseName(srcKey)
		if err != nil {
			return "", err
		}
		return filepath.Join(dst, baseName), nil
	}
	if info, err := os.Stat(dst); err == nil && info.IsDir() {
		baseName, err := validateLocalBaseName(srcKey)
		if err != nil {
			return "", err
		}
		return filepath.Join(dst, baseName), nil
	}
	return filepath.Clean(dst), nil
}

func validateLocalBaseName(srcKey string) (string, error) {
	if strings.HasSuffix(srcKey, "/") {
		return "", usageErrorf("refusing to derive local filename from directory-like object key %q", srcKey)
	}
	baseName := path.Base(srcKey)
	if baseName == "" || baseName == "." || baseName == ".." ||
		strings.ContainsAny(baseName, "/\\\x00") ||
		hasDrivePrefix(baseName) {
		return "", usageErrorf("refusing to derive unsafe local filename %q from object key %q", baseName, srcKey)
	}
	return baseName, nil
}

func normalizeDirPrefix(prefix string) string {
	if prefix == "" || strings.HasSuffix(prefix, "/") {
		return prefix
	}
	return prefix + "/"
}

func safeLocalRelPath(relKey string) (string, error) {
	if relKey == "" || strings.HasPrefix(relKey, "/") || strings.ContainsRune(relKey, 0) || strings.Contains(relKey, "\\") {
		return "", fmt.Errorf("refusing to write object key %q outside destination directory", relKey)
	}
	parts := strings.Split(relKey, "/")
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("refusing to write object key %q outside destination directory", relKey)
		}
		if i == 0 && hasDrivePrefix(part) {
			return "", fmt.Errorf("refusing to write object key %q outside destination directory", relKey)
		}
	}
	rel := filepath.Join(parts...)
	if !filepath.IsLocal(rel) || rel == "." {
		return "", fmt.Errorf("refusing to write object key %q outside destination directory", relKey)
	}
	return rel, nil
}

func hasDrivePrefix(seg string) bool {
	if filepath.VolumeName(seg) != "" {
		return true
	}
	if len(seg) >= 2 && seg[1] == ':' {
		c := seg[0]
		return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
	}
	return false
}

func encodeCopySource(bucket, key string) string {
	return encodeS3Segment(bucket) + "/" + encodeS3Path(key)
}

func encodeS3Segment(s string) string {
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		c := s[i]
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperHex[c>>4])
		b.WriteByte(upperHex[c&0x0F])
	}
	return b.String()
}

func encodeS3Path(key string) string {
	parts := strings.Split(key, "/")
	for i, part := range parts {
		parts[i] = encodeS3Segment(part)
	}
	return strings.Join(parts, "/")
}
