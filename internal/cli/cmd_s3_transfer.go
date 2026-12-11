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
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
)

const (
	emptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// s3MultipartChunkSize is the streaming chunk size for stdin `-` uploads (5 MiB S3 minimum part size).
// Declared as a var so unit tests can exercise multi-part boundaries cleanly.
var s3MultipartChunkSize = 5 * 1024 * 1024

type httpClientCloser struct {
	client *http.Client
}

func (c *httpClientCloser) Close() {
	if c != nil && c.client != nil {
		c.client.CloseIdleConnections()
	}
}

type s3TransferOptions struct {
	recursive                bool
	move                     bool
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
}

func newS3CpCmd(rt *s3Runtime) *cobra.Command {
	var (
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
	)

	cmd := &cobra.Command{
		Use:   "cp <src> <dst>",
		Short: "Copy files or streams between local storage and S3",
		Long: "Copy local files, directories (--recursive), stdin/stdout streams ('-'), or S3\n" +
			"objects between local paths and s3:// URIs, with optional tags, checksums,\n" +
			"Object Lock retention/legal holds, SSE-S3/SSE-C encryption, and website redirects.",
		Example: "  snowy s3 cp ./guide.pdf s3://docs/guide.pdf\n" +
			"  snowy s3 cp s3://docs/guide.pdf ./guide.pdf\n" +
			"  snowy s3 cp - s3://logs/stdin.txt < ./data.txt\n" +
			"  snowy s3 cp --checksum-algorithm CRC32C --sse AES256 ./a.bin s3://vault/a.bin -o json",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: rt.completeS3OrLocal(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runS3Transfer(cmd, rt, args[0], args[1], s3TransferOptions{
				recursive:                recursive,
				versionID:                strings.TrimSpace(versionID),
				tags:                     tags,
				hasTags:                  cmd.Flags().Changed("tags"),
				checksumAlg:              checksumAlg,
				hasChecksumAlg:           cmd.Flags().Changed("checksum-algorithm"),
				lockMode:                 lockMode,
				hasLockMode:              cmd.Flags().Changed("lock-mode"),
				lockRetainUntil:          lockRetainUntil,
				hasLockRetainUntil:       cmd.Flags().Changed("lock-retain-until"),
				lockLegalHold:            lockLegalHold,
				hasLockLegalHold:         cmd.Flags().Changed("lock-legal-hold"),
				sseAlg:                   sseAlg,
				hasSSE:                   cmd.Flags().Changed("sse"),
				sseCKey:                  sseCKey,
				hasSSECKey:               cmd.Flags().Changed("sse-c-key"),
				sseCKeyFile:              sseCKeyFile,
				hasSSECKeyFile:           cmd.Flags().Changed("sse-c-key-file"),
				sseCCopySourceKey:        sseCCopySourceKey,
				hasSSECCopySourceKey:     cmd.Flags().Changed("sse-c-copy-source-key"),
				sseCCopySourceKeyFile:    sseCCopySourceKeyFile,
				hasSSECCopySourceKeyFile: cmd.Flags().Changed("sse-c-copy-source-key-file"),
				websiteRedirect:          websiteRedirect,
				hasWebsiteRedirect:       cmd.Flags().Changed("website-redirect"),
			})
		},
	}
	cmd.Flags().BoolVarP(&recursive, "recursive", "r", false, "Recursively copy directories or S3 prefixes")
	cmd.Flags().StringVar(&versionID, "version-id", "", "Download or copy a specific S3 object version ID")
	cmd.Flags().StringSliceVar(&tags, "tags", nil, "Attach S3 object tags on upload or copy (k1=v1[,k2=v2], repeatable)")
	cmd.Flags().StringVar(&checksumAlg, "checksum-algorithm", "", "Compute and persist an S3 checksum on upload or copy (CRC32, CRC32C, SHA1, SHA256, CRC64NVME)")
	cmd.Flags().StringVar(&lockMode, "lock-mode", "", "Object Lock retention mode on upload or copy: GOVERNANCE or COMPLIANCE")
	cmd.Flags().StringVar(&lockRetainUntil, "lock-retain-until", "", "Object Lock retention expiration timestamp in RFC3339 format (UTC)")
	cmd.Flags().StringVar(&lockLegalHold, "lock-legal-hold", "", "Object Lock legal hold status on upload or copy: ON or OFF")
	cmd.Flags().StringVar(&sseAlg, "sse", "", "Server-side encryption algorithm on upload or copy (AES256)")
	cmd.Flags().StringVar(&sseCKey, "sse-c-key", "", "Base64-encoded 32-byte AES-256 customer key for SSE-C (prefer --sse-c-key-file to avoid process-list exposure)")
	cmd.Flags().StringVar(&sseCKeyFile, "sse-c-key-file", "", "Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for SSE-C")
	cmd.Flags().StringVar(&sseCCopySourceKey, "sse-c-copy-source-key", "", "Base64-encoded 32-byte AES-256 customer key for decrypting an SSE-C copy source (prefer --sse-c-copy-source-key-file)")
	cmd.Flags().StringVar(&sseCCopySourceKeyFile, "sse-c-copy-source-key-file", "", "Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for decrypting an SSE-C copy source")
	cmd.Flags().StringVar(&websiteRedirect, "website-redirect", "", "Set x-amz-website-redirect-location on upload or copy (must start with /, http://, or https://)")
	_ = cmd.RegisterFlagCompletionFunc("checksum-algorithm", completeEnum("CRC32", "CRC32C", "SHA1", "SHA256", "CRC64NVME"))
	_ = cmd.RegisterFlagCompletionFunc("lock-mode", completeObjectLockModes)
	_ = cmd.RegisterFlagCompletionFunc("lock-legal-hold", completeLegalHoldStatuses)
	_ = cmd.RegisterFlagCompletionFunc("sse", completeS3SSEAlgorithms)
	_ = cmd.MarkFlagFilename("sse-c-key-file")
	_ = cmd.MarkFlagFilename("sse-c-copy-source-key-file")
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	registerNoFileFlagCompletions(cmd, "tags", "lock-retain-until", "sse-c-key", "sse-c-copy-source-key", "website-redirect")
	return cmd
}

func newS3MvCmd(rt *s3Runtime) *cobra.Command {
	var recursive bool

	cmd := &cobra.Command{
		Use:   "mv <src> <dst>",
		Short: "Move files between local storage and S3",
		Long: "Move files or prefixes (--recursive) between local paths and s3:// URIs.\n" +
			"Within a single unversioned bucket, uses atomic RenameObject and falls back\n" +
			"automatically to CopyObject + DeleteObject on versioned buckets.",
		Example: "  snowy s3 mv s3://docs/draft.md s3://docs/published.md\n" +
			"  snowy s3 mv ./staging/ s3://uploads/staging/ --recursive -o json",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: rt.completeS3OrLocal(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runS3Transfer(cmd, rt, args[0], args[1], s3TransferOptions{
				recursive: recursive,
				move:      true,
			})
		},
	}
	cmd.Flags().BoolVarP(&recursive, "recursive", "r", false, "Recursively move directories or S3 prefixes")
	return cmd
}

type s3TransferRecord struct {
	Action      string `json:"action" yaml:"action"`
	Source      string `json:"source" yaml:"source"`
	Destination string `json:"destination" yaml:"destination"`
	Bytes       int64  `json:"bytes,omitempty" yaml:"bytes,omitempty"`
	ETag        string `json:"etag,omitempty" yaml:"etag,omitempty"`
	VersionID   string `json:"version_id,omitempty" yaml:"version_id,omitempty"`
	hasSize     bool
}

type s3TransferContext struct {
	ctx                context.Context
	cfg                S3ClientConfig
	client             *s3.Client
	httpCli            *http.Client
	in                 io.Reader
	out                io.Writer
	deleteSrc          bool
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
	requirePutChecksum bool
	renameUnsupported  bool
	recursive          bool
	prog               *ttyProgress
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
		if total > 0 {
			tc.prog.Updatef("%s %d files (%s): %s (%s / %s)",
				action, tc.batchFiles+1, FormatIECBytes(tc.batchBytes+done), label, FormatIECBytes(done), FormatIECBytes(total))
			return
		}
		tc.prog.Updatef("%s %d files (%s): %s", action, tc.batchFiles+1, FormatIECBytes(tc.batchBytes+done), label)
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
	tc.batchFiles++
	if hasSize && size > 0 {
		tc.batchBytes += size
	}
	if tc.recursive && tc.prog.Enabled() {
		tc.prog.Updatef("%s %d files (%s): %s", tc.transferVerb(), tc.batchFiles, FormatIECBytes(tc.batchBytes), dst)
	}
	tc.records = append(tc.records, s3TransferRecord{
		Action:      action,
		Source:      src,
		Destination: dst,
		Bytes:       size,
		ETag:        strings.Trim(etag, "\""),
		VersionID:   versionID,
		hasSize:     hasSize,
	})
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

func (tc *s3TransferContext) hasObjectLock() bool {
	return tc.lockMode != "" || tc.lockRetainUntil != nil || tc.lockLegalHold != ""
}

func (tc *s3TransferContext) applyPutObjectOptions(input *s3.PutObjectInput) {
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
	switch {
	case tc.checksumAlgorithm != "":
		input.ChecksumAlgorithm = tc.checksumAlgorithm
	case tc.hasObjectLock() || tc.requirePutChecksum:
		input.ChecksumAlgorithm = types.ChecksumAlgorithmCrc32
	}
}

func (tc *s3TransferContext) applyGetObjectOptions(input *s3.GetObjectInput) {
	if tc.sseCustomerKey != nil {
		input.SSECustomerAlgorithm = aws.String(sse.AlgorithmAES256)
		input.SSECustomerKey = aws.String(tc.sseCustomerKey.Base64())
		input.SSECustomerKeyMD5 = aws.String(tc.sseCustomerKey.keyMD5)
	}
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

type validatedTransferParams struct {
	srcIsS3       bool
	dstIsS3       bool
	taggingHeader string
	checksumAlg   types.ChecksumAlgorithm
	lockOpts      parsedTransferLock
	sseOpts       parsedTransferSSE
}

func validateS3TransferEndpoints(src, dst string, opts s3TransferOptions, format OutputFormat) (bool, bool, error) {
	srcIsS3 := IsS3URI(src)
	dstIsS3 := IsS3URI(dst)
	if !srcIsS3 && !dstIsS3 {
		return false, false, usageError("at least one of source or destination must be an s3:// URI")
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
	return srcIsS3, dstIsS3, nil
}

func validateS3TransferParams(src, dst string, opts s3TransferOptions, format OutputFormat) (validatedTransferParams, error) {
	srcIsS3, dstIsS3, err := validateS3TransferEndpoints(src, dst, opts, format)
	if err != nil {
		return validatedTransferParams{}, err
	}

	var params validatedTransferParams
	params.srcIsS3 = srcIsS3
	params.dstIsS3 = dstIsS3

	if opts.hasTags {
		if !dstIsS3 {
			return validatedTransferParams{}, usageError("--tags requires an s3:// destination URI")
		}
		parsedTags, err := parseTagPairs(opts.tags)
		if err != nil {
			return validatedTransferParams{}, err
		}
		params.taggingHeader = encodeTaggingHeader(parsedTags)
	}
	if opts.hasChecksumAlg {
		if !dstIsS3 {
			return validatedTransferParams{}, usageError("--checksum-algorithm requires an s3:// destination URI")
		}
		parsedAlg, err := parseS3ChecksumAlgorithm(opts.checksumAlg)
		if err != nil {
			return validatedTransferParams{}, err
		}
		params.checksumAlg = parsedAlg
	}
	if params.lockOpts, err = validateS3TransferLockOptions(opts, dstIsS3); err != nil {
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

	tc := &s3TransferContext{
		ctx:               cmd.Context(),
		cfg:               cfg,
		client:            client,
		httpCli:           hc.client,
		in:                cmd.InOrStdin(),
		out:               cmd.OutOrStdout(),
		deleteSrc:         opts.move,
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
	}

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
		verb := "Copied"
		if rec.Action == "mv" {
			verb = "Moved"
		}
		if rec.hasSize {
			if _, err := fmt.Fprintf(out, "%s %s -> %s (%s)\n", verb, sanitizeDisplayText(rec.Source), sanitizeDisplayText(rec.Destination), FormatIECBytes(rec.Bytes)); err != nil {
				return err
			}
			continue
		}
		if _, err := fmt.Fprintf(out, "%s %s -> %s\n", verb, sanitizeDisplayText(rec.Source), sanitizeDisplayText(rec.Destination)); err != nil {
			return err
		}
	}
	return nil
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

	prefix := dstURI.Key
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}

	return fs.WalkDir(srcRoot.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		osRel := filepath.FromSlash(rel)
		displayPath := filepath.Join(cleanRoot, osRel)
		target := S3URI{
			Bucket: dstURI.Bucket,
			Key:    prefix + rel,
		}
		if err := tc.uploadLocalRootFile(srcRoot, osRel, displayPath, target); err != nil {
			return err
		}
		if tc.deleteSrc {
			if err := srcRoot.Remove(osRel); err != nil {
				return fmt.Errorf("remove local source %s after upload: %w", displayPath, err)
			}
		}
		return nil
	})
}

func (tc *s3TransferContext) uploadLocalRootFile(root *os.Root, relPath, displayPath string, dst S3URI) error {
	f, err := root.Open(relPath)
	if err != nil {
		return fmt.Errorf("open %s: %w", displayPath, err)
	}
	defer func() { _ = f.Close() }()
	return tc.uploadOpenedFile(f, displayPath, dst)
}

func (tc *s3TransferContext) uploadLocalFile(localPath string, dst S3URI) error {
	f, err := os.Open(filepath.Clean(localPath)) //nolint:gosec // G304: user-specified local source path
	if err != nil {
		return fmt.Errorf("open %s: %w", localPath, err)
	}
	defer func() { _ = f.Close() }()
	return tc.uploadOpenedFile(f, localPath, dst)
}

func (tc *s3TransferContext) uploadOpenedFile(f *os.File, displayPath string, dst S3URI) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", displayPath, err)
	}
	size := info.Size()

	var body io.ReadSeeker = f
	if tc.prog.Enabled() && size > 0 {
		body = &progressReadSeeker{
			rs: f,
			onProgress: func(cur int64) {
				tc.reportByteProgress("Uploading", dst.String(), cur, size)
			},
		}
	}

	input := &s3.PutObjectInput{
		Bucket:        aws.String(dst.Bucket),
		Key:           aws.String(dst.Key),
		Body:          body,
		ContentLength: aws.Int64(size),
	}
	tc.applyPutObjectOptions(input)
	resp, err := tc.client.PutObject(tc.ctx, input)
	if err != nil {
		if input.ChecksumAlgorithm == "" && isMissingObjectLockChecksumError(err) {
			if _, seekErr := body.Seek(0, io.SeekStart); seekErr == nil {
				tc.requirePutChecksum = true
				input.ChecksumAlgorithm = types.ChecksumAlgorithmCrc32
				retryResp, retryErr := tc.client.PutObject(tc.ctx, input)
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
	tc.applyPutObjectOptions(input)
	resp, err := tc.client.PutObject(tc.ctx, input)
	if err != nil {
		if input.ChecksumAlgorithm == "" && isMissingObjectLockChecksumError(err) {
			tc.requirePutChecksum = true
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
	createInput := &s3.CreateMultipartUploadInput{
		Bucket: aws.String(dst.Bucket),
		Key:    aws.String(dst.Key),
	}
	if tc.hasTags {
		createInput.Tagging = aws.String(tc.tagging)
	}
	if tc.lockMode != "" {
		createInput.ObjectLockMode = tc.lockMode
	}
	if tc.lockRetainUntil != nil {
		createInput.ObjectLockRetainUntilDate = aws.Time(*tc.lockRetainUntil)
	}
	if tc.lockLegalHold != "" {
		createInput.ObjectLockLegalHoldStatus = tc.lockLegalHold
	}
	if tc.sseAlgorithm != "" {
		createInput.ServerSideEncryption = tc.sseAlgorithm
	}
	if tc.sseCustomerKey != nil {
		createInput.SSECustomerAlgorithm = aws.String(sse.AlgorithmAES256)
		createInput.SSECustomerKey = aws.String(tc.sseCustomerKey.Base64())
		createInput.SSECustomerKeyMD5 = aws.String(tc.sseCustomerKey.keyMD5)
	}
	if tc.websiteRedirect != "" {
		createInput.WebsiteRedirectLocation = aws.String(tc.websiteRedirect)
	}
	if tc.checksumAlgorithm != "" {
		createInput.ChecksumAlgorithm = tc.checksumAlgorithm
		if tc.checksumAlgorithm == types.ChecksumAlgorithmCrc64nvme {
			createInput.ChecksumType = types.ChecksumTypeFullObject
		}
	}
	createResp, err := tc.client.CreateMultipartUpload(tc.ctx, createInput)
	if err != nil {
		return formatS3ErrorValue(err)
	}
	uploadID := aws.ToString(createResp.UploadId)

	abort := func() {
		abortCtx, cancel := context.WithTimeout(context.WithoutCancel(tc.ctx), 5*time.Second)
		defer cancel()
		_, _ = tc.client.AbortMultipartUpload(abortCtx, &s3.AbortMultipartUploadInput{
			Bucket:   aws.String(dst.Bucket),
			Key:      aws.String(dst.Key),
			UploadId: aws.String(uploadID),
		})
	}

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
		if tc.checksumAlgorithm != "" {
			partInput.ChecksumAlgorithm = tc.checksumAlgorithm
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
		abort()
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
			abort()
			return fmt.Errorf("read stdin: %w", rerr)
		}
		if total > 0 {
			if err := uploadPart(partNum, buf[:total]); err != nil {
				abort()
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
	if tc.checksumAlgorithm != "" && createResp.ChecksumType != "" {
		completeInput.ChecksumType = createResp.ChecksumType
	}
	completeResp, err := tc.client.CompleteMultipartUpload(tc.ctx, completeInput)
	if err != nil {
		abort()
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
		if err := tc.downloadToWriter(srcURI, tc.out); err != nil {
			return err
		}
		if tc.deleteSrc {
			return tc.deleteS3Object(srcURI)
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
	if err := tc.downloadToLocalFile(srcURI, targetPath); err != nil {
		return err
	}
	if tc.deleteSrc {
		return tc.deleteS3Object(srcURI)
	}
	return nil
}

func (tc *s3TransferContext) transferS3PrefixToLocalDir(srcURI S3URI, dstDir string) error {
	cleanDst := filepath.Clean(dstDir)
	if err := os.MkdirAll(cleanDst, 0o750); err != nil {
		return fmt.Errorf("create destination directory %s: %w", cleanDst, err)
	}
	dstRoot, err := os.OpenRoot(cleanDst)
	if err != nil {
		return fmt.Errorf("open destination directory %s: %w", cleanDst, err)
	}
	defer func() { _ = dstRoot.Close() }()

	basePrefix := normalizeDirPrefix(srcURI.Key)
	input := &s3.ListObjectsV2Input{Bucket: aws.String(srcURI.Bucket)}
	if basePrefix != "" {
		input.Prefix = aws.String(basePrefix)
	}

	paginator := s3.NewListObjectsV2Paginator(tc.client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(tc.ctx)
		if err != nil {
			return formatS3ErrorValue(err)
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
			safeRel, err := safeLocalRelPath(rel)
			if err != nil {
				return err
			}
			objURI := S3URI{Bucket: srcURI.Bucket, Key: key}
			if err := tc.downloadToRootFile(dstRoot, objURI, safeRel, filepath.Join(cleanDst, safeRel)); err != nil {
				return err
			}
			if tc.deleteSrc {
				if err := tc.deleteS3Object(objURI); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (tc *s3TransferContext) downloadToRootFile(root *os.Root, src S3URI, relPath, displayPath string) error {
	parentRel := filepath.Dir(relPath)
	if parentRel != "." && parentRel != "" {
		if err := root.MkdirAll(parentRel, 0o750); err != nil {
			return fmt.Errorf("create destination subdirectory for %s: %w", displayPath, err)
		}
	}
	if info, err := root.Lstat(relPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %s", displayPath)
		}
		if info.IsDir() {
			return fmt.Errorf("refusing to overwrite directory %s with object %s", displayPath, src.String())
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat destination %s: %w", displayPath, err)
	}

	getInput := &s3.GetObjectInput{
		Bucket: aws.String(src.Bucket),
		Key:    aws.String(src.Key),
	}
	tc.applyGetObjectOptions(getInput)
	resp, err := tc.client.GetObject(tc.ctx, getInput)
	if err != nil {
		return formatS3ErrorValue(err)
	}
	defer func() { _ = resp.Body.Close() }()

	tmpFile, tmpRel, err := createRootTempFile(root, parentRel)
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", displayPath, err)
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
		return fmt.Errorf("write %s: %w", displayPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close %s: %w", displayPath, err)
	}
	if err := root.Rename(tmpRel, relPath); err != nil {
		return fmt.Errorf("move downloaded file to %s: %w", displayPath, err)
	}
	cleanupTmp = false
	tc.recordTransfer(src.String(), displayPath, n, true, aws.ToString(resp.ETag), aws.ToString(resp.VersionId))
	return nil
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
	resp, err := tc.client.GetObject(tc.ctx, input)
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
	resp, err := tc.client.GetObject(tc.ctx, input)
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
	return tc.transferSingleS3Object(srcURI, targetURI, 0, false)
}

func (tc *s3TransferContext) transferS3PrefixToS3(srcURI, dstURI S3URI) error {
	srcBase := normalizeDirPrefix(srcURI.Key)
	dstPrefix := dstURI.Key
	if dstPrefix != "" && !strings.HasSuffix(dstPrefix, "/") {
		dstPrefix += "/"
	}
	if srcURI.Bucket == dstURI.Bucket &&
		(srcBase == "" || dstPrefix == srcBase || strings.HasPrefix(dstPrefix, srcBase)) {
		return usageErrorf("cannot recursively transfer %s into overlapping destination %s", srcURI.String(), dstURI.String())
	}

	input := &s3.ListObjectsV2Input{Bucket: aws.String(srcURI.Bucket)}
	if srcBase != "" {
		input.Prefix = aws.String(srcBase)
	}

	paginator := s3.NewListObjectsV2Paginator(tc.client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(tc.ctx)
		if err != nil {
			return formatS3ErrorValue(err)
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
			}
			from := S3URI{Bucket: srcURI.Bucket, Key: key}
			to := S3URI{Bucket: dstURI.Bucket, Key: dstKey}
			if err := tc.transferSingleS3Object(from, to, aws.ToInt64(obj.Size), obj.Size != nil); err != nil {
				return err
			}
		}
	}
	return nil
}

func (tc *s3TransferContext) probeS3ObjectMeta(dst S3URI, versionID string) (size int64, hasSize bool, etag, vid string) {
	input := &s3.HeadObjectInput{
		Bucket: aws.String(dst.Bucket),
		Key:    aws.String(dst.Key),
	}
	if versionID != "" {
		input.VersionId = aws.String(versionID)
	}
	applyHeadObjectSSEC(input, tc.sseCustomerKey)
	resp, err := tc.client.HeadObject(tc.ctx, input)
	if err != nil {
		return 0, false, "", ""
	}
	if resp.ContentLength != nil {
		size = *resp.ContentLength
		hasSize = true
	}
	return size, hasSize, strings.Trim(aws.ToString(resp.ETag), "\""), aws.ToString(resp.VersionId)
}

func (tc *s3TransferContext) transferSingleS3Object(src, dst S3URI, knownSize int64, hasKnownSize bool) error {
	if tc.deleteSrc && src.Bucket == dst.Bucket && !tc.renameUnsupported {
		etag, err := tc.renameS3Object(src.Bucket, src.Key, dst.Key)
		if err == nil {
			size, hasSize, resolvedETag, vid := tc.resolveTransferredS3Meta(dst, knownSize, hasKnownSize, etag, "")
			tc.recordTransfer(src.String(), dst.String(), size, hasSize, resolvedETag, vid)
			return nil
		}
		if !isInvalidBucketStateError(err) {
			return err
		}
		tc.renameUnsupported = true
	}
	etag, vid, err := tc.copyS3Object(src, dst)
	if err != nil {
		return err
	}
	if tc.deleteSrc {
		if err := tc.deleteS3Object(src); err != nil {
			return err
		}
	}
	size, hasSize, resolvedETag, resolvedVID := tc.resolveTransferredS3Meta(dst, knownSize, hasKnownSize, etag, vid)
	tc.recordTransfer(src.String(), dst.String(), size, hasSize, resolvedETag, resolvedVID)
	return nil
}

func (tc *s3TransferContext) resolveTransferredS3Meta(dst S3URI, knownSize int64, hasKnownSize bool, etag, vid string) (int64, bool, string, string) {
	size, hasSize := knownSize, hasKnownSize
	if !hasSize || etag == "" {
		pSize, pHasSize, pETag, pVID := tc.probeS3ObjectMeta(dst, vid)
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

func (tc *s3TransferContext) copyS3Object(src, dst S3URI) (string, string, error) {
	copySrc := encodeCopySource(src.Bucket, src.Key)
	if tc.versionID != "" {
		copySrc += "?versionId=" + encodeS3Segment(tc.versionID)
	}
	input := &s3.CopyObjectInput{
		Bucket:     aws.String(dst.Bucket),
		Key:        aws.String(dst.Key),
		CopySource: aws.String(copySrc),
	}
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
	resp, err := tc.client.CopyObject(tc.ctx, input)
	if err != nil {
		return "", "", formatS3ErrorValue(err)
	}
	var etag string
	if resp.CopyObjectResult != nil {
		etag = strings.Trim(aws.ToString(resp.CopyObjectResult.ETag), "\"")
	}
	return etag, aws.ToString(resp.VersionId), nil
}

func (tc *s3TransferContext) deleteS3Object(target S3URI) error {
	_, err := tc.client.DeleteObject(tc.ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(target.Bucket),
		Key:    aws.String(target.Key),
	})
	if err != nil {
		return formatS3ErrorValue(err)
	}
	return nil
}

// renameS3Object invokes SnowyS3's atomic same-bucket RenameObject operation:
// `PUT /{bucket}/{dstKey}?renameObject` with `x-amz-rename-source` signed with SigV4.
func (tc *s3TransferContext) renameS3Object(bucket, srcKey, dstKey string) (string, error) {
	encodedDstPath := "/" + encodeS3Segment(bucket) + "/" + encodeS3Path(dstKey)
	rawURL := tc.cfg.Addr + encodedDstPath + "?renameObject"

	req, err := http.NewRequestWithContext(tc.ctx, http.MethodPut, rawURL, http.NoBody)
	if err != nil {
		return "", fmt.Errorf("build rename request: %w", err)
	}
	req.URL.RawPath = encodedDstPath
	req.Header.Set("x-amz-rename-source", encodeS3Path(srcKey))
	req.Header.Set("x-amz-content-sha256", emptyPayloadSHA256)

	if err := signS3HTTPRequest(tc.ctx, tc.cfg, req, emptyPayloadSHA256); err != nil {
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
