package cli

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/spf13/cobra"
)

const (
	s3MaxPresignTTL   = 7 * 24 * time.Hour
	s3DeleteBatchSize = 1000
)

// S3URI represents a parsed `s3://<bucket>[/<key>]` URI.
type S3URI struct {
	Bucket string
	Key    string
}

// String formats the URI back into `s3://<bucket>` or `s3://<bucket>/<key>`.
func (u S3URI) String() string {
	if u.Key == "" {
		return "s3://" + u.Bucket
	}
	return "s3://" + u.Bucket + "/" + u.Key
}

// IsS3URI reports whether raw starts with the explicit `s3://` scheme.
func IsS3URI(raw string) bool {
	return strings.HasPrefix(raw, "s3://")
}

// ParseS3URI parses an explicit `s3://<bucket>[/<key>]` URI.
func ParseS3URI(raw string) (S3URI, error) {
	if !IsS3URI(raw) {
		return S3URI{}, usageErrorf("invalid S3 URI %q: must start with s3://", raw)
	}
	rest := strings.TrimPrefix(raw, "s3://")
	bucket, key, _ := strings.Cut(rest, "/")
	if bucket == "" || bucket == "." || bucket == ".." || strings.ContainsAny(bucket, " \t\r\n") {
		return S3URI{}, usageErrorf("invalid S3 URI %q: missing or invalid bucket name", raw)
	}
	return S3URI{Bucket: bucket, Key: key}, nil
}

// ParseS3ObjectURI parses an `s3://<bucket>/<key>` URI that must include a non-empty object key.
func ParseS3ObjectURI(raw string) (S3URI, error) {
	u, err := ParseS3URI(raw)
	if err != nil {
		return S3URI{}, err
	}
	if u.Key == "" {
		return S3URI{}, usageErrorf("invalid S3 object URI %q: missing object key", raw)
	}
	return u, nil
}

type s3Runtime struct {
	flags *s3FlagValues
}

func (r *s3Runtime) connect(cmd *cobra.Command) (S3ClientConfig, *s3.Client, func(), error) {
	cfg, err := ResolveS3ClientConfig(cmd.Flags(), r.flags, lookupEnv(cmd))
	if err != nil {
		return S3ClientConfig{}, nil, nil, err
	}
	client, hc, err := newS3Client(cmd.Context(), cfg)
	if err != nil {
		return S3ClientConfig{}, nil, nil, err
	}
	return cfg, client, hc.CloseIdleConnections, nil
}

func (r *s3Runtime) connectWithHTTP(cmd *cobra.Command) (S3ClientConfig, *s3.Client, *httpClientCloser, error) {
	cfg, err := ResolveS3ClientConfig(cmd.Flags(), r.flags, lookupEnv(cmd))
	if err != nil {
		return S3ClientConfig{}, nil, nil, err
	}
	client, hc, err := newS3Client(cmd.Context(), cfg)
	if err != nil {
		return S3ClientConfig{}, nil, nil, err
	}
	return cfg, client, &httpClientCloser{client: hc}, nil
}

// newS3Cmd constructs the `snowy s3` data-plane command group.
func newS3Cmd() *cobra.Command {
	flags := &s3FlagValues{}
	rt := &s3Runtime{flags: flags}

	cmd := &cobra.Command{
		Use:   "s3",
		Short: "Run S3 object operations against SnowyS3",
		Long: "Run S3 object operations against SnowyS3 using S3 SigV4 access keys.\n\n" +
			"Credentials resolve in precedence: --access-key/--secret-key/--session-token flags,\n" +
			"SNOWY_* environment variables, explicit/active profile in profiles.yaml, then AWS_*\n" +
			"environment variables as a final fallback. ~/.aws/* files and EC2 IMDS are always disabled.",
		Example: "  snowy s3 ls s3://backups/\n" +
			"  snowy s3 cp ./archive.tar.gz s3://backups/archive.tar.gz\n" +
			"  snowy s3 stat s3://backups/archive.tar.gz -o json\n" +
			"  snowy s3 presign s3://backups/archive.tar.gz --ttl 15m",
	}
	flags.bind(cmd.PersistentFlags())
	_ = cmd.RegisterFlagCompletionFunc("profile", completeProfileNames)
	_ = cmd.RegisterFlagCompletionFunc("output", completeOutputFormats)
	registerNoFileFlagCompletions(cmd, "addr", "access-key", "secret-key", "session-token")
	markCACertFlagFilename(cmd, true)

	cmd.AddCommand(
		newS3LsCmd(rt),
		newS3CpCmd(rt),
		newS3MvCmd(rt),
		newS3StatCmd(rt),
		newS3RmCmd(rt),
		newS3TagCmd(rt),
		newS3LockCmd(rt),
		newS3PresignCmd(rt),
	)
	return cmd
}

type s3BucketListItem struct {
	Name    string `json:"name" yaml:"name"`
	Created string `json:"created" yaml:"created"`
}

type s3ObjectListItem struct {
	Key               string `json:"key" yaml:"key"`
	Type              string `json:"type" yaml:"type"`
	Size              int64  `json:"size" yaml:"size"`
	Modified          string `json:"modified,omitempty" yaml:"modified,omitempty"`
	ETag              string `json:"etag,omitempty" yaml:"etag,omitempty"`
	ChecksumAlgorithm string `json:"checksum_algorithm,omitempty" yaml:"checksum_algorithm,omitempty"`
	ChecksumType      string `json:"checksum_type,omitempty" yaml:"checksum_type,omitempty"`
}

type s3VersionListItem struct {
	Key               string `json:"key" yaml:"key"`
	Type              string `json:"type" yaml:"type"`
	VersionID         string `json:"version_id,omitempty" yaml:"version_id,omitempty"`
	IsLatest          bool   `json:"is_latest,omitempty" yaml:"is_latest,omitempty"`
	IsDeleteMarker    bool   `json:"is_delete_marker,omitempty" yaml:"is_delete_marker,omitempty"`
	Size              int64  `json:"size,omitempty" yaml:"size,omitempty"`
	Modified          string `json:"modified,omitempty" yaml:"modified,omitempty"`
	ETag              string `json:"etag,omitempty" yaml:"etag,omitempty"`
	ChecksumAlgorithm string `json:"checksum_algorithm,omitempty" yaml:"checksum_algorithm,omitempty"`
	ChecksumType      string `json:"checksum_type,omitempty" yaml:"checksum_type,omitempty"`
}

type s3StatResult struct {
	Bucket                    string            `json:"bucket" yaml:"bucket"`
	Key                       string            `json:"key" yaml:"key"`
	VersionID                 string            `json:"version_id,omitempty" yaml:"version_id,omitempty"`
	Size                      int64             `json:"size" yaml:"size"`
	ETag                      string            `json:"etag" yaml:"etag"`
	ContentType               string            `json:"content_type" yaml:"content_type"`
	CacheControl              string            `json:"cache_control,omitempty" yaml:"cache_control,omitempty"`
	ContentDisposition        string            `json:"content_disposition,omitempty" yaml:"content_disposition,omitempty"`
	ContentEncoding           string            `json:"content_encoding,omitempty" yaml:"content_encoding,omitempty"`
	ContentLanguage           string            `json:"content_language,omitempty" yaml:"content_language,omitempty"`
	Expires                   string            `json:"expires,omitempty" yaml:"expires,omitempty"`
	LastModified              string            `json:"last_modified" yaml:"last_modified"`
	Expiration                string            `json:"expiration,omitempty" yaml:"expiration,omitempty"`
	WebsiteRedirectLocation   string            `json:"website_redirect_location,omitempty" yaml:"website_redirect_location,omitempty"`
	ChecksumAlgorithm         string            `json:"checksum_algorithm,omitempty" yaml:"checksum_algorithm,omitempty"`
	ChecksumType              string            `json:"checksum_type,omitempty" yaml:"checksum_type,omitempty"`
	ChecksumValue             string            `json:"checksum_value,omitempty" yaml:"checksum_value,omitempty"`
	PartsCount                int32             `json:"parts_count,omitempty" yaml:"parts_count,omitempty"`
	TagCount                  int32             `json:"tag_count,omitempty" yaml:"tag_count,omitempty"`
	ObjectLockMode            string            `json:"object_lock_mode,omitempty" yaml:"object_lock_mode,omitempty"`
	ObjectLockRetainUntilDate string            `json:"object_lock_retain_until_date,omitempty" yaml:"object_lock_retain_until_date,omitempty"`
	ObjectLockLegalHoldStatus string            `json:"object_lock_legal_hold_status,omitempty" yaml:"object_lock_legal_hold_status,omitempty"`
	SSEAlgorithm              string            `json:"sse_algorithm,omitempty" yaml:"sse_algorithm,omitempty"`
	SSECustomerAlgorithm      string            `json:"sse_customer_algorithm,omitempty" yaml:"sse_customer_algorithm,omitempty"`
	SSECustomerKeyMD5         string            `json:"sse_customer_key_md5,omitempty" yaml:"sse_customer_key_md5,omitempty"`
	Metadata                  map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty"`
}

type s3DeletedItem struct {
	Key       string `json:"key" yaml:"key"`
	VersionID string `json:"version_id,omitempty" yaml:"version_id,omitempty"`
}

type s3RmBatchResult struct {
	Deleted bool            `json:"deleted" yaml:"deleted"`
	Bucket  string          `json:"bucket" yaml:"bucket"`
	Prefix  string          `json:"prefix,omitempty" yaml:"prefix,omitempty"`
	Count   int             `json:"count" yaml:"count"`
	Items   []s3DeletedItem `json:"items" yaml:"items"`
}

type s3PresignResult struct {
	URL       string `json:"url" yaml:"url"`
	Method    string `json:"method" yaml:"method"`
	Bucket    string `json:"bucket" yaml:"bucket"`
	Key       string `json:"key" yaml:"key"`
	ExpiresIn string `json:"expires_in" yaml:"expires_in"`
}

func newS3LsCmd(rt *s3Runtime) *cobra.Command {
	var (
		recursive bool
		versions  bool
	)

	cmd := &cobra.Command{
		Use:     "ls [s3://<bucket>[/<prefix>]]",
		Aliases: []string{"list"},
		Short:   "List buckets or objects under an S3 URI",
		Long:    "List accessible S3 buckets (with no arguments) or list objects/versions under an s3:// URI.",
		Example: "  snowy s3 ls\n" +
			"  snowy s3 ls s3://docs/guides/ -r\n" +
			"  snowy s3 ls --versions s3://backups/ -o json",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			if versions && len(args) == 0 {
				return usageError("--versions requires an s3://<bucket>[/<prefix>] URI")
			}
			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			if len(args) == 0 {
				return runS3LsBuckets(cmd, client, format)
			}
			uri, err := ParseS3URI(args[0])
			if err != nil {
				return err
			}
			if versions {
				return runS3LsVersions(cmd, client, uri, recursive, format)
			}
			return runS3LsObjects(cmd, client, uri, recursive, format)
		},
	}
	cmd.Flags().BoolVarP(&recursive, "recursive", "r", false, "List objects recursively without '/' delimiter")
	cmd.Flags().BoolVar(&versions, "versions", false, "List all object versions and delete markers")
	return cmd
}

func runS3LsBuckets(cmd *cobra.Command, client *s3.Client, format OutputFormat) error {
	resp, err := client.ListBuckets(cmd.Context(), &s3.ListBucketsInput{})
	if err != nil {
		return formatS3ErrorValue(err)
	}

	items := make([]s3BucketListItem, 0, len(resp.Buckets))
	for _, b := range resp.Buckets {
		created := ""
		if b.CreationDate != nil {
			created = b.CreationDate.UTC().Format(time.RFC3339)
		}
		items = append(items, s3BucketListItem{
			Name:    aws.ToString(b.Name),
			Created: created,
		})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })

	if len(items) == 0 {
		return WriteEmptyList(cmd, format, "buckets")
	}
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, items)
	}
	if isQuiet(cmd) {
		ids := make([]string, len(items))
		for i, item := range items {
			ids[i] = item.Name
		}
		return WriteQuietList(cmd.OutOrStdout(), ids)
	}

	rows := make([][]string, len(items))
	for i, item := range items {
		rows[i] = []string{item.Name, FormatTimestamp(item.Created)}
	}
	return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"NAME", "CREATED"}, rows)
}

func runS3LsObjects(cmd *cobra.Command, client *s3.Client, uri S3URI, recursive bool, format OutputFormat) error {
	input := &s3.ListObjectsV2Input{
		Bucket: aws.String(uri.Bucket),
	}
	if uri.Key != "" {
		input.Prefix = aws.String(uri.Key)
	}
	if !recursive {
		input.Delimiter = aws.String("/")
	}

	items := make([]s3ObjectListItem, 0)
	paginator := s3.NewListObjectsV2Paginator(client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(cmd.Context())
		if err != nil {
			return formatS3ErrorValue(err)
		}
		for _, cp := range page.CommonPrefixes {
			items = append(items, s3ObjectListItem{
				Key:  aws.ToString(cp.Prefix),
				Type: "prefix",
			})
		}
		for _, obj := range page.Contents {
			modified := ""
			if obj.LastModified != nil {
				modified = obj.LastModified.UTC().Format(time.RFC3339)
			}
			items = append(items, s3ObjectListItem{
				Key:               aws.ToString(obj.Key),
				Type:              "object",
				Size:              aws.ToInt64(obj.Size),
				Modified:          modified,
				ETag:              strings.Trim(aws.ToString(obj.ETag), "\""),
				ChecksumAlgorithm: joinChecksumAlgorithms(obj.ChecksumAlgorithm),
				ChecksumType:      string(obj.ChecksumType),
			})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Key != items[j].Key {
			return items[i].Key < items[j].Key
		}
		return items[i].Type < items[j].Type
	})

	if len(items) == 0 {
		return WriteEmptyList(cmd, format, "objects")
	}
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, items)
	}
	if isQuiet(cmd) {
		ids := make([]string, len(items))
		for i, item := range items {
			ids[i] = sanitizeDisplayText(item.Key)
		}
		return WriteQuietList(cmd.OutOrStdout(), ids)
	}

	rows := make([][]string, len(items))
	for i, item := range items {
		displayKey := sanitizeDisplayText(item.Key)
		if item.Type == "prefix" {
			rows[i] = []string{displayKey, "PRE", "-"}
			continue
		}
		rows[i] = []string{displayKey, FormatIECBytes(item.Size), FormatTimestamp(item.Modified)}
	}
	return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"KEY", "SIZE", "MODIFIED"}, rows)
}

func runS3LsVersions(cmd *cobra.Command, client *s3.Client, uri S3URI, recursive bool, format OutputFormat) error {
	items, err := collectS3VersionItems(cmd.Context(), client, uri, recursive)
	if err != nil {
		return err
	}
	sortS3VersionItems(items)
	return renderS3VersionItems(cmd, format, items)
}

func collectS3VersionItems(ctx context.Context, client *s3.Client, uri S3URI, recursive bool) ([]s3VersionListItem, error) {
	input := &s3.ListObjectVersionsInput{
		Bucket: aws.String(uri.Bucket),
	}
	if uri.Key != "" {
		input.Prefix = aws.String(uri.Key)
	}
	if !recursive {
		input.Delimiter = aws.String("/")
	}

	items := make([]s3VersionListItem, 0)
	paginator := s3.NewListObjectVersionsPaginator(client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, formatS3ErrorValue(err)
		}
		items = appendS3VersionPage(items, page)
	}
	return items, nil
}

func appendS3VersionPage(items []s3VersionListItem, page *s3.ListObjectVersionsOutput) []s3VersionListItem {
	for _, cp := range page.CommonPrefixes {
		items = append(items, s3VersionListItem{Key: aws.ToString(cp.Prefix), Type: "prefix"})
	}
	for _, v := range page.Versions {
		modified := ""
		if v.LastModified != nil {
			modified = v.LastModified.UTC().Format(time.RFC3339)
		}
		items = append(items, s3VersionListItem{
			Key:               aws.ToString(v.Key),
			Type:              "version",
			VersionID:         aws.ToString(v.VersionId),
			IsLatest:          aws.ToBool(v.IsLatest),
			Size:              aws.ToInt64(v.Size),
			Modified:          modified,
			ETag:              strings.Trim(aws.ToString(v.ETag), "\""),
			ChecksumAlgorithm: joinChecksumAlgorithms(v.ChecksumAlgorithm),
			ChecksumType:      string(v.ChecksumType),
		})
	}
	for _, dm := range page.DeleteMarkers {
		modified := ""
		if dm.LastModified != nil {
			modified = dm.LastModified.UTC().Format(time.RFC3339)
		}
		items = append(items, s3VersionListItem{
			Key:            aws.ToString(dm.Key),
			Type:           "delete_marker",
			VersionID:      aws.ToString(dm.VersionId),
			IsLatest:       aws.ToBool(dm.IsLatest),
			IsDeleteMarker: true,
			Modified:       modified,
		})
	}
	return items
}

func sortS3VersionItems(items []s3VersionListItem) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Key != items[j].Key {
			return items[i].Key < items[j].Key
		}
		if items[i].Type == "prefix" || items[j].Type == "prefix" {
			return items[i].Type == "prefix"
		}
		if items[i].IsLatest != items[j].IsLatest {
			return items[i].IsLatest
		}
		if items[i].Modified != items[j].Modified {
			return items[i].Modified > items[j].Modified
		}
		return items[i].VersionID < items[j].VersionID
	})
}

func renderS3VersionItems(cmd *cobra.Command, format OutputFormat, items []s3VersionListItem) error {
	if len(items) == 0 {
		return WriteEmptyList(cmd, format, "object versions")
	}
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, items)
	}
	if isQuiet(cmd) {
		ids := make([]string, len(items))
		for i, item := range items {
			if item.VersionID != "" {
				ids[i] = sanitizeDisplayText(item.Key) + "\t" + sanitizeDisplayText(item.VersionID)
			} else {
				ids[i] = sanitizeDisplayText(item.Key)
			}
		}
		return WriteQuietList(cmd.OutOrStdout(), ids)
	}

	rows := make([][]string, len(items))
	for i, item := range items {
		displayKey := sanitizeDisplayText(item.Key)
		if item.Type == "prefix" {
			rows[i] = []string{displayKey, "-", "-", "PRE", "-"}
			continue
		}
		displayVID := displayOrDash(item.VersionID)
		if item.IsDeleteMarker {
			rows[i] = []string{displayKey, displayVID, strconv.FormatBool(item.IsLatest), "[DELETE MARKER]", FormatTimestamp(item.Modified)}
			continue
		}
		rows[i] = []string{displayKey, displayVID, strconv.FormatBool(item.IsLatest), FormatIECBytes(item.Size), FormatTimestamp(item.Modified)}
	}
	return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"KEY", "VERSION_ID", "LATEST", "SIZE", "MODIFIED"}, rows)
}

func joinChecksumAlgorithms(algs []types.ChecksumAlgorithm) string {
	if len(algs) == 0 {
		return ""
	}
	if len(algs) == 1 {
		return string(algs[0])
	}
	parts := make([]string, 0, len(algs))
	for _, a := range algs {
		if s := string(a); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, ",")
}

func newS3StatCmd(rt *s3Runtime) *cobra.Command {
	var (
		versionID   string
		sseCKey     string
		sseCKeyFile string
	)

	cmd := &cobra.Command{
		Use:     "stat s3://<bucket>/<key>",
		Aliases: []string{"head"},
		Short:   "Show metadata for an S3 object",
		Long: "Issue HeadObject (with x-amz-checksum-mode: ENABLED) and print size, ETag,\n" +
			"content type, HTTP metadata headers, lifecycle expiration, website redirect,\n" +
			"checksums, Object Lock, SSE metadata, and custom user metadata.",
		Example: "  snowy s3 stat s3://docs/guide.pdf\n" +
			"  snowy s3 stat s3://docs/guide.pdf --version-id <id> -o json\n" +
			"  snowy s3 stat s3://vault/secret.bin --sse-c-key-file ./key.bin",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uri, err := ParseS3ObjectURI(args[0])
			if err != nil {
				return err
			}
			sseCustomerKey, err := parseSSECKeyInput(
				"--sse-c-key", "--sse-c-key-file",
				cmd.Flags().Changed("sse-c-key"), sseCKey,
				cmd.Flags().Changed("sse-c-key-file"), sseCKeyFile,
			)
			if err != nil {
				return err
			}
			defer sseCustomerKey.Clear()

			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			input := &s3.HeadObjectInput{
				Bucket:       aws.String(uri.Bucket),
				Key:          aws.String(uri.Key),
				ChecksumMode: types.ChecksumModeEnabled,
			}
			if trimmedVID := strings.TrimSpace(versionID); trimmedVID != "" {
				input.VersionId = aws.String(trimmedVID)
			}
			applyHeadObjectSSEC(input, sseCustomerKey)

			resp, err := client.HeadObject(cmd.Context(), input)
			if err != nil {
				return formatS3ErrorValue(err)
			}

			lastMod := ""
			if resp.LastModified != nil {
				lastMod = resp.LastModified.UTC().Format(time.RFC3339)
			}
			etag := strings.Trim(aws.ToString(resp.ETag), "\"")
			csAlg, csType, csVal := extractHeadObjectChecksum(resp)
			partsCount := resolveStatPartsCount(cmd.Context(), client, uri, input.VersionId, sseCustomerKey, resp, etag, csType)
			var lockRetainUntil string
			if resp.ObjectLockRetainUntilDate != nil {
				lockRetainUntil = resp.ObjectLockRetainUntilDate.UTC().Format(time.RFC3339)
			}

			res := s3StatResult{
				Bucket:                    uri.Bucket,
				Key:                       uri.Key,
				VersionID:                 aws.ToString(resp.VersionId),
				Size:                      aws.ToInt64(resp.ContentLength),
				ETag:                      etag,
				ContentType:               aws.ToString(resp.ContentType),
				CacheControl:              aws.ToString(resp.CacheControl),
				ContentDisposition:        aws.ToString(resp.ContentDisposition),
				ContentEncoding:           aws.ToString(resp.ContentEncoding),
				ContentLanguage:           aws.ToString(resp.ContentLanguage),
				Expires:                   aws.ToString(resp.ExpiresString),
				LastModified:              lastMod,
				Expiration:                aws.ToString(resp.Expiration),
				WebsiteRedirectLocation:   aws.ToString(resp.WebsiteRedirectLocation),
				ChecksumAlgorithm:         csAlg,
				ChecksumType:              csType,
				ChecksumValue:             csVal,
				PartsCount:                partsCount,
				TagCount:                  aws.ToInt32(resp.TagCount),
				ObjectLockMode:            string(resp.ObjectLockMode),
				ObjectLockRetainUntilDate: lockRetainUntil,
				ObjectLockLegalHoldStatus: string(resp.ObjectLockLegalHoldStatus),
				SSEAlgorithm:              string(resp.ServerSideEncryption),
				SSECustomerAlgorithm:      aws.ToString(resp.SSECustomerAlgorithm),
				SSECustomerKeyMD5:         aws.ToString(resp.SSECustomerKeyMD5),
				Metadata:                  resp.Metadata,
			}

			if format != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), format, res)
			}
			if isQuiet(cmd) {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), sanitizeDisplayText(uri.String()))
				return err
			}
			return writeS3StatTable(cmd, res)
		},
	}

	cmd.Flags().StringVar(&versionID, "version-id", "", "Inspect a specific object version ID")
	cmd.Flags().StringVar(&sseCKey, "sse-c-key", "", "Base64-encoded 32-byte AES-256 customer key for SSE-C (prefer --sse-c-key-file to avoid process-list exposure)")
	cmd.Flags().StringVar(&sseCKeyFile, "sse-c-key-file", "", "Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for SSE-C")
	_ = cmd.MarkFlagFilename("sse-c-key-file")
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	registerNoFileFlagCompletions(cmd, "sse-c-key")
	return cmd
}

func extractHeadObjectChecksum(resp *s3.HeadObjectOutput) (alg, checksumType, value string) {
	if resp == nil {
		return "", "", ""
	}
	switch {
	case aws.ToString(resp.ChecksumCRC32) != "":
		alg, value = string(types.ChecksumAlgorithmCrc32), aws.ToString(resp.ChecksumCRC32)
	case aws.ToString(resp.ChecksumCRC32C) != "":
		alg, value = string(types.ChecksumAlgorithmCrc32c), aws.ToString(resp.ChecksumCRC32C)
	case aws.ToString(resp.ChecksumSHA1) != "":
		alg, value = string(types.ChecksumAlgorithmSha1), aws.ToString(resp.ChecksumSHA1)
	case aws.ToString(resp.ChecksumSHA256) != "":
		alg, value = string(types.ChecksumAlgorithmSha256), aws.ToString(resp.ChecksumSHA256)
	case aws.ToString(resp.ChecksumCRC64NVME) != "":
		alg, value = string(types.ChecksumAlgorithmCrc64nvme), aws.ToString(resp.ChecksumCRC64NVME)
	}
	if alg != "" {
		checksumType = string(resp.ChecksumType)
	}
	return alg, checksumType, value
}

func shouldProbePartsCount(etag, checksumType string) bool {
	if checksumType == string(types.ChecksumTypeComposite) {
		return true
	}
	_, suffix, ok := strings.Cut(etag, "-")
	if !ok || suffix == "" {
		return false
	}
	n, err := strconv.Atoi(suffix)
	return err == nil && n > 0
}

func resolveStatPartsCount(
	ctx context.Context,
	client *s3.Client,
	uri S3URI,
	requestedVersionID *string,
	sseCustomerKey *cliSSECustomerKey,
	headResp *s3.HeadObjectOutput,
	etag, checksumType string,
) int32 {
	if n := aws.ToInt32(headResp.PartsCount); n > 0 {
		return n
	}
	if !shouldProbePartsCount(etag, checksumType) {
		return 0
	}
	partInput := &s3.HeadObjectInput{
		Bucket:     aws.String(uri.Bucket),
		Key:        aws.String(uri.Key),
		PartNumber: aws.Int32(1),
	}
	if requestedVersionID != nil {
		partInput.VersionId = requestedVersionID
	} else if aws.ToString(headResp.VersionId) != "" {
		partInput.VersionId = headResp.VersionId
	}
	applyHeadObjectSSEC(partInput, sseCustomerKey)
	partResp, err := client.HeadObject(ctx, partInput)
	if err != nil {
		return 0
	}
	return aws.ToInt32(partResp.PartsCount)
}

func displayOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return sanitizeDisplayText(s)
}

func appendOptionalDisplayPairs(pairs [][2]string, fields [][2]string) [][2]string {
	for _, f := range fields {
		if f[1] != "" {
			pairs = append(pairs, [2]string{f[0], sanitizeDisplayText(f[1])})
		}
	}
	return pairs
}

func writeS3StatTable(cmd *cobra.Command, res s3StatResult) error {
	pairs := [][2]string{
		{"BUCKET", sanitizeDisplayText(res.Bucket)},
		{"KEY", sanitizeDisplayText(res.Key)},
	}
	if res.VersionID != "" {
		pairs = append(pairs, [2]string{"VERSION_ID", sanitizeDisplayText(res.VersionID)})
	}
	pairs = append(pairs,
		[2]string{"SIZE", FormatIECBytes(res.Size)},
		[2]string{"ETAG", displayOrDash(res.ETag)},
		[2]string{"CONTENT_TYPE", displayOrDash(res.ContentType)},
		[2]string{"LAST_MODIFIED", sanitizeDisplayText(FormatTimestamp(res.LastModified))},
	)
	pairs = appendOptionalDisplayPairs(pairs, [][2]string{
		{"CACHE_CONTROL", res.CacheControl},
		{"CONTENT_DISPOSITION", res.ContentDisposition},
		{"CONTENT_ENCODING", res.ContentEncoding},
		{"CONTENT_LANGUAGE", res.ContentLanguage},
		{"EXPIRES", res.Expires},
		{"EXPIRATION", res.Expiration},
		{"WEBSITE_REDIRECT_LOCATION", res.WebsiteRedirectLocation},
		{"CHECKSUM_ALGORITHM", res.ChecksumAlgorithm},
		{"CHECKSUM_TYPE", res.ChecksumType},
		{"CHECKSUM_VALUE", res.ChecksumValue},
	})
	if res.PartsCount > 0 {
		pairs = append(pairs, [2]string{"PARTS_COUNT", strconv.FormatInt(int64(res.PartsCount), 10)})
	}
	if res.TagCount > 0 {
		pairs = append(pairs, [2]string{"TAG_COUNT", strconv.FormatInt(int64(res.TagCount), 10)})
	}
	pairs = appendOptionalDisplayPairs(pairs, [][2]string{
		{"OBJECT_LOCK_MODE", res.ObjectLockMode},
		{"OBJECT_LOCK_RETAIN_UNTIL", res.ObjectLockRetainUntilDate},
		{"OBJECT_LOCK_LEGAL_HOLD", res.ObjectLockLegalHoldStatus},
		{"SSE_ALGORITHM", res.SSEAlgorithm},
		{"SSE_CUSTOMER_ALGORITHM", res.SSECustomerAlgorithm},
		{"SSE_CUSTOMER_KEY_MD5", res.SSECustomerKeyMD5},
	})
	if len(res.Metadata) > 0 {
		keys := make([]string, 0, len(res.Metadata))
		for k := range res.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			pairs = append(pairs, [2]string{"METADATA_" + strings.ToUpper(sanitizeDisplayText(k)), sanitizeDisplayText(res.Metadata[k])})
		}
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), pairs)
}

func sanitizeDisplayText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func newS3RmCmd(rt *s3Runtime) *cobra.Command {
	var (
		recursive        bool
		allVersions      bool
		versionID        string
		bypassGovernance bool
		yes              bool
	)

	cmd := &cobra.Command{
		Use:     "rm s3://<bucket>[/<key>]",
		Aliases: []string{"delete"},
		Short:   "Delete S3 objects, versions, or prefixes",
		Long: "Delete an S3 object or version, or pass --recursive / --all-versions (guarded by\n" +
			"confirmation or -y/--yes) to purge an entire prefix or version history.",
		Example: "  snowy s3 rm s3://docs/old.pdf\n" +
			"  snowy s3 rm s3://docs/tmp/ --recursive -y\n" +
			"  snowy s3 rm s3://backups/snap.tar --all-versions --bypass-governance -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runS3RmCmd(cmd, rt, args[0], recursive, allVersions, strings.TrimSpace(versionID), bypassGovernance, yes)
		},
	}
	cmd.Flags().BoolVarP(&recursive, "recursive", "r", false, "Recursively delete all objects under prefix")
	cmd.Flags().StringVar(&versionID, "version-id", "", "Permanently delete a specific object version or delete marker")
	cmd.Flags().BoolVar(&allVersions, "all-versions", false, "Permanently delete all object versions and delete markers")
	cmd.Flags().BoolVar(&bypassGovernance, "bypass-governance", false, "Bypass active GOVERNANCE Object Lock retention (admin/owner only)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm destructive deletion without interactive prompt")
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	return cmd
}

func runS3RmCmd(cmd *cobra.Command, rt *s3Runtime, rawURI string, recursive, allVersions bool, vid string, bypassGovernance, yes bool) error {
	format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
	if err != nil {
		return err
	}
	quiet := isQuiet(cmd)
	if vid != "" && (recursive || allVersions) {
		return usageError("--version-id cannot be combined with --recursive or --all-versions")
	}
	if allVersions {
		return runS3RmAllVersionsCmd(cmd, rt, rawURI, recursive, bypassGovernance, yes, format, quiet)
	}
	if !recursive {
		return runS3RmSingleObject(cmd, rt, rawURI, vid, bypassGovernance, yes, format, quiet)
	}

	uri, err := ParseS3URI(rawURI)
	if err != nil {
		return err
	}
	prompt := fmt.Sprintf("Delete all objects under %s?", uri.String())
	if bypassGovernance {
		prompt = fmt.Sprintf("Delete all objects under %s (bypassing GOVERNANCE retention)?", uri.String())
	}
	if err := ConfirmDestructive(cmd, yes, prompt); err != nil {
		return err
	}
	_, client, cleanup, err := rt.connect(cmd)
	if err != nil {
		return err
	}
	defer cleanup()

	return runS3RmRecursive(cmd, client, uri, bypassGovernance, format, quiet)
}

func runS3RmSingleObject(cmd *cobra.Command, rt *s3Runtime, rawURI, vid string, bypassGovernance, yes bool, format OutputFormat, quiet bool) error {
	uri, err := ParseS3ObjectURI(rawURI)
	if err != nil {
		return err
	}
	if vid != "" && bypassGovernance {
		prompt := fmt.Sprintf("Permanently delete %s (version %s) bypassing GOVERNANCE retention?", uri.String(), vid)
		if err := ConfirmDestructive(cmd, yes, prompt); err != nil {
			return err
		}
	}
	_, client, cleanup, err := rt.connect(cmd)
	if err != nil {
		return err
	}
	defer cleanup()

	input := &s3.DeleteObjectInput{
		Bucket: aws.String(uri.Bucket),
		Key:    aws.String(uri.Key),
	}
	if vid != "" {
		input.VersionId = aws.String(vid)
	}
	if bypassGovernance {
		input.BypassGovernanceRetention = aws.Bool(true)
	}
	if _, err := client.DeleteObject(cmd.Context(), input); err != nil {
		return formatS3ErrorValue(err)
	}
	if format != OutputTable {
		payload := map[string]any{
			"deleted": true,
			"bucket":  uri.Bucket,
			"key":     uri.Key,
		}
		if vid != "" {
			payload["version_id"] = vid
		}
		return WriteStructured(cmd.OutOrStdout(), format, payload)
	}
	if quiet {
		return nil
	}
	if vid != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Deleted %s (version %s).\n", sanitizeDisplayText(uri.String()), sanitizeDisplayText(vid))
		return nil
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Deleted %s.\n", sanitizeDisplayText(uri.String()))
	return nil
}

func runS3RmAllVersionsCmd(cmd *cobra.Command, rt *s3Runtime, rawURI string, recursive, bypassGovernance, yes bool, format OutputFormat, quiet bool) error {
	var (
		uri    S3URI
		err    error
		prompt string
	)
	if recursive {
		uri, err = ParseS3URI(rawURI)
		if err != nil {
			return err
		}
		prompt = fmt.Sprintf("Permanently delete all versions and delete markers under %s?", uri.String())
	} else {
		uri, err = ParseS3ObjectURI(rawURI)
		if err != nil {
			return err
		}
		prompt = fmt.Sprintf("Permanently delete all versions and delete markers for %s?", uri.String())
	}
	if bypassGovernance {
		prompt = strings.TrimSuffix(prompt, "?") + " (bypassing GOVERNANCE retention)?"
	}
	if err := ConfirmDestructive(cmd, yes, prompt); err != nil {
		return err
	}
	_, client, cleanup, err := rt.connect(cmd)
	if err != nil {
		return err
	}
	defer cleanup()

	return runS3RmAllVersions(cmd, client, uri, recursive, bypassGovernance, format, quiet)
}

func runS3RmAllVersions(cmd *cobra.Command, client *s3.Client, uri S3URI, recursive, bypassGovernance bool, format OutputFormat, quiet bool) error {
	var prefix *string
	if uri.Key != "" {
		prefix = aws.String(uri.Key)
	}

	deleted := make([]s3DeletedItem, 0)
	// Re-list from the start after deleting each page instead of passing deleted
	// (NextKeyMarker, NextVersionIdMarker) values, which can be invalidated when
	// a single key spans >1,000 versions across pages.
	for {
		page, err := client.ListObjectVersions(cmd.Context(), &s3.ListObjectVersionsInput{
			Bucket: aws.String(uri.Bucket),
			Prefix: prefix,
		})
		if err != nil {
			return formatS3ErrorValue(err)
		}

		matches := collectMatchingVersionIDs(page, uri.Key, recursive)
		if len(matches) == 0 {
			break
		}

		pageDeleted, err := deleteS3VersionBatches(cmd, client, uri.Bucket, matches, bypassGovernance, format, quiet)
		deleted = append(deleted, pageDeleted...)
		if err != nil {
			return err
		}
		if len(pageDeleted) == 0 {
			return fmt.Errorf("failed to make progress deleting object versions for %s", uri.String())
		}
		if !aws.ToBool(page.IsTruncated) {
			break
		}
	}

	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, s3RmBatchResult{
			Deleted: true,
			Bucket:  uri.Bucket,
			Prefix:  uri.Key,
			Count:   len(deleted),
			Items:   deleted,
		})
	}
	if len(deleted) == 0 && !quiet {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "No matching objects found.")
	}
	return nil
}

func collectMatchingVersionIDs(page *s3.ListObjectVersionsOutput, targetKey string, recursive bool) []types.ObjectIdentifier {
	matches := make([]types.ObjectIdentifier, 0, len(page.Versions)+len(page.DeleteMarkers))
	for _, v := range page.Versions {
		if recursive || aws.ToString(v.Key) == targetKey {
			matches = append(matches, types.ObjectIdentifier{Key: v.Key, VersionId: v.VersionId})
		}
	}
	for _, dm := range page.DeleteMarkers {
		if recursive || aws.ToString(dm.Key) == targetKey {
			matches = append(matches, types.ObjectIdentifier{Key: dm.Key, VersionId: dm.VersionId})
		}
	}
	return matches
}

func deleteS3VersionBatches(cmd *cobra.Command, client *s3.Client, bucket string, objects []types.ObjectIdentifier, bypassGovernance bool, format OutputFormat, quiet bool) ([]s3DeletedItem, error) {
	out := cmd.OutOrStdout()
	deleted := make([]s3DeletedItem, 0, len(objects))
	for start := 0; start < len(objects); start += s3DeleteBatchSize {
		end := min(start+s3DeleteBatchSize, len(objects))
		delInput := &s3.DeleteObjectsInput{
			Bucket: aws.String(bucket),
			Delete: &types.Delete{
				Objects: objects[start:end],
				Quiet:   aws.Bool(false),
			},
		}
		if bypassGovernance {
			delInput.BypassGovernanceRetention = aws.Bool(true)
		}
		resp, err := client.DeleteObjects(cmd.Context(), delInput)
		if err != nil {
			return deleted, formatS3ErrorValue(err)
		}
		for _, del := range resp.Deleted {
			key := aws.ToString(del.Key)
			vid := aws.ToString(del.VersionId)
			deleted = append(deleted, s3DeletedItem{Key: key, VersionID: vid})
			if format == OutputTable && !quiet {
				if vid != "" {
					_, _ = fmt.Fprintf(out, "Deleted s3://%s/%s (version %s).\n", sanitizeDisplayText(bucket), sanitizeDisplayText(key), sanitizeDisplayText(vid))
				} else {
					_, _ = fmt.Fprintf(out, "Deleted s3://%s/%s.\n", sanitizeDisplayText(bucket), sanitizeDisplayText(key))
				}
			}
		}
		if len(resp.Errors) > 0 {
			first := resp.Errors[0]
			return deleted, &s3CLIError{
				Code: aws.ToString(first.Code),
				Message: fmt.Sprintf("S3 error (%s) deleting %s: %s",
					aws.ToString(first.Code),
					aws.ToString(first.Key),
					ensureSentence(collapseWhitespace(aws.ToString(first.Message))),
				),
			}
		}
	}
	return deleted, nil
}

func runS3RmRecursive(cmd *cobra.Command, client *s3.Client, uri S3URI, bypassGovernance bool, format OutputFormat, quiet bool) error {
	input := &s3.ListObjectsV2Input{
		Bucket: aws.String(uri.Bucket),
	}
	if uri.Key != "" {
		input.Prefix = aws.String(uri.Key)
	}

	out := cmd.OutOrStdout()
	batch := make([]types.ObjectIdentifier, 0, s3DeleteBatchSize)
	deleted := make([]s3DeletedItem, 0)
	flushBatch := func() error {
		if len(batch) == 0 {
			return nil
		}
		delInput := &s3.DeleteObjectsInput{
			Bucket: aws.String(uri.Bucket),
			Delete: &types.Delete{
				Objects: batch,
				Quiet:   aws.Bool(false),
			},
		}
		if bypassGovernance {
			delInput.BypassGovernanceRetention = aws.Bool(true)
		}
		resp, err := client.DeleteObjects(cmd.Context(), delInput)
		if err != nil {
			return formatS3ErrorValue(err)
		}
		for _, del := range resp.Deleted {
			key := aws.ToString(del.Key)
			deleted = append(deleted, s3DeletedItem{Key: key})
			if format == OutputTable && !quiet {
				_, _ = fmt.Fprintf(out, "Deleted s3://%s/%s.\n", sanitizeDisplayText(uri.Bucket), sanitizeDisplayText(key))
			}
		}
		if len(resp.Errors) > 0 {
			first := resp.Errors[0]
			return &s3CLIError{
				Code: aws.ToString(first.Code),
				Message: fmt.Sprintf("S3 error (%s) deleting %s: %s",
					aws.ToString(first.Code),
					aws.ToString(first.Key),
					ensureSentence(collapseWhitespace(aws.ToString(first.Message))),
				),
			}
		}
		batch = batch[:0]
		return nil
	}

	paginator := s3.NewListObjectsV2Paginator(client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(cmd.Context())
		if err != nil {
			return formatS3ErrorValue(err)
		}
		for _, obj := range page.Contents {
			batch = append(batch, types.ObjectIdentifier{Key: obj.Key})
			if len(batch) >= s3DeleteBatchSize {
				if err := flushBatch(); err != nil {
					return err
				}
			}
		}
	}
	if err := flushBatch(); err != nil {
		return err
	}
	if format != OutputTable {
		return WriteStructured(out, format, s3RmBatchResult{
			Deleted: true,
			Bucket:  uri.Bucket,
			Prefix:  uri.Key,
			Count:   len(deleted),
			Items:   deleted,
		})
	}
	if len(deleted) == 0 && !quiet {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "No matching objects found.")
	}
	return nil
}

func newS3PresignCmd(rt *s3Runtime) *cobra.Command {
	var (
		ttlRaw string
		method string
	)

	cmd := &cobra.Command{
		Use:   "presign s3://<bucket>/<key>",
		Short: "Generate a SigV4 presigned URL for an S3 object",
		Long: "Generate a time-limited SigV4 presigned GET or PUT URL for an S3 object (up to 7d).\n" +
			"Prints the bare URL in table mode or structured JSON/YAML with -o json|yaml.",
		Example: "  snowy s3 presign s3://docs/guide.pdf --ttl 15m\n" +
			"  snowy s3 presign s3://uploads/new.bin --method PUT --ttl 1h -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uri, err := ParseS3ObjectURI(args[0])
			if err != nil {
				return err
			}
			ttl, err := ParseDuration(ttlRaw)
			if err != nil || ttl <= 0 {
				return usageErrorf("invalid --ttl %q: must be a positive duration", ttlRaw)
			}
			if ttl > s3MaxPresignTTL {
				return usageErrorf("invalid --ttl %q: maximum presign duration is 7d", ttlRaw)
			}

			normMethod := strings.ToUpper(strings.TrimSpace(method))
			if normMethod != "GET" && normMethod != "PUT" {
				return usageErrorf("invalid --method %q: expected GET or PUT", method)
			}

			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			pc := s3.NewPresignClient(client)
			var signedURL string
			switch normMethod {
			case "GET":
				res, err := pc.PresignGetObject(cmd.Context(), &s3.GetObjectInput{
					Bucket: aws.String(uri.Bucket),
					Key:    aws.String(uri.Key),
				}, s3.WithPresignExpires(ttl))
				if err != nil {
					return formatS3ErrorValue(err)
				}
				signedURL = res.URL
			case "PUT":
				res, err := pc.PresignPutObject(cmd.Context(), &s3.PutObjectInput{
					Bucket: aws.String(uri.Bucket),
					Key:    aws.String(uri.Key),
				}, s3.WithPresignExpires(ttl))
				if err != nil {
					return formatS3ErrorValue(err)
				}
				signedURL = res.URL
			}

			if format != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), format, s3PresignResult{
					URL:       signedURL,
					Method:    normMethod,
					Bucket:    uri.Bucket,
					Key:       uri.Key,
					ExpiresIn: ttl.String(),
				})
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), signedURL)
			return err
		},
	}
	cmd.Flags().StringVar(&ttlRaw, "ttl", "15m", "Presigned URL lifetime (e.g. 15m, 1h, 7d)")
	cmd.Flags().StringVar(&method, "method", "GET", "HTTP method to sign: GET or PUT")
	_ = cmd.RegisterFlagCompletionFunc("method", completePresignMethods)
	registerNoFileFlagCompletions(cmd, "ttl")
	return cmd
}
