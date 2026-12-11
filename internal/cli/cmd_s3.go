package cli

import (
	"context"
	"fmt"
	"io"
	"math"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
)

const (
	s3MaxPresignTTL    = 7 * 24 * time.Hour
	s3DeleteBatchSize  = 1000
	s3MaxPartNumber    = 10000
	s3MaxListPageLimit = 1000
)

// Keep completePresignMethods referenced until complete.go expands it to GET|PUT|HEAD|DELETE.
var _ = completePresignMethods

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

func parseS3BucketOnlyURI(raw string) (S3URI, error) {
	u, err := ParseS3URI(raw)
	if err != nil {
		return S3URI{}, err
	}
	if u.Key != "" {
		return S3URI{}, usageErrorf("invalid S3 bucket URI %q: expected s3://<bucket> without an object key", raw)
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
		newS3CatCmd(rt),
		newS3StatCmd(rt),
		newS3RmCmd(rt),
		newS3MbCmd(rt),
		newS3RbCmd(rt),
		newS3TagCmd(rt),
		newS3LockCmd(rt),
		newS3MultipartCmd(rt),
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

type s3LsSummary struct {
	TotalObjects int   `json:"total_objects" yaml:"total_objects"`
	TotalSize    int64 `json:"total_size" yaml:"total_size"`
}

type s3ObjectListSummaryResult struct {
	Items   []s3ObjectListItem `json:"items" yaml:"items"`
	Summary s3LsSummary        `json:"summary" yaml:"summary"`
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

type s3VersionListSummaryResult struct {
	Items   []s3VersionListItem `json:"items" yaml:"items"`
	Summary s3LsSummary         `json:"summary" yaml:"summary"`
}

type s3StatResult struct {
	Bucket                    string            `json:"bucket" yaml:"bucket"`
	Key                       string            `json:"key" yaml:"key"`
	VersionID                 string            `json:"version_id,omitempty" yaml:"version_id,omitempty"`
	Size                      int64             `json:"size" yaml:"size"`
	ContentRange              string            `json:"content_range,omitempty" yaml:"content_range,omitempty"`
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
	DryRun  bool            `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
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
	VersionID string `json:"version_id,omitempty" yaml:"version_id,omitempty"`
	ExpiresIn string `json:"expires_in" yaml:"expires_in"`
}

type s3BucketCreateResult struct {
	Created     bool   `json:"created" yaml:"created"`
	Bucket      string `json:"bucket" yaml:"bucket"`
	StorageType string `json:"storage_type,omitempty" yaml:"storage_type,omitempty"`
	ObjectLock  bool   `json:"object_lock,omitempty" yaml:"object_lock,omitempty"`
}

type s3BucketRemoveResult struct {
	Deleted        bool   `json:"deleted" yaml:"deleted"`
	Bucket         string `json:"bucket" yaml:"bucket"`
	DeletedObjects int    `json:"deleted_objects,omitempty" yaml:"deleted_objects,omitempty"`
	AbortedUploads int    `json:"aborted_uploads,omitempty" yaml:"aborted_uploads,omitempty"`
}

type s3LsOptions struct {
	recursive  bool
	versions   bool
	limit      int
	startAfter string
	summarize  bool
}

func newS3LsCmd(rt *s3Runtime) *cobra.Command {
	var opts s3LsOptions

	cmd := &cobra.Command{
		Use:     "ls [s3://<bucket>[/<prefix>]]",
		Aliases: []string{"list"},
		Short:   "List buckets or objects under an S3 URI",
		Long:    "List accessible S3 buckets (with no arguments) or list objects/versions under an s3:// URI.",
		Example: "  snowy s3 ls\n" +
			"  snowy s3 ls s3://docs/guides/ -r --summarize\n" +
			"  snowy s3 ls s3://docs/ --limit 50 --start-after docs/a.txt\n" +
			"  snowy s3 ls --versions s3://backups/ -o json",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runS3LsCmd(cmd, rt, args, opts)
		},
	}
	cmd.Flags().BoolVarP(&opts.recursive, "recursive", "r", false, "List objects recursively without '/' delimiter")
	cmd.Flags().BoolVar(&opts.versions, "versions", false, "List all object versions and delete markers")
	cmd.Flags().IntVar(&opts.limit, "limit", 0, "Maximum number of items to return (0 for unlimited)")
	cmd.Flags().StringVar(&opts.startAfter, "start-after", "", "Start listing objects lexicographically after this key")
	cmd.Flags().BoolVar(&opts.summarize, "summarize", false, "Display total objects and total size summary")
	registerNoFileFlagCompletions(cmd, "limit", "start-after")
	return cmd
}

func runS3LsCmd(cmd *cobra.Command, rt *s3Runtime, args []string, opts s3LsOptions) error {
	format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
	if err != nil {
		return err
	}
	if opts.limit < 0 {
		return usageErrorf("invalid --limit %d: must be >= 0", opts.limit)
	}
	if len(args) == 0 {
		if opts.versions {
			return usageError("--versions requires an s3://<bucket>[/<prefix>] URI")
		}
		if opts.startAfter != "" {
			return usageError("--start-after requires an s3://<bucket>[/<prefix>] URI")
		}
		if opts.summarize {
			return usageError("--summarize requires an s3://<bucket>[/<prefix>] URI")
		}
	}
	if opts.versions && opts.startAfter != "" {
		return usageError("--start-after cannot be combined with --versions")
	}

	_, client, cleanup, err := rt.connect(cmd)
	if err != nil {
		return err
	}
	defer cleanup()

	if len(args) == 0 {
		return runS3LsBuckets(cmd, client, format, opts.limit)
	}
	uri, err := ParseS3URI(args[0])
	if err != nil {
		return err
	}
	if opts.versions {
		return runS3LsVersions(cmd, client, uri, opts, format)
	}
	return runS3LsObjects(cmd, client, uri, opts, format)
}

func runS3LsBuckets(cmd *cobra.Command, client *s3.Client, format OutputFormat, limit int) error {
	items, err := collectS3Buckets(cmd.Context(), client, limit)
	if err != nil {
		return err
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

func buildListBucketsInput(token string, limit, collected int) *s3.ListBucketsInput {
	input := &s3.ListBucketsInput{}
	if token != "" {
		input.ContinuationToken = aws.String(token)
	}
	if limit > 0 {
		rem := limit - collected
		if rem > 0 && rem <= math.MaxInt32 {
			input.MaxBuckets = aws.Int32(int32(rem))
		}
	}
	return input
}

func appendS3BucketPage(items []s3BucketListItem, buckets []types.Bucket, limit int) []s3BucketListItem {
	for _, b := range buckets {
		created := ""
		if b.CreationDate != nil {
			created = b.CreationDate.UTC().Format(time.RFC3339)
		}
		items = append(items, s3BucketListItem{
			Name:    aws.ToString(b.Name),
			Created: created,
		})
		if limit > 0 && len(items) >= limit {
			return items[:limit]
		}
	}
	return items
}

func collectS3Buckets(ctx context.Context, client *s3.Client, limit int) ([]s3BucketListItem, error) {
	items := make([]s3BucketListItem, 0)
	seenTokens := make(map[string]struct{})
	var token string

	for {
		if err := ctx.Err(); err != nil {
			return nil, formatS3ErrorValue(err)
		}
		resp, err := client.ListBuckets(ctx, buildListBucketsInput(token, limit, len(items)))
		if err != nil {
			return nil, formatS3ErrorValue(err)
		}
		items = appendS3BucketPage(items, resp.Buckets, limit)
		if limit > 0 && len(items) >= limit {
			return items[:limit], nil
		}
		nextToken := aws.ToString(resp.ContinuationToken)
		if nextToken == "" {
			break
		}
		if _, dup := seenTokens[nextToken]; dup {
			break
		}
		seenTokens[nextToken] = struct{}{}
		token = nextToken
	}
	return items, nil
}

func boundedS3MaxKeys(limit, collected int) *int32 {
	if limit <= 0 {
		return nil
	}
	rem := limit - collected
	if rem <= 0 {
		return aws.Int32(1)
	}
	if rem > s3MaxListPageLimit {
		rem = s3MaxListPageLimit
	}
	return aws.Int32(int32(rem))
}

func runS3LsObjects(cmd *cobra.Command, client *s3.Client, uri S3URI, opts s3LsOptions, format OutputFormat) error {
	items, err := collectS3ObjectItems(cmd.Context(), client, uri, opts)
	if err != nil {
		return err
	}
	return renderS3ObjectItems(cmd, format, items, opts.summarize)
}

func collectS3ObjectItems(ctx context.Context, client *s3.Client, uri S3URI, opts s3LsOptions) ([]s3ObjectListItem, error) {
	input := &s3.ListObjectsV2Input{
		Bucket: aws.String(uri.Bucket),
	}
	if uri.Key != "" {
		input.Prefix = aws.String(uri.Key)
	}
	if !opts.recursive {
		input.Delimiter = aws.String("/")
	}
	if opts.startAfter != "" {
		input.StartAfter = aws.String(opts.startAfter)
	}
	if maxKeys := boundedS3MaxKeys(opts.limit, 0); maxKeys != nil {
		input.MaxKeys = maxKeys
	}

	items := make([]s3ObjectListItem, 0)
	paginator := s3.NewListObjectsV2Paginator(client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, formatS3ErrorValue(err)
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
		if opts.limit > 0 && len(items) >= opts.limit {
			break
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Key != items[j].Key {
			return items[i].Key < items[j].Key
		}
		return items[i].Type < items[j].Type
	})
	if opts.limit > 0 && len(items) > opts.limit {
		items = items[:opts.limit]
	}
	return items, nil
}

func summarizeS3Objects(items []s3ObjectListItem) s3LsSummary {
	var sum s3LsSummary
	for _, item := range items {
		if item.Type == "object" {
			sum.TotalObjects++
			sum.TotalSize += item.Size
		}
	}
	return sum
}

func summarizeS3Versions(items []s3VersionListItem) s3LsSummary {
	var sum s3LsSummary
	for _, item := range items {
		if item.Type == "version" {
			sum.TotalObjects++
			sum.TotalSize += item.Size
		}
	}
	return sum
}

func writeS3LsSummaryFooter(out io.Writer, sum s3LsSummary, leadingNewline bool) error {
	if leadingNewline {
		if _, err := fmt.Fprintln(out); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(out, "Total Objects: %d\n", sum.TotalObjects); err != nil {
		return err
	}
	if sum.TotalSize >= 1024 {
		_, err := fmt.Fprintf(out, "Total Size: %s (%d B)\n", FormatIECBytes(sum.TotalSize), sum.TotalSize)
		return err
	}
	_, err := fmt.Fprintf(out, "Total Size: %s\n", FormatIECBytes(sum.TotalSize))
	return err
}

func renderS3ObjectItems(cmd *cobra.Command, format OutputFormat, items []s3ObjectListItem, summarize bool) error {
	if format != OutputTable {
		if summarize {
			return WriteStructured(cmd.OutOrStdout(), format, s3ObjectListSummaryResult{
				Items:   items,
				Summary: summarizeS3Objects(items),
			})
		}
		if len(items) == 0 {
			return WriteEmptyList(cmd, format, "objects")
		}
		return WriteStructured(cmd.OutOrStdout(), format, items)
	}
	if len(items) == 0 {
		if err := WriteEmptyList(cmd, format, "objects"); err != nil {
			return err
		}
		if summarize && !isQuiet(cmd) {
			return writeS3LsSummaryFooter(cmd.OutOrStdout(), s3LsSummary{}, false)
		}
		return nil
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
	if err := WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"KEY", "SIZE", "MODIFIED"}, rows); err != nil {
		return err
	}
	if summarize {
		return writeS3LsSummaryFooter(cmd.OutOrStdout(), summarizeS3Objects(items), true)
	}
	return nil
}

func runS3LsVersions(cmd *cobra.Command, client *s3.Client, uri S3URI, opts s3LsOptions, format OutputFormat) error {
	items, err := collectS3VersionItems(cmd.Context(), client, uri, opts.recursive, opts.limit)
	if err != nil {
		return err
	}
	sortS3VersionItems(items)
	if opts.limit > 0 && len(items) > opts.limit {
		items = items[:opts.limit]
	}
	return renderS3VersionItems(cmd, format, items, opts.summarize)
}

func collectS3VersionItems(ctx context.Context, client *s3.Client, uri S3URI, recursive bool, limit int) ([]s3VersionListItem, error) {
	input := &s3.ListObjectVersionsInput{
		Bucket: aws.String(uri.Bucket),
	}
	if uri.Key != "" {
		input.Prefix = aws.String(uri.Key)
	}
	if !recursive {
		input.Delimiter = aws.String("/")
	}
	if maxKeys := boundedS3MaxKeys(limit, 0); maxKeys != nil {
		input.MaxKeys = maxKeys
	}

	items := make([]s3VersionListItem, 0)
	paginator := s3.NewListObjectVersionsPaginator(client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, formatS3ErrorValue(err)
		}
		items = appendS3VersionPage(items, page)
		if limit > 0 && len(items) >= limit {
			break
		}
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

func renderS3VersionItems(cmd *cobra.Command, format OutputFormat, items []s3VersionListItem, summarize bool) error {
	if format != OutputTable {
		if summarize {
			return WriteStructured(cmd.OutOrStdout(), format, s3VersionListSummaryResult{
				Items:   items,
				Summary: summarizeS3Versions(items),
			})
		}
		if len(items) == 0 {
			return WriteEmptyList(cmd, format, "object versions")
		}
		return WriteStructured(cmd.OutOrStdout(), format, items)
	}
	if len(items) == 0 {
		if err := WriteEmptyList(cmd, format, "object versions"); err != nil {
			return err
		}
		if summarize && !isQuiet(cmd) {
			return writeS3LsSummaryFooter(cmd.OutOrStdout(), s3LsSummary{}, false)
		}
		return nil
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
	if err := WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"KEY", "VERSION_ID", "LATEST", "SIZE", "MODIFIED"}, rows); err != nil {
		return err
	}
	if summarize {
		return writeS3LsSummaryFooter(cmd.OutOrStdout(), summarizeS3Versions(items), true)
	}
	return nil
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
		partNumber  int32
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
			"  snowy s3 stat s3://docs/archive.bin --part-number 1\n" +
			"  snowy s3 stat s3://vault/secret.bin --sse-c-key-file ./key.bin",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runS3StatCmd(cmd, rt, args[0], versionID, cmd.Flags().Changed("part-number"), partNumber, sseCKey, sseCKeyFile)
		},
	}

	cmd.Flags().StringVar(&versionID, "version-id", "", "Inspect a specific object version ID")
	cmd.Flags().Int32Var(&partNumber, "part-number", 0, "Inspect metadata and size of a specific multipart part (1-10000)")
	cmd.Flags().StringVar(&sseCKey, "sse-c-key", "", "Base64-encoded 32-byte AES-256 customer key for SSE-C (prefer --sse-c-key-file to avoid process-list exposure)")
	cmd.Flags().StringVar(&sseCKeyFile, "sse-c-key-file", "", "Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for SSE-C")
	_ = cmd.MarkFlagFilename("sse-c-key-file")
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	registerNoFileFlagCompletions(cmd, "sse-c-key", "part-number")
	return cmd
}

func runS3StatCmd(cmd *cobra.Command, rt *s3Runtime, rawURI, versionID string, hasPartNumber bool, partNumber int32, sseCKey, sseCKeyFile string) error {
	format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
	if err != nil {
		return err
	}
	uri, err := ParseS3ObjectURI(rawURI)
	if err != nil {
		return err
	}
	if hasPartNumber && (partNumber < 1 || partNumber > s3MaxPartNumber) {
		return usageErrorf("invalid --part-number %d: must be between 1 and %d", partNumber, s3MaxPartNumber)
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
	if hasPartNumber {
		input.PartNumber = aws.Int32(partNumber)
	}
	applyHeadObjectSSEC(input, sseCustomerKey)

	resp, err := client.HeadObject(cmd.Context(), input)
	if err != nil {
		return formatS3ErrorValue(err)
	}

	res := buildS3StatResult(cmd.Context(), client, uri, input.VersionId, hasPartNumber, sseCustomerKey, resp)
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	if isQuiet(cmd) {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), sanitizeDisplayText(uri.String()))
		return err
	}
	return writeS3StatTable(cmd, res)
}

func buildS3StatResult(
	ctx context.Context,
	client *s3.Client,
	uri S3URI,
	requestedVersionID *string,
	hasPartNumber bool,
	sseCustomerKey *cliSSECustomerKey,
	resp *s3.HeadObjectOutput,
) s3StatResult {
	lastMod := ""
	if resp.LastModified != nil {
		lastMod = resp.LastModified.UTC().Format(time.RFC3339)
	}
	etag := strings.Trim(aws.ToString(resp.ETag), "\"")
	csAlg, csType, csVal := extractHeadObjectChecksum(resp)
	var partsCount int32
	if resp.PartsCount != nil {
		partsCount = *resp.PartsCount
	} else if !hasPartNumber {
		partsCount = resolveStatPartsCount(ctx, client, uri, requestedVersionID, sseCustomerKey, resp, etag, csType)
	}
	var lockRetainUntil string
	if resp.ObjectLockRetainUntilDate != nil {
		lockRetainUntil = resp.ObjectLockRetainUntilDate.UTC().Format(time.RFC3339)
	}
	return s3StatResult{
		Bucket:                    uri.Bucket,
		Key:                       uri.Key,
		VersionID:                 aws.ToString(resp.VersionId),
		Size:                      aws.ToInt64(resp.ContentLength),
		ContentRange:              aws.ToString(resp.ContentRange),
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
	pairs = append(pairs, [2]string{"SIZE", FormatIECBytes(res.Size)})
	if res.ContentRange != "" {
		pairs = append(pairs, [2]string{"CONTENT_RANGE", sanitizeDisplayText(res.ContentRange)})
	}
	pairs = append(pairs,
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

type s3RmGlobFilter struct {
	includes []string
	excludes []string
}

func parseS3RmGlobFilter(includes, excludes []string) (s3RmGlobFilter, error) {
	for _, pat := range includes {
		if err := validateS3RmGlob(pat); err != nil {
			return s3RmGlobFilter{}, usageErrorf("invalid --include pattern %q: %v", pat, err)
		}
	}
	for _, pat := range excludes {
		if err := validateS3RmGlob(pat); err != nil {
			return s3RmGlobFilter{}, usageErrorf("invalid --exclude pattern %q: %v", pat, err)
		}
	}
	return s3RmGlobFilter{includes: includes, excludes: excludes}, nil
}

func (f s3RmGlobFilter) active() bool {
	return len(f.includes) > 0 || len(f.excludes) > 0
}

func (f s3RmGlobFilter) matches(prefix, key string) bool {
	if !f.active() {
		return true
	}
	rel := s3RmRelativeKey(prefix, key)
	if len(f.includes) > 0 {
		matched := false
		for _, pat := range f.includes {
			if matchS3RmGlob(pat, rel) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	for _, pat := range f.excludes {
		if matchS3RmGlob(pat, rel) {
			return false
		}
	}
	return true
}

func s3RmRelativeKey(prefix, key string) string {
	if prefix == "" {
		return key
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.TrimPrefix(key, prefix)
	}
	if strings.HasPrefix(key, prefix+"/") {
		return strings.TrimPrefix(key, prefix+"/")
	}
	return key
}

func validateS3RmGlob(pattern string) error {
	if pattern == "" {
		return fmt.Errorf("pattern must not be empty")
	}
	for seg := range strings.SplitSeq(pattern, "/") {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, ""); err != nil {
			return err
		}
	}
	return nil
}

func matchS3RmGlob(pattern, relKey string) bool {
	if pattern == "**" {
		return true
	}
	if !strings.Contains(pattern, "/") {
		if ok, _ := path.Match(pattern, relKey); ok {
			return true
		}
		ok, _ := path.Match(pattern, path.Base(relKey))
		return ok
	}
	return matchS3RmGlobSegments(strings.Split(pattern, "/"), strings.Split(relKey, "/"))
}

func matchS3RmGlobSegments(patSegs, keySegs []string) bool {
	pLen, kLen := len(patSegs), len(keySegs)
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
					ok, _ := path.Match(pat, keySegs[j-1])
					cur[j] = ok
				}
			}
		}
		prev = cur
	}
	return prev[kLen]
}

type s3RmOptions struct {
	recursive        bool
	allVersions      bool
	versionID        string
	bypassGovernance bool
	dryRun           bool
	yes              bool
	filter           s3RmGlobFilter
}

func newS3RmCmd(rt *s3Runtime) *cobra.Command {
	var (
		recursive        bool
		allVersions      bool
		versionID        string
		bypassGovernance bool
		dryRun           bool
		yes              bool
		includes         []string
		excludes         []string
	)

	cmd := &cobra.Command{
		Use:     "rm s3://<bucket>[/<key>]",
		Aliases: []string{"delete"},
		Short:   "Delete S3 objects, versions, or prefixes",
		Long: "Delete an S3 object or version, or pass --recursive / --all-versions (guarded by\n" +
			"confirmation or -y/--yes) to purge an entire prefix or version history.\n" +
			"Use --include/--exclude globs to filter keys and --dry-run to preview deletions.",
		Example: "  snowy s3 rm s3://docs/old.pdf\n" +
			"  snowy s3 rm s3://docs/tmp/ --recursive --include \"*.tmp\" --dry-run\n" +
			"  snowy s3 rm s3://docs/tmp/ --recursive --exclude \"*.keep\" -y\n" +
			"  snowy s3 rm s3://backups/snap.tar --all-versions --bypass-governance -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			filter, err := parseS3RmGlobFilter(includes, excludes)
			if err != nil {
				return err
			}
			return runS3RmCmd(cmd, rt, args[0], s3RmOptions{
				recursive:        recursive,
				allVersions:      allVersions,
				versionID:        strings.TrimSpace(versionID),
				bypassGovernance: bypassGovernance,
				dryRun:           dryRun,
				yes:              yes,
				filter:           filter,
			})
		},
	}
	cmd.Flags().BoolVarP(&recursive, "recursive", "r", false, "Recursively delete all objects under prefix")
	cmd.Flags().StringVar(&versionID, "version-id", "", "Permanently delete a specific object version or delete marker")
	cmd.Flags().BoolVar(&allVersions, "all-versions", false, "Permanently delete all object versions and delete markers")
	cmd.Flags().BoolVar(&bypassGovernance, "bypass-governance", false, "Bypass active GOVERNANCE Object Lock retention (admin/owner only)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview matching deletions without deleting any objects")
	cmd.Flags().StringArrayVar(&includes, "include", nil, "Include only keys matching glob pattern (repeatable, requires -r or --all-versions)")
	cmd.Flags().StringArrayVar(&excludes, "exclude", nil, "Exclude keys matching glob pattern (repeatable, requires -r or --all-versions)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm destructive deletion without interactive prompt")
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	registerNoFileFlagCompletions(cmd, "include", "exclude")
	return cmd
}

func runS3RmCmd(cmd *cobra.Command, rt *s3Runtime, rawURI string, opts s3RmOptions) error {
	format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
	if err != nil {
		return err
	}
	quiet := isQuiet(cmd)
	if opts.versionID != "" && (opts.recursive || opts.allVersions) {
		return usageError("--version-id cannot be combined with --recursive or --all-versions")
	}
	if opts.filter.active() && !opts.recursive && !opts.allVersions {
		return usageError("--include and --exclude require --recursive or --all-versions")
	}
	if opts.allVersions {
		return runS3RmAllVersionsCmd(cmd, rt, rawURI, opts, format, quiet)
	}
	if !opts.recursive {
		return runS3RmSingleObject(cmd, rt, rawURI, opts, format, quiet)
	}

	uri, err := ParseS3URI(rawURI)
	if err != nil {
		return err
	}
	if !opts.dryRun {
		prompt := fmt.Sprintf("Delete all objects under %s?", uri.String())
		if opts.bypassGovernance {
			prompt = fmt.Sprintf("Delete all objects under %s (bypassing GOVERNANCE retention)?", uri.String())
		}
		if err := ConfirmDestructive(cmd, opts.yes, prompt); err != nil {
			return err
		}
	}
	_, client, cleanup, err := rt.connect(cmd)
	if err != nil {
		return err
	}
	defer cleanup()

	return runS3RmRecursive(cmd, client, uri, opts, format, quiet)
}

func runS3RmSingleObject(cmd *cobra.Command, rt *s3Runtime, rawURI string, opts s3RmOptions, format OutputFormat, quiet bool) error {
	uri, err := ParseS3ObjectURI(rawURI)
	if err != nil {
		return err
	}
	if opts.dryRun {
		return renderS3RmSingleResult(cmd, uri, opts.versionID, true, format, quiet)
	}
	if opts.versionID != "" && opts.bypassGovernance {
		prompt := fmt.Sprintf("Permanently delete %s (version %s) bypassing GOVERNANCE retention?", uri.String(), opts.versionID)
		if err := ConfirmDestructive(cmd, opts.yes, prompt); err != nil {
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
	if opts.versionID != "" {
		input.VersionId = aws.String(opts.versionID)
	}
	if opts.bypassGovernance {
		input.BypassGovernanceRetention = aws.Bool(true)
	}
	if _, err := client.DeleteObject(cmd.Context(), input); err != nil {
		return formatS3ErrorValue(err)
	}
	return renderS3RmSingleResult(cmd, uri, opts.versionID, false, format, quiet)
}

func renderS3RmSingleResult(cmd *cobra.Command, uri S3URI, vid string, dryRun bool, format OutputFormat, quiet bool) error {
	if format != OutputTable {
		payload := map[string]any{
			"deleted": !dryRun,
			"bucket":  uri.Bucket,
			"key":     uri.Key,
		}
		if dryRun {
			payload["dry_run"] = true
		}
		if vid != "" {
			payload["version_id"] = vid
		}
		return WriteStructured(cmd.OutOrStdout(), format, payload)
	}
	if quiet {
		return nil
	}
	verb := "Deleted"
	if dryRun {
		verb = "Would delete"
	}
	if vid != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s %s (version %s).\n", verb, sanitizeDisplayText(uri.String()), sanitizeDisplayText(vid))
		return nil
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s %s.\n", verb, sanitizeDisplayText(uri.String()))
	return nil
}

func runS3RmAllVersionsCmd(cmd *cobra.Command, rt *s3Runtime, rawURI string, opts s3RmOptions, format OutputFormat, quiet bool) error {
	var (
		uri    S3URI
		err    error
		prompt string
	)
	if opts.recursive {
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
	if !opts.dryRun {
		if opts.bypassGovernance {
			prompt = strings.TrimSuffix(prompt, "?") + " (bypassing GOVERNANCE retention)?"
		}
		if err := ConfirmDestructive(cmd, opts.yes, prompt); err != nil {
			return err
		}
	}
	_, client, cleanup, err := rt.connect(cmd)
	if err != nil {
		return err
	}
	defer cleanup()

	return runS3RmAllVersionsWithOptions(cmd, client, uri, opts, format, quiet)
}

func runS3RmAllVersions(cmd *cobra.Command, client *s3.Client, uri S3URI, recursive, bypassGovernance bool, format OutputFormat, quiet bool) error {
	return runS3RmAllVersionsWithOptions(cmd, client, uri, s3RmOptions{
		recursive:        recursive,
		bypassGovernance: bypassGovernance,
	}, format, quiet)
}

func runS3RmAllVersionsWithOptions(cmd *cobra.Command, client *s3.Client, uri S3URI, opts s3RmOptions, format OutputFormat, quiet bool) error {
	if opts.dryRun || opts.filter.active() {
		return runS3RmAllVersionsFiltered(cmd, client, uri, opts, format, quiet)
	}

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

		matches := collectMatchingVersionIDs(page, uri.Key, opts.recursive, opts.filter)
		if len(matches) == 0 {
			break
		}

		pageDeleted, err := deleteS3VersionBatches(cmd, client, uri.Bucket, matches, opts.bypassGovernance, format, quiet)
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

	return renderS3RmBatchSummary(cmd, uri, deleted, false, format, quiet)
}

func runS3RmAllVersionsFiltered(cmd *cobra.Command, client *s3.Client, uri S3URI, opts s3RmOptions, format OutputFormat, quiet bool) error {
	input := &s3.ListObjectVersionsInput{
		Bucket: aws.String(uri.Bucket),
	}
	if uri.Key != "" {
		input.Prefix = aws.String(uri.Key)
	}

	matches := make([]types.ObjectIdentifier, 0)
	paginator := s3.NewListObjectVersionsPaginator(client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(cmd.Context())
		if err != nil {
			return formatS3ErrorValue(err)
		}
		matches = append(matches, collectMatchingVersionIDs(page, uri.Key, opts.recursive, opts.filter)...)
	}

	if opts.dryRun {
		planned := make([]s3DeletedItem, 0, len(matches))
		for _, m := range matches {
			key := aws.ToString(m.Key)
			vid := aws.ToString(m.VersionId)
			planned = append(planned, s3DeletedItem{Key: key, VersionID: vid})
			if format == OutputTable && !quiet {
				writeS3RmLine(cmd.OutOrStdout(), "Would delete", uri.Bucket, key, vid)
			}
		}
		return renderS3RmBatchSummary(cmd, uri, planned, true, format, quiet)
	}

	deleted, err := deleteS3VersionBatches(cmd, client, uri.Bucket, matches, opts.bypassGovernance, format, quiet)
	if err != nil {
		return err
	}
	return renderS3RmBatchSummary(cmd, uri, deleted, false, format, quiet)
}

func renderS3RmBatchSummary(cmd *cobra.Command, uri S3URI, items []s3DeletedItem, dryRun bool, format OutputFormat, quiet bool) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, s3RmBatchResult{
			Deleted: !dryRun,
			DryRun:  dryRun,
			Bucket:  uri.Bucket,
			Prefix:  uri.Key,
			Count:   len(items),
			Items:   items,
		})
	}
	if len(items) == 0 && !quiet {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "No matching objects found.")
	}
	return nil
}

func writeS3RmLine(out io.Writer, verb, bucket, key, vid string) {
	if vid != "" {
		_, _ = fmt.Fprintf(out, "%s s3://%s/%s (version %s).\n", verb, sanitizeDisplayText(bucket), sanitizeDisplayText(key), sanitizeDisplayText(vid))
		return
	}
	_, _ = fmt.Fprintf(out, "%s s3://%s/%s.\n", verb, sanitizeDisplayText(bucket), sanitizeDisplayText(key))
}

func collectMatchingVersionIDs(page *s3.ListObjectVersionsOutput, targetKey string, recursive bool, filter s3RmGlobFilter) []types.ObjectIdentifier {
	matches := make([]types.ObjectIdentifier, 0, len(page.Versions)+len(page.DeleteMarkers))
	for _, v := range page.Versions {
		k := aws.ToString(v.Key)
		if (recursive || k == targetKey) && filter.matches(targetKey, k) {
			matches = append(matches, types.ObjectIdentifier{Key: v.Key, VersionId: v.VersionId})
		}
	}
	for _, dm := range page.DeleteMarkers {
		k := aws.ToString(dm.Key)
		if (recursive || k == targetKey) && filter.matches(targetKey, k) {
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
				writeS3RmLine(out, "Deleted", bucket, key, vid)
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

func runS3RmRecursiveDryRun(cmd *cobra.Command, client *s3.Client, uri S3URI, opts s3RmOptions, format OutputFormat, quiet bool) error {
	input := &s3.ListObjectsV2Input{Bucket: aws.String(uri.Bucket)}
	if uri.Key != "" {
		input.Prefix = aws.String(uri.Key)
	}
	items := make([]s3DeletedItem, 0)
	paginator := s3.NewListObjectsV2Paginator(client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(cmd.Context())
		if err != nil {
			return formatS3ErrorValue(err)
		}
		for _, obj := range page.Contents {
			key := aws.ToString(obj.Key)
			if !opts.filter.matches(uri.Key, key) {
				continue
			}
			items = append(items, s3DeletedItem{Key: key})
			if format == OutputTable && !quiet {
				writeS3RmLine(cmd.OutOrStdout(), "Would delete", uri.Bucket, key, "")
			}
		}
	}
	return renderS3RmBatchSummary(cmd, uri, items, true, format, quiet)
}

func runS3RmRecursive(cmd *cobra.Command, client *s3.Client, uri S3URI, opts s3RmOptions, format OutputFormat, quiet bool) error {
	if opts.dryRun {
		return runS3RmRecursiveDryRun(cmd, client, uri, opts, format, quiet)
	}

	input := &s3.ListObjectsV2Input{Bucket: aws.String(uri.Bucket)}
	if uri.Key != "" {
		input.Prefix = aws.String(uri.Key)
	}

	batch := make([]types.ObjectIdentifier, 0, s3DeleteBatchSize)
	items := make([]s3DeletedItem, 0)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		flushed, err := deleteS3VersionBatches(cmd, client, uri.Bucket, batch, opts.bypassGovernance, format, quiet)
		items = append(items, flushed...)
		batch = batch[:0]
		return err
	}

	paginator := s3.NewListObjectsV2Paginator(client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(cmd.Context())
		if err != nil {
			return formatS3ErrorValue(err)
		}
		for _, obj := range page.Contents {
			if !opts.filter.matches(uri.Key, aws.ToString(obj.Key)) {
				continue
			}
			batch = append(batch, types.ObjectIdentifier{Key: obj.Key})
			if len(batch) >= s3DeleteBatchSize {
				if err := flush(); err != nil {
					return err
				}
			}
		}
	}
	if err := flush(); err != nil {
		return err
	}
	return renderS3RmBatchSummary(cmd, uri, items, false, format, quiet)
}

type s3PresignOptions struct {
	ttlRaw                     string
	method                     string
	versionID                  string
	contentType                string
	responseContentDisposition string
	responseContentType        string
	responseCacheControl       string
}

func newS3PresignCmd(rt *s3Runtime) *cobra.Command {
	var opts s3PresignOptions

	cmd := &cobra.Command{
		Use:   "presign s3://<bucket>/<key>",
		Short: "Generate a SigV4 presigned URL for an S3 object",
		Long: "Generate a time-limited SigV4 presigned GET, PUT, HEAD, or DELETE URL for an S3 object (up to 7d).\n" +
			"Prints the bare URL in table mode or structured JSON/YAML with -o json|yaml.",
		Example: "  snowy s3 presign s3://docs/guide.pdf --ttl 15m\n" +
			"  snowy s3 presign s3://uploads/new.bin --method PUT --content-type application/octet-stream --ttl 1h -o json\n" +
			"  snowy s3 presign s3://docs/guide.pdf --method HEAD --response-content-disposition attachment",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runS3PresignCmd(cmd, rt, args[0], opts)
		},
	}
	cmd.Flags().StringVar(&opts.ttlRaw, "ttl", "15m", "Presigned URL lifetime (e.g. 15m, 1h, 7d)")
	cmd.Flags().StringVar(&opts.method, "method", "GET", "HTTP method to sign: GET, PUT, HEAD, or DELETE")
	cmd.Flags().StringVar(&opts.versionID, "version-id", "", "Target a specific object version ID (GET, HEAD, or DELETE)")
	cmd.Flags().StringVar(&opts.contentType, "content-type", "", "Require a specific Content-Type header (PUT only)")
	cmd.Flags().StringVar(&opts.responseContentDisposition, "response-content-disposition", "", "Override response Content-Disposition header (GET or HEAD)")
	cmd.Flags().StringVar(&opts.responseContentType, "response-content-type", "", "Override response Content-Type header (GET or HEAD)")
	cmd.Flags().StringVar(&opts.responseCacheControl, "response-cache-control", "", "Override response Cache-Control header (GET or HEAD)")
	_ = cmd.RegisterFlagCompletionFunc("method", completeEnum("GET", "PUT", "HEAD", "DELETE"))
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	registerNoFileFlagCompletions(cmd, "ttl", "content-type", "response-content-disposition", "response-content-type", "response-cache-control")
	return cmd
}

func validateS3PresignOptions(opts s3PresignOptions) (time.Duration, string, error) {
	ttl, err := ParseDuration(opts.ttlRaw)
	if err != nil || ttl <= 0 {
		return 0, "", usageErrorf("invalid --ttl %q: must be a positive duration", opts.ttlRaw)
	}
	if ttl > s3MaxPresignTTL {
		return 0, "", usageErrorf("invalid --ttl %q: maximum presign duration is 7d", opts.ttlRaw)
	}
	normMethod := strings.ToUpper(strings.TrimSpace(opts.method))
	switch normMethod {
	case "GET", "PUT", "HEAD", "DELETE":
	default:
		return 0, "", usageErrorf("invalid --method %q: expected GET, PUT, HEAD, or DELETE", opts.method)
	}

	vid := strings.TrimSpace(opts.versionID)
	if vid != "" && normMethod == "PUT" {
		return 0, "", usageError("--version-id cannot be combined with --method PUT")
	}
	if strings.TrimSpace(opts.contentType) != "" && normMethod != "PUT" {
		return 0, "", usageError("--content-type is only supported with --method PUT")
	}
	hasRespOverride := strings.TrimSpace(opts.responseContentDisposition) != "" ||
		strings.TrimSpace(opts.responseContentType) != "" ||
		strings.TrimSpace(opts.responseCacheControl) != ""
	if hasRespOverride && normMethod != "GET" && normMethod != "HEAD" {
		return 0, "", usageError("--response-* overrides are only supported with --method GET or HEAD")
	}
	return ttl, normMethod, nil
}

func runS3PresignCmd(cmd *cobra.Command, rt *s3Runtime, rawURI string, opts s3PresignOptions) error {
	format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
	if err != nil {
		return err
	}
	uri, err := ParseS3ObjectURI(rawURI)
	if err != nil {
		return err
	}
	ttl, normMethod, err := validateS3PresignOptions(opts)
	if err != nil {
		return err
	}

	_, client, cleanup, err := rt.connect(cmd)
	if err != nil {
		return err
	}
	defer cleanup()

	signedURL, err := signS3PresignURL(cmd.Context(), client, uri, normMethod, ttl, opts)
	if err != nil {
		return formatS3ErrorValue(err)
	}

	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, s3PresignResult{
			URL:       signedURL,
			Method:    normMethod,
			Bucket:    uri.Bucket,
			Key:       uri.Key,
			VersionID: strings.TrimSpace(opts.versionID),
			ExpiresIn: ttl.String(),
		})
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), signedURL)
	return err
}

func optionalTrimmedAWSString(raw string) *string {
	if v := strings.TrimSpace(raw); v != "" {
		return aws.String(v)
	}
	return nil
}

func signS3PresignURL(ctx context.Context, client *s3.Client, uri S3URI, method string, ttl time.Duration, opts s3PresignOptions) (string, error) {
	pc := s3.NewPresignClient(client)
	opt := s3.WithPresignExpires(ttl)

	switch method {
	case "GET":
		res, err := pc.PresignGetObject(ctx, &s3.GetObjectInput{
			Bucket:                     aws.String(uri.Bucket),
			Key:                        aws.String(uri.Key),
			VersionId:                  optionalTrimmedAWSString(opts.versionID),
			ResponseContentDisposition: optionalTrimmedAWSString(opts.responseContentDisposition),
			ResponseContentType:        optionalTrimmedAWSString(opts.responseContentType),
			ResponseCacheControl:       optionalTrimmedAWSString(opts.responseCacheControl),
		}, opt)
		if err != nil {
			return "", err
		}
		return res.URL, nil

	case "HEAD":
		res, err := pc.PresignHeadObject(ctx, &s3.HeadObjectInput{
			Bucket:                     aws.String(uri.Bucket),
			Key:                        aws.String(uri.Key),
			VersionId:                  optionalTrimmedAWSString(opts.versionID),
			ResponseContentDisposition: optionalTrimmedAWSString(opts.responseContentDisposition),
			ResponseContentType:        optionalTrimmedAWSString(opts.responseContentType),
			ResponseCacheControl:       optionalTrimmedAWSString(opts.responseCacheControl),
		}, opt)
		if err != nil {
			return "", err
		}
		return res.URL, nil

	case "PUT":
		res, err := pc.PresignPutObject(ctx, &s3.PutObjectInput{
			Bucket:      aws.String(uri.Bucket),
			Key:         aws.String(uri.Key),
			ContentType: optionalTrimmedAWSString(opts.contentType),
		}, opt)
		if err != nil {
			return "", err
		}
		return res.URL, nil

	case "DELETE":
		res, err := pc.PresignDeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket:    aws.String(uri.Bucket),
			Key:       aws.String(uri.Key),
			VersionId: optionalTrimmedAWSString(opts.versionID),
		}, opt)
		if err != nil {
			return "", err
		}
		return res.URL, nil

	default:
		return "", usageErrorf("invalid --method %q: expected GET, PUT, HEAD, or DELETE", method)
	}
}

func newS3CatCmd(rt *s3Runtime) *cobra.Command {
	var (
		versionID   string
		byteRange   string
		sseCKey     string
		sseCKeyFile string
	)

	cmd := &cobra.Command{
		Use:   "cat s3://<bucket>/<key>",
		Short: "Stream an S3 object directly to stdout",
		Long:  "Download an S3 object and stream its raw bytes directly to stdout without extra output.",
		Example: "  snowy s3 cat s3://docs/notes.txt\n" +
			"  snowy s3 cat s3://docs/notes.txt --range bytes=0-63\n" +
			"  snowy s3 cat s3://vault/secret.bin --sse-c-key-file ./key.bin",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			if format != OutputTable {
				return usageError("structured output (-o json/yaml) cannot be combined with 's3 cat'")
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

			input := &s3.GetObjectInput{
				Bucket: aws.String(uri.Bucket),
				Key:    aws.String(uri.Key),
			}
			if vid := strings.TrimSpace(versionID); vid != "" {
				input.VersionId = aws.String(vid)
			}
			if rng := strings.TrimSpace(byteRange); rng != "" {
				input.Range = aws.String(rng)
			}
			if sseCustomerKey != nil {
				input.SSECustomerAlgorithm = aws.String(sse.AlgorithmAES256)
				input.SSECustomerKey = aws.String(sseCustomerKey.Base64())
				input.SSECustomerKeyMD5 = aws.String(sseCustomerKey.keyMD5)
			}

			resp, err := client.GetObject(cmd.Context(), input)
			if err != nil {
				return formatS3ErrorValue(err)
			}
			defer func() { _ = resp.Body.Close() }()

			if _, err := io.Copy(cmd.OutOrStdout(), resp.Body); err != nil {
				return fmt.Errorf("stream object %s: %w", uri.String(), err)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&versionID, "version-id", "", "Read a specific object version ID")
	cmd.Flags().StringVar(&byteRange, "range", "", "Read a byte range (e.g. bytes=0-63)")
	cmd.Flags().StringVar(&sseCKey, "sse-c-key", "", "Base64-encoded 32-byte AES-256 customer key for SSE-C (prefer --sse-c-key-file to avoid process-list exposure)")
	cmd.Flags().StringVar(&sseCKeyFile, "sse-c-key-file", "", "Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for SSE-C")
	_ = cmd.MarkFlagFilename("sse-c-key-file")
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	registerNoFileFlagCompletions(cmd, "range", "sse-c-key")
	return cmd
}

func newS3MbCmd(rt *s3Runtime) *cobra.Command {
	var (
		storageType string
		objectLock  bool
	)

	cmd := &cobra.Command{
		Use:   "mb s3://<bucket>",
		Short: "Create an S3 bucket via the S3 API",
		Long:  "Create a new S3 bucket using S3 SigV4 credentials, with optional storage type and Object Lock.",
		Example: "  snowy s3 mb s3://scratch\n" +
			"  snowy s3 mb s3://scratch --type cas\n" +
			"  snowy s3 mb s3://archive --object-lock -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uri, err := parseS3BucketOnlyURI(args[0])
			if err != nil {
				return err
			}

			var normType string
			if rawType := strings.TrimSpace(storageType); rawType != "" {
				parsed, err := storage.ParseStorageType(rawType)
				if err != nil {
					return usageErrorf("invalid --type %q: expected cas, filetree, or memory", storageType)
				}
				normType = string(parsed)
			}

			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			input := &s3.CreateBucketInput{
				Bucket: aws.String(uri.Bucket),
			}
			if objectLock {
				input.ObjectLockEnabledForBucket = aws.Bool(true)
			}
			var optFns []func(*s3.Options)
			if normType != "" {
				optFns = append(optFns, func(o *s3.Options) {
					o.APIOptions = append(o.APIOptions, smithyhttp.AddHeaderValue("X-Snowy-Storage-Type", normType))
				})
			}
			if _, err := client.CreateBucket(cmd.Context(), input, optFns...); err != nil {
				return formatS3ErrorValue(err)
			}

			if format != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), format, s3BucketCreateResult{
					Created:     true,
					Bucket:      uri.Bucket,
					StorageType: normType,
					ObjectLock:  objectLock,
				})
			}
			if isQuiet(cmd) {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), sanitizeDisplayText(uri.Bucket))
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Created bucket %s.\n", sanitizeDisplayText(uri.String()))
			return err
		},
	}

	cmd.Flags().StringVar(&storageType, "type", "", "Bucket storage type: cas, filetree, or memory")
	cmd.Flags().BoolVar(&objectLock, "object-lock", false, "Enable S3 Object Lock on the new bucket")
	_ = cmd.RegisterFlagCompletionFunc("type", completeBucketTypes)
	return cmd
}

func newS3RbCmd(rt *s3Runtime) *cobra.Command {
	var (
		force bool
		yes   bool
	)

	cmd := &cobra.Command{
		Use:   "rb s3://<bucket>",
		Short: "Remove an S3 bucket via the S3 API",
		Long: "Delete an S3 bucket using S3 SigV4 credentials (guarded by confirmation or -y/--yes).\n" +
			"Pass --force to delete all objects, versions, delete markers, and active multipart uploads first.",
		Example: "  snowy s3 rb s3://scratch -y\n" +
			"  snowy s3 rb s3://scratch --force -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uri, err := parseS3BucketOnlyURI(args[0])
			if err != nil {
				return err
			}

			prompt := fmt.Sprintf("Delete bucket %s?", uri.String())
			if force {
				prompt = fmt.Sprintf("Permanently delete all objects/versions and remove bucket %s?", uri.String())
			}
			if err := ConfirmDestructive(cmd, yes, prompt); err != nil {
				return err
			}

			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			var deletedObjects, abortedUploads int
			if force {
				deletedObjects, abortedUploads, err = purgeS3BucketContents(cmd, client, uri.Bucket)
				if err != nil {
					return err
				}
			}

			if _, err := client.DeleteBucket(cmd.Context(), &s3.DeleteBucketInput{
				Bucket: aws.String(uri.Bucket),
			}); err != nil {
				return formatS3ErrorValue(err)
			}

			if format != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), format, s3BucketRemoveResult{
					Deleted:        true,
					Bucket:         uri.Bucket,
					DeletedObjects: deletedObjects,
					AbortedUploads: abortedUploads,
				})
			}
			if isQuiet(cmd) {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted bucket %s.\n", sanitizeDisplayText(uri.String()))
			return err
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "Delete all objects, versions, delete markers, and multipart uploads before removing bucket")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm bucket deletion without interactive prompt")
	return cmd
}

func purgeS3BucketContents(cmd *cobra.Command, client *s3.Client, bucket string) (deletedObjects, abortedUploads int, err error) {
	ctx := cmd.Context()
	for {
		page, err := client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
			Bucket: aws.String(bucket),
		})
		if err != nil {
			return deletedObjects, abortedUploads, formatS3ErrorValue(err)
		}
		matches := collectMatchingVersionIDs(page, "", true, s3RmGlobFilter{})
		if len(matches) == 0 {
			break
		}
		deleted, err := deleteS3VersionBatches(cmd, client, bucket, matches, false, OutputJSON, true)
		deletedObjects += len(deleted)
		if err != nil {
			return deletedObjects, abortedUploads, err
		}
		if len(deleted) == 0 {
			return deletedObjects, abortedUploads, fmt.Errorf("failed to make progress purging objects in bucket %s", bucket)
		}
		if !aws.ToBool(page.IsTruncated) {
			break
		}
	}

	aborted, err := abortAllMultipartUploads(ctx, client, bucket, "")
	abortedUploads = len(aborted)
	if err != nil {
		return deletedObjects, abortedUploads, err
	}
	return deletedObjects, abortedUploads, nil
}
