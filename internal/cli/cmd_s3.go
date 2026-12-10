package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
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
		return S3URI{}, fmt.Errorf("invalid S3 URI %q: must start with s3://", raw)
	}
	rest := strings.TrimPrefix(raw, "s3://")
	bucket, key, _ := strings.Cut(rest, "/")
	if bucket == "" || bucket == "." || bucket == ".." || strings.ContainsAny(bucket, " \t\r\n") {
		return S3URI{}, fmt.Errorf("invalid S3 URI %q: missing or invalid bucket name", raw)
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
		return S3URI{}, fmt.Errorf("invalid S3 object URI %q: missing object key", raw)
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
		Short: "S3 data-plane operations (ls, cp, mv, stat, rm, tag, lock, presign)",
	}
	flags.bind(cmd.PersistentFlags())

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
	Key      string `json:"key" yaml:"key"`
	Type     string `json:"type" yaml:"type"`
	Size     int64  `json:"size" yaml:"size"`
	Modified string `json:"modified,omitempty" yaml:"modified,omitempty"`
	ETag     string `json:"etag,omitempty" yaml:"etag,omitempty"`
}

type s3VersionListItem struct {
	Key            string `json:"key" yaml:"key"`
	Type           string `json:"type" yaml:"type"`
	VersionID      string `json:"version_id,omitempty" yaml:"version_id,omitempty"`
	IsLatest       bool   `json:"is_latest,omitempty" yaml:"is_latest,omitempty"`
	IsDeleteMarker bool   `json:"is_delete_marker,omitempty" yaml:"is_delete_marker,omitempty"`
	Size           int64  `json:"size,omitempty" yaml:"size,omitempty"`
	Modified       string `json:"modified,omitempty" yaml:"modified,omitempty"`
	ETag           string `json:"etag,omitempty" yaml:"etag,omitempty"`
}

type s3StatResult struct {
	Bucket                    string            `json:"bucket" yaml:"bucket"`
	Key                       string            `json:"key" yaml:"key"`
	VersionID                 string            `json:"version_id,omitempty" yaml:"version_id,omitempty"`
	Size                      int64             `json:"size" yaml:"size"`
	ETag                      string            `json:"etag" yaml:"etag"`
	ContentType               string            `json:"content_type" yaml:"content_type"`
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

func newS3LsCmd(rt *s3Runtime) *cobra.Command {
	var (
		recursive bool
		versions  bool
	)

	cmd := &cobra.Command{
		Use:               "ls [s3://bucket[/prefix]]",
		Short:             "List buckets or objects under an S3 URI",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			if versions && len(args) == 0 {
				return fmt.Errorf("--versions requires an s3://<bucket>[/<prefix>] URI")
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

func runS3LsBuckets(cmd *cobra.Command, client *s3.Client, format string) error {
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

	if format != "table" {
		return writeS3Structured(cmd.OutOrStdout(), format, items)
	}
	if len(items) == 0 {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "No buckets found.")
		return nil
	}

	tw := newS3TabWriter(cmd.OutOrStdout())
	_, _ = fmt.Fprintln(tw, "NAME\tCREATED")
	for _, item := range items {
		_, _ = fmt.Fprintf(tw, "%s\t%s\n", item.Name, item.Created)
	}
	return tw.Flush()
}

func runS3LsObjects(cmd *cobra.Command, client *s3.Client, uri S3URI, recursive bool, format string) error {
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
				Key:      aws.ToString(obj.Key),
				Type:     "object",
				Size:     aws.ToInt64(obj.Size),
				Modified: modified,
				ETag:     strings.Trim(aws.ToString(obj.ETag), "\""),
			})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Key != items[j].Key {
			return items[i].Key < items[j].Key
		}
		return items[i].Type < items[j].Type
	})

	if format != "table" {
		return writeS3Structured(cmd.OutOrStdout(), format, items)
	}
	if len(items) == 0 {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "No objects found.")
		return nil
	}

	tw := newS3TabWriter(cmd.OutOrStdout())
	_, _ = fmt.Fprintln(tw, "KEY\tSIZE\tMODIFIED")
	for _, item := range items {
		displayKey := sanitizeDisplayText(item.Key)
		if item.Type == "prefix" {
			_, _ = fmt.Fprintf(tw, "%s\tPRE\t\n", displayKey)
			continue
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", displayKey, formatIECBytes(item.Size), item.Modified)
	}
	return tw.Flush()
}

func runS3LsVersions(cmd *cobra.Command, client *s3.Client, uri S3URI, recursive bool, format string) error {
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
		page, err := paginator.NextPage(cmd.Context())
		if err != nil {
			return formatS3ErrorValue(err)
		}
		for _, cp := range page.CommonPrefixes {
			items = append(items, s3VersionListItem{
				Key:  aws.ToString(cp.Prefix),
				Type: "prefix",
			})
		}
		for _, v := range page.Versions {
			modified := ""
			if v.LastModified != nil {
				modified = v.LastModified.UTC().Format(time.RFC3339)
			}
			items = append(items, s3VersionListItem{
				Key:       aws.ToString(v.Key),
				Type:      "version",
				VersionID: aws.ToString(v.VersionId),
				IsLatest:  aws.ToBool(v.IsLatest),
				Size:      aws.ToInt64(v.Size),
				Modified:  modified,
				ETag:      strings.Trim(aws.ToString(v.ETag), "\""),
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
	}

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

	if format != "table" {
		return writeS3Structured(cmd.OutOrStdout(), format, items)
	}
	if len(items) == 0 {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "No object versions found.")
		return nil
	}

	tw := newS3TabWriter(cmd.OutOrStdout())
	_, _ = fmt.Fprintln(tw, "KEY\tVERSION_ID\tLATEST\tSIZE\tMODIFIED")
	for _, item := range items {
		displayKey := sanitizeDisplayText(item.Key)
		if item.Type == "prefix" {
			_, _ = fmt.Fprintf(tw, "%s\t\t\tPRE\t\n", displayKey)
			continue
		}
		displayVID := sanitizeDisplayText(item.VersionID)
		if item.IsDeleteMarker {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%t\t[DELETE MARKER]\t%s\n", displayKey, displayVID, item.IsLatest, item.Modified)
			continue
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%t\t%s\t%s\n", displayKey, displayVID, item.IsLatest, formatIECBytes(item.Size), item.Modified)
	}
	return tw.Flush()
}

func newS3StatCmd(rt *s3Runtime) *cobra.Command {
	var (
		versionID   string
		sseCKey     string
		sseCKeyFile string
	)

	cmd := &cobra.Command{
		Use:               "stat s3://<bucket>/<key>",
		Short:             "Show metadata for an S3 object",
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

			if format != "table" {
				return writeS3Structured(cmd.OutOrStdout(), format, res)
			}
			return writeS3StatTable(cmd.OutOrStdout(), res)
		},
	}

	cmd.Flags().StringVar(&versionID, "version-id", "", "Inspect a specific object version ID")
	cmd.Flags().StringVar(&sseCKey, "sse-c-key", "", "Base64-encoded 32-byte AES-256 customer key for SSE-C (prefer --sse-c-key-file to avoid process-list exposure)")
	cmd.Flags().StringVar(&sseCKeyFile, "sse-c-key-file", "", "Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for SSE-C")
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

func writeS3StatTable(out io.Writer, res s3StatResult) error {
	tw := newS3TabWriter(out)
	_, _ = fmt.Fprintf(tw, "Bucket:\t%s\n", sanitizeDisplayText(res.Bucket))
	_, _ = fmt.Fprintf(tw, "Key:\t%s\n", sanitizeDisplayText(res.Key))
	if res.VersionID != "" {
		_, _ = fmt.Fprintf(tw, "VersionId:\t%s\n", sanitizeDisplayText(res.VersionID))
	}
	_, _ = fmt.Fprintf(tw, "Size:\t%s\n", formatIECBytes(res.Size))
	_, _ = fmt.Fprintf(tw, "ETag:\t%s\n", sanitizeDisplayText(res.ETag))
	_, _ = fmt.Fprintf(tw, "Content-Type:\t%s\n", sanitizeDisplayText(res.ContentType))
	_, _ = fmt.Fprintf(tw, "Last-Modified:\t%s\n", sanitizeDisplayText(res.LastModified))
	if res.Expiration != "" {
		_, _ = fmt.Fprintf(tw, "Expiration:\t%s\n", sanitizeDisplayText(res.Expiration))
	}
	if res.WebsiteRedirectLocation != "" {
		_, _ = fmt.Fprintf(tw, "WebsiteRedirectLocation:\t%s\n", sanitizeDisplayText(res.WebsiteRedirectLocation))
	}
	if res.ChecksumAlgorithm != "" {
		_, _ = fmt.Fprintf(tw, "ChecksumAlgorithm:\t%s\n", sanitizeDisplayText(res.ChecksumAlgorithm))
	}
	if res.ChecksumType != "" {
		_, _ = fmt.Fprintf(tw, "ChecksumType:\t%s\n", sanitizeDisplayText(res.ChecksumType))
	}
	if res.ChecksumValue != "" {
		_, _ = fmt.Fprintf(tw, "ChecksumValue:\t%s\n", sanitizeDisplayText(res.ChecksumValue))
	}
	if res.PartsCount > 0 {
		_, _ = fmt.Fprintf(tw, "PartsCount:\t%d\n", res.PartsCount)
	}
	if res.TagCount > 0 {
		_, _ = fmt.Fprintf(tw, "TagCount:\t%d\n", res.TagCount)
	}
	if res.ObjectLockMode != "" {
		_, _ = fmt.Fprintf(tw, "ObjectLockMode:\t%s\n", sanitizeDisplayText(res.ObjectLockMode))
	}
	if res.ObjectLockRetainUntilDate != "" {
		_, _ = fmt.Fprintf(tw, "ObjectLockRetainUntilDate:\t%s\n", sanitizeDisplayText(res.ObjectLockRetainUntilDate))
	}
	if res.ObjectLockLegalHoldStatus != "" {
		_, _ = fmt.Fprintf(tw, "ObjectLockLegalHoldStatus:\t%s\n", sanitizeDisplayText(res.ObjectLockLegalHoldStatus))
	}
	if res.SSEAlgorithm != "" {
		_, _ = fmt.Fprintf(tw, "SSEAlgorithm:\t%s\n", sanitizeDisplayText(res.SSEAlgorithm))
	}
	if res.SSECustomerAlgorithm != "" {
		_, _ = fmt.Fprintf(tw, "SSECustomerAlgorithm:\t%s\n", sanitizeDisplayText(res.SSECustomerAlgorithm))
	}
	if res.SSECustomerKeyMD5 != "" {
		_, _ = fmt.Fprintf(tw, "SSECustomerKeyMD5:\t%s\n", sanitizeDisplayText(res.SSECustomerKeyMD5))
	}
	if len(res.Metadata) > 0 {
		keys := make([]string, 0, len(res.Metadata))
		for k := range res.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			_, _ = fmt.Fprintf(tw, "Metadata.%s:\t%s\n", sanitizeDisplayText(k), sanitizeDisplayText(res.Metadata[k]))
		}
	}
	return tw.Flush()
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
		Use:               "rm s3://<bucket>[/<key>]",
		Short:             "Delete an S3 object, specific version, all versions, or recursively delete a prefix",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			vid := strings.TrimSpace(versionID)
			if vid != "" && (recursive || allVersions) {
				return fmt.Errorf("--version-id cannot be combined with --recursive or --all-versions")
			}

			if allVersions {
				return runS3RmAllVersionsCmd(cmd, rt, args[0], recursive, bypassGovernance, yes)
			}

			if !recursive {
				uri, err := ParseS3ObjectURI(args[0])
				if err != nil {
					return err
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
				if vid != "" {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "deleted %s (version %s)\n", sanitizeDisplayText(uri.String()), sanitizeDisplayText(vid))
					return nil
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "deleted %s\n", sanitizeDisplayText(uri.String()))
				return nil
			}

			uri, err := ParseS3URI(args[0])
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Delete all objects under %s?", uri.String())); err != nil {
				return err
			}
			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			return runS3RmRecursive(cmd.Context(), client, uri, bypassGovernance, cmd.OutOrStdout())
		},
	}
	cmd.Flags().BoolVarP(&recursive, "recursive", "r", false, "Recursively delete all objects under prefix")
	cmd.Flags().StringVar(&versionID, "version-id", "", "Permanently delete a specific object version or delete marker")
	cmd.Flags().BoolVar(&allVersions, "all-versions", false, "Permanently delete all object versions and delete markers")
	cmd.Flags().BoolVar(&bypassGovernance, "bypass-governance", false, "Bypass active GOVERNANCE Object Lock retention (admin/owner only)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm destructive deletion without interactive prompt")
	return cmd
}

func runS3RmAllVersionsCmd(cmd *cobra.Command, rt *s3Runtime, rawURI string, recursive, bypassGovernance, yes bool) error {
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

	return runS3RmAllVersions(cmd.Context(), client, uri, recursive, bypassGovernance, cmd.OutOrStdout())
}

func runS3RmAllVersions(ctx context.Context, client *s3.Client, uri S3URI, recursive, bypassGovernance bool, out io.Writer) error {
	var prefix *string
	if uri.Key != "" {
		prefix = aws.String(uri.Key)
	}

	totalDeleted := 0
	// Re-list from the start after deleting each page instead of passing deleted
	// (NextKeyMarker, NextVersionIdMarker) values, which can be invalidated when
	// a single key spans >1,000 versions across pages.
	for {
		page, err := client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
			Bucket: aws.String(uri.Bucket),
			Prefix: prefix,
		})
		if err != nil {
			return formatS3ErrorValue(err)
		}

		matches := collectMatchingVersionIDs(page, uri.Key, recursive)
		// With Prefix=uri.Key, exact key matches always sort before any suffixed keys;
		// zero matches from the start means no target versions remain.
		if len(matches) == 0 {
			break
		}

		deletedThisPage, err := deleteS3VersionBatches(ctx, client, uri.Bucket, matches, bypassGovernance, out)
		totalDeleted += deletedThisPage
		if err != nil {
			return err
		}
		if deletedThisPage == 0 {
			return fmt.Errorf("failed to make progress deleting object versions for %s", uri.String())
		}
		if !aws.ToBool(page.IsTruncated) {
			break
		}
	}

	if totalDeleted == 0 {
		_, _ = fmt.Fprintf(out, "deleted 0 object versions for %s\n", sanitizeDisplayText(uri.String()))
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

func deleteS3VersionBatches(ctx context.Context, client *s3.Client, bucket string, objects []types.ObjectIdentifier, bypassGovernance bool, out io.Writer) (int, error) {
	deletedTotal := 0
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
		resp, err := client.DeleteObjects(ctx, delInput)
		if err != nil {
			return deletedTotal, formatS3ErrorValue(err)
		}
		for _, del := range resp.Deleted {
			deletedTotal++
			vid := aws.ToString(del.VersionId)
			if vid != "" {
				_, _ = fmt.Fprintf(out, "deleted s3://%s/%s (version %s)\n", sanitizeDisplayText(bucket), sanitizeDisplayText(aws.ToString(del.Key)), sanitizeDisplayText(vid))
			} else {
				_, _ = fmt.Fprintf(out, "deleted s3://%s/%s\n", sanitizeDisplayText(bucket), sanitizeDisplayText(aws.ToString(del.Key)))
			}
		}
		if len(resp.Errors) > 0 {
			first := resp.Errors[0]
			return deletedTotal, fmt.Errorf("S3 error (%s) deleting %s: %s",
				aws.ToString(first.Code),
				aws.ToString(first.Key),
				ensureSentence(collapseWhitespace(aws.ToString(first.Message))),
			)
		}
	}
	return deletedTotal, nil
}

func runS3RmRecursive(ctx context.Context, client *s3.Client, uri S3URI, bypassGovernance bool, out io.Writer) error {
	input := &s3.ListObjectsV2Input{
		Bucket: aws.String(uri.Bucket),
	}
	if uri.Key != "" {
		input.Prefix = aws.String(uri.Key)
	}

	batch := make([]types.ObjectIdentifier, 0, s3DeleteBatchSize)
	totalDeleted := 0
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
		resp, err := client.DeleteObjects(ctx, delInput)
		if err != nil {
			return formatS3ErrorValue(err)
		}
		for _, del := range resp.Deleted {
			totalDeleted++
			_, _ = fmt.Fprintf(out, "deleted s3://%s/%s\n", sanitizeDisplayText(uri.Bucket), sanitizeDisplayText(aws.ToString(del.Key)))
		}
		if len(resp.Errors) > 0 {
			first := resp.Errors[0]
			return fmt.Errorf("S3 error (%s) deleting %s: %s",
				aws.ToString(first.Code),
				aws.ToString(first.Key),
				ensureSentence(collapseWhitespace(aws.ToString(first.Message))),
			)
		}
		batch = batch[:0]
		return nil
	}

	paginator := s3.NewListObjectsV2Paginator(client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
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
	if totalDeleted == 0 {
		_, _ = fmt.Fprintf(out, "deleted 0 objects under %s\n", sanitizeDisplayText(uri.String()))
	}
	return nil
}

func newS3PresignCmd(rt *s3Runtime) *cobra.Command {
	var (
		ttlRaw string
		method string
	)

	cmd := &cobra.Command{
		Use:               "presign s3://<bucket>/<key>",
		Short:             "Generate a SigV4 presigned URL for an S3 object",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			uri, err := ParseS3ObjectURI(args[0])
			if err != nil {
				return err
			}
			ttl, err := ParseDuration(ttlRaw)
			if err != nil || ttl <= 0 {
				return fmt.Errorf("invalid --ttl %q: must be a positive duration", ttlRaw)
			}
			if ttl > s3MaxPresignTTL {
				return fmt.Errorf("invalid --ttl %q: maximum presign duration is 7d", ttlRaw)
			}

			normMethod := strings.ToUpper(strings.TrimSpace(method))
			if normMethod != "GET" && normMethod != "PUT" {
				return fmt.Errorf("invalid --method %q: expected GET or PUT", method)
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

			_, _ = fmt.Fprintln(cmd.OutOrStdout(), signedURL)
			return nil
		},
	}
	cmd.Flags().StringVar(&ttlRaw, "ttl", "15m", "Presigned URL lifetime (e.g. 15m, 1h, 7d)")
	cmd.Flags().StringVar(&method, "method", "GET", "HTTP method to sign: GET or PUT")
	return cmd
}

func newS3TabWriter(out io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
}

func formatIECBytes(n int64) string {
	if n < 0 {
		return fmt.Sprintf("%d B", n)
	}
	const unit = int64(1024)
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	val := float64(n)
	idx := -1
	for val >= float64(unit) && idx < len(units)-1 {
		val /= float64(unit)
		idx++
	}
	return fmt.Sprintf("%.1f %s", val, units[idx])
}

func writeS3Structured(out io.Writer, format string, value any) error {
	switch format {
	case "json":
		enc := json.NewEncoder(out)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(value)
	case "yaml":
		if s3YAMLMarshaler != nil {
			b, err := s3YAMLMarshaler(value)
			if err != nil {
				return err
			}
			_, err = out.Write(b)
			return err
		}
		b, err := marshalFallbackYAML(value)
		if err != nil {
			return err
		}
		_, err = out.Write(b)
		return err
	default:
		return fmt.Errorf("unsupported structured output format %q", format)
	}
}

func marshalFallbackYAML(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	writeYAMLNode(&buf, generic, 0)
	if buf.Len() == 0 || buf.Bytes()[buf.Len()-1] != '\n' {
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}

func writeYAMLNode(buf *bytes.Buffer, node any, indent int) {
	prefix := strings.Repeat("  ", indent)
	switch val := node.(type) {
	case []any:
		if len(val) == 0 {
			buf.WriteString("[]\n")
			return
		}
		for _, elem := range val {
			if m, ok := elem.(map[string]any); ok {
				writeYAMLMapListItem(buf, m, indent)
				continue
			}
			buf.WriteString(prefix + "- ")
			writeYAMLScalar(buf, elem)
			buf.WriteByte('\n')
		}
	case map[string]any:
		if len(val) == 0 {
			buf.WriteString("{}\n")
			return
		}
		writeYAMLMap(buf, val, indent)
	default:
		buf.WriteString(prefix)
		writeYAMLScalar(buf, val)
		buf.WriteByte('\n')
	}
}

func writeYAMLMap(buf *bytes.Buffer, m map[string]any, indent int) {
	prefix := strings.Repeat("  ", indent)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := m[k]
		switch child := v.(type) {
		case map[string]any:
			if len(child) == 0 {
				buf.WriteString(prefix + k + ": {}\n")
				continue
			}
			buf.WriteString(prefix + k + ":\n")
			writeYAMLMap(buf, child, indent+1)
		case []any:
			if len(child) == 0 {
				buf.WriteString(prefix + k + ": []\n")
				continue
			}
			buf.WriteString(prefix + k + ":\n")
			writeYAMLNode(buf, child, indent+1)
		default:
			buf.WriteString(prefix + k + ": ")
			writeYAMLScalar(buf, v)
			buf.WriteByte('\n')
		}
	}
}

func writeYAMLMapListItem(buf *bytes.Buffer, m map[string]any, indent int) {
	prefix := strings.Repeat("  ", indent)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		buf.WriteString(prefix + "- {}\n")
		return
	}
	for i, k := range keys {
		lead := prefix + "  "
		if i == 0 {
			lead = prefix + "- "
		}
		v := m[k]
		switch child := v.(type) {
		case map[string]any:
			buf.WriteString(lead + k + ":\n")
			writeYAMLMap(buf, child, indent+2)
		case []any:
			buf.WriteString(lead + k + ":\n")
			writeYAMLNode(buf, child, indent+2)
		default:
			buf.WriteString(lead + k + ": ")
			writeYAMLScalar(buf, v)
			buf.WriteByte('\n')
		}
	}
}

func writeYAMLScalar(buf *bytes.Buffer, v any) {
	switch s := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		buf.WriteString(strconv.FormatBool(s))
	case json.Number:
		buf.WriteString(s.String())
	case string:
		if needsYAMLQuote(s) {
			buf.WriteString(strconv.Quote(s))
		} else {
			buf.WriteString(s)
		}
	default:
		buf.WriteString(strconv.Quote(fmt.Sprint(v)))
	}
}

func needsYAMLQuote(s string) bool {
	if s == "" || s == "true" || s == "false" || s == "null" || s == "~" {
		return true
	}
	if strings.ContainsAny(s, ":#{}[]&*!|>'\"%@`\n\r\t") {
		return true
	}
	return s[0] == ' ' || s[len(s)-1] == ' ' || s[0] == '-' || s[0] == '?'
}
