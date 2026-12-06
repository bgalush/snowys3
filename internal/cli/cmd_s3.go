package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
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
	cfg, err := ResolveS3ClientConfig(cmd.Flags(), r.flags, os.LookupEnv)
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
	cfg, err := ResolveS3ClientConfig(cmd.Flags(), r.flags, os.LookupEnv)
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
		Short: "S3 data-plane operations (ls, cp, mv, stat, rm, presign)",
	}
	flags.bind(cmd.PersistentFlags())

	cmd.AddCommand(
		newS3LsCmd(rt),
		newS3CpCmd(rt),
		newS3MvCmd(rt),
		newS3StatCmd(rt),
		newS3RmCmd(rt),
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

type s3StatResult struct {
	Bucket       string            `json:"bucket" yaml:"bucket"`
	Key          string            `json:"key" yaml:"key"`
	Size         int64             `json:"size" yaml:"size"`
	ETag         string            `json:"etag" yaml:"etag"`
	ContentType  string            `json:"content_type" yaml:"content_type"`
	LastModified string            `json:"last_modified" yaml:"last_modified"`
	Metadata     map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty"`
}

func newS3LsCmd(rt *s3Runtime) *cobra.Command {
	var recursive bool

	cmd := &cobra.Command{
		Use:               "ls [s3://bucket[/prefix]]",
		Short:             "List buckets or objects under an S3 URI",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, os.LookupEnv)
			if err != nil {
				return err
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
			return runS3LsObjects(cmd, client, uri, recursive, format)
		},
	}
	cmd.Flags().BoolVarP(&recursive, "recursive", "r", false, "List objects recursively without '/' delimiter")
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
		if item.Type == "prefix" {
			_, _ = fmt.Fprintf(tw, "%s\tPRE\t\n", item.Key)
			continue
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", item.Key, formatIECBytes(item.Size), item.Modified)
	}
	return tw.Flush()
}

func newS3StatCmd(rt *s3Runtime) *cobra.Command {
	return &cobra.Command{
		Use:               "stat s3://<bucket>/<key>",
		Short:             "Show metadata for an S3 object",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, os.LookupEnv)
			if err != nil {
				return err
			}
			uri, err := ParseS3ObjectURI(args[0])
			if err != nil {
				return err
			}
			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			resp, err := client.HeadObject(cmd.Context(), &s3.HeadObjectInput{
				Bucket: aws.String(uri.Bucket),
				Key:    aws.String(uri.Key),
			})
			if err != nil {
				return formatS3ErrorValue(err)
			}

			lastMod := ""
			if resp.LastModified != nil {
				lastMod = resp.LastModified.UTC().Format(time.RFC3339)
			}
			res := s3StatResult{
				Bucket:       uri.Bucket,
				Key:          uri.Key,
				Size:         aws.ToInt64(resp.ContentLength),
				ETag:         strings.Trim(aws.ToString(resp.ETag), "\""),
				ContentType:  aws.ToString(resp.ContentType),
				LastModified: lastMod,
				Metadata:     resp.Metadata,
			}

			if format != "table" {
				return writeS3Structured(cmd.OutOrStdout(), format, res)
			}
			return writeS3StatTable(cmd.OutOrStdout(), res)
		},
	}
}

func writeS3StatTable(out io.Writer, res s3StatResult) error {
	tw := newS3TabWriter(out)
	_, _ = fmt.Fprintf(tw, "Bucket:\t%s\n", res.Bucket)
	_, _ = fmt.Fprintf(tw, "Key:\t%s\n", res.Key)
	_, _ = fmt.Fprintf(tw, "Size:\t%s\n", formatIECBytes(res.Size))
	_, _ = fmt.Fprintf(tw, "ETag:\t%s\n", res.ETag)
	_, _ = fmt.Fprintf(tw, "Content-Type:\t%s\n", res.ContentType)
	_, _ = fmt.Fprintf(tw, "Last-Modified:\t%s\n", res.LastModified)
	if len(res.Metadata) > 0 {
		keys := make([]string, 0, len(res.Metadata))
		for k := range res.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			_, _ = fmt.Fprintf(tw, "Metadata.%s:\t%s\n", k, res.Metadata[k])
		}
	}
	return tw.Flush()
}

func newS3RmCmd(rt *s3Runtime) *cobra.Command {
	var (
		recursive bool
		yes       bool
	)

	cmd := &cobra.Command{
		Use:               "rm s3://<bucket>[/<key>]",
		Short:             "Delete an S3 object or recursively delete a prefix",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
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

				if _, err := client.DeleteObject(cmd.Context(), &s3.DeleteObjectInput{
					Bucket: aws.String(uri.Bucket),
					Key:    aws.String(uri.Key),
				}); err != nil {
					return formatS3ErrorValue(err)
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "deleted %s\n", uri.String())
				return nil
			}

			uri, err := ParseS3URI(args[0])
			if err != nil {
				return err
			}
			if err := confirmS3RecursiveDelete(cmd, yes, uri); err != nil {
				return err
			}
			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			return runS3RmRecursive(cmd.Context(), client, uri, cmd.OutOrStdout())
		},
	}
	cmd.Flags().BoolVarP(&recursive, "recursive", "r", false, "Recursively delete all objects under prefix")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm recursive deletion without interactive prompt")
	return cmd
}

func confirmS3RecursiveDelete(cmd *cobra.Command, yes bool, uri S3URI) error {
	if yes {
		return nil
	}
	if !isS3TerminalReader(cmd.InOrStdin()) {
		return errors.New("recursive delete requires confirmation; pass -y/--yes in non-interactive mode")
	}
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Delete all objects under %s? [y/N]: ", uri.String())
	reader := bufio.NewReader(cmd.InOrStdin())
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read confirmation: %w", err)
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	if answer != "y" && answer != "yes" {
		return errors.New("delete aborted")
	}
	return nil
}

func runS3RmRecursive(ctx context.Context, client *s3.Client, uri S3URI, out io.Writer) error {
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
		resp, err := client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: aws.String(uri.Bucket),
			Delete: &types.Delete{
				Objects: batch,
				Quiet:   aws.Bool(false),
			},
		})
		if err != nil {
			return formatS3ErrorValue(err)
		}
		for _, del := range resp.Deleted {
			totalDeleted++
			_, _ = fmt.Fprintf(out, "deleted s3://%s/%s\n", uri.Bucket, aws.ToString(del.Key))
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
		_, _ = fmt.Fprintf(out, "deleted 0 objects under %s\n", uri.String())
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

func isS3TerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func writeS3Structured(out io.Writer, format string, value any) error {
	switch format {
	case "json":
		enc := json.NewEncoder(out)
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
