package cli

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // G501: AWS S3 Content-MD5 integrity header requires MD5
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/spf13/cobra"
)

const maxLifecycleFileBytes = 256 << 10

type bucketVersioningResult struct {
	Bucket string `json:"bucket" yaml:"bucket"`
	Status string `json:"status" yaml:"status"`
}

type apiLifecycleRunResult struct {
	Bucket                    string `json:"bucket" yaml:"bucket"`
	DryRun                    bool   `json:"dry_run" yaml:"dry_run"`
	RulesEvaluated            int    `json:"rules_evaluated" yaml:"rules_evaluated"`
	ExpiredObjects            int64  `json:"expired_objects" yaml:"expired_objects"`
	ExpiredDeleteMarkers      int64  `json:"expired_delete_markers" yaml:"expired_delete_markers"`
	ExpiredNoncurrentVersions int64  `json:"expired_noncurrent_versions" yaml:"expired_noncurrent_versions"`
	SkippedLockedVersions     int64  `json:"skipped_locked_versions" yaml:"skipped_locked_versions"`
	AbortedMultiparts         int64  `json:"aborted_multiparts" yaml:"aborted_multiparts"`
	BytesReclaimed            int64  `json:"bytes_reclaimed" yaml:"bytes_reclaimed"`
}

type cliLifecycleConfig struct {
	Bucket string             `json:"bucket" yaml:"bucket"`
	Rules  []cliLifecycleRule `json:"rules" yaml:"rules"`
}

type cliLifecycleRule struct {
	ID                             string                     `json:"id" yaml:"id"`
	Status                         string                     `json:"status" yaml:"status"`
	Filter                         *cliLifecycleFilter        `json:"filter,omitempty" yaml:"filter,omitempty"`
	Expiration                     *cliLifecycleExpiration    `json:"expiration,omitempty" yaml:"expiration,omitempty"`
	NoncurrentVersionExpiration    *cliLifecycleNoncurrentExp `json:"noncurrent_version_expiration,omitempty" yaml:"noncurrent_version_expiration,omitempty"`
	AbortIncompleteMultipartUpload *cliLifecycleAbortMPU      `json:"abort_incomplete_multipart_upload,omitempty" yaml:"abort_incomplete_multipart_upload,omitempty"`
}

type cliLifecycleFilter struct {
	Prefix                string      `json:"prefix,omitempty" yaml:"prefix,omitempty"`
	Tags                  []s3TagItem `json:"tags,omitempty" yaml:"tags,omitempty"`
	ObjectSizeGreaterThan *int64      `json:"object_size_greater_than,omitempty" yaml:"object_size_greater_than,omitempty"`
	ObjectSizeLessThan    *int64      `json:"object_size_less_than,omitempty" yaml:"object_size_less_than,omitempty"`
}

type cliLifecycleExpiration struct {
	Days                      *int32 `json:"days,omitempty" yaml:"days,omitempty"`
	Date                      string `json:"date,omitempty" yaml:"date,omitempty"`
	ExpiredObjectDeleteMarker *bool  `json:"expired_object_delete_marker,omitempty" yaml:"expired_object_delete_marker,omitempty"`
}

type cliLifecycleNoncurrentExp struct {
	NoncurrentDays          *int32 `json:"noncurrent_days,omitempty" yaml:"noncurrent_days,omitempty"`
	NewerNoncurrentVersions *int32 `json:"newer_noncurrent_versions,omitempty" yaml:"newer_noncurrent_versions,omitempty"`
}

type cliLifecycleAbortMPU struct {
	DaysAfterInitiation *int32 `json:"days_after_initiation,omitempty" yaml:"days_after_initiation,omitempty"`
}

func newBucketVersioningCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "versioning",
		Short: "Manage object versioning on a bucket",
	}
	cmd.AddCommand(
		newBucketVersioningGetCmd(),
		newBucketVersioningSetCmd("enable", "Enable object versioning on a bucket", types.BucketVersioningStatusEnabled),
		newBucketVersioningSetCmd("suspend", "Suspend object versioning on a bucket", types.BucketVersioningStatusSuspended),
	)
	return cmd
}

func newBucketVersioningGetCmd() *cobra.Command {
	var sFlags s3FlagValues

	cmd := &cobra.Command{
		Use:   "get <bucket>",
		Short: "Show the object versioning status for a bucket",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveBucketS3OutputFormat(cmd, &sFlags)
			if err != nil {
				return err
			}
			_, client, cleanup, err := connectBucketS3(cmd, &sFlags)
			if err != nil {
				return err
			}
			defer cleanup()

			resp, err := client.GetBucketVersioning(cmd.Context(), &s3.GetBucketVersioningInput{
				Bucket: aws.String(args[0]),
			})
			if err != nil {
				return formatS3ErrorValue(err)
			}

			status := "Unversioned"
			if resp.Status != "" {
				status = string(resp.Status)
			}
			return renderBucketVersioning(cmd, format, bucketVersioningResult{
				Bucket: args[0],
				Status: status,
			})
		},
	}

	sFlags.bind(cmd.Flags())
	return cmd
}

func newBucketVersioningSetCmd(verb, short string, targetStatus types.BucketVersioningStatus) *cobra.Command {
	var sFlags s3FlagValues

	cmd := &cobra.Command{
		Use:   verb + " <bucket>",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveBucketS3OutputFormat(cmd, &sFlags)
			if err != nil {
				return err
			}
			_, client, cleanup, err := connectBucketS3(cmd, &sFlags)
			if err != nil {
				return err
			}
			defer cleanup()

			if _, err := client.PutBucketVersioning(cmd.Context(), &s3.PutBucketVersioningInput{
				Bucket: aws.String(args[0]),
				VersioningConfiguration: &types.VersioningConfiguration{
					Status: targetStatus,
				},
			}); err != nil {
				return formatS3ErrorValue(err)
			}

			return renderBucketVersioning(cmd, format, bucketVersioningResult{
				Bucket: args[0],
				Status: string(targetStatus),
			})
		},
	}

	sFlags.bind(cmd.Flags())
	return cmd
}

func renderBucketVersioning(cmd *cobra.Command, format OutputFormat, res bucketVersioningResult) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
		{"BUCKET", sanitizeDisplayText(res.Bucket)},
		{"STATUS", res.Status},
	})
}

func newBucketLifecycleCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "lifecycle",
		Short: "Manage bucket lifecycle rules and execute lifecycle evaluation runs",
	}
	cmd.AddCommand(
		newBucketLifecycleGetCmd(),
		newBucketLifecycleSetCmd(),
		newBucketLifecycleDeleteCmd(),
		newBucketLifecycleRunCmd(),
	)
	return cmd
}

func newBucketLifecycleGetCmd() *cobra.Command {
	var sFlags s3FlagValues

	cmd := &cobra.Command{
		Use:   "get <bucket>",
		Short: "Display a bucket's lifecycle configuration",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveLifecycleGetOutputFormat(cmd, &sFlags)
			if err != nil {
				return err
			}
			cfg, client, hc, err := connectBucketS3WithHTTP(cmd, &sFlags)
			if err != nil {
				return err
			}
			defer hc.Close()

			if format == "xml" {
				rawXML, err := rawS3GetBucketLifecycleXML(cmd.Context(), cfg, hc.client, args[0])
				if err != nil {
					return err
				}
				if _, err := cmd.OutOrStdout().Write(rawXML); err != nil {
					return err
				}
				if len(rawXML) > 0 && rawXML[len(rawXML)-1] != '\n' {
					_, err = fmt.Fprintln(cmd.OutOrStdout())
					return err
				}
				return nil
			}

			resp, err := client.GetBucketLifecycleConfiguration(cmd.Context(), &s3.GetBucketLifecycleConfigurationInput{
				Bucket: aws.String(args[0]),
			})
			if err != nil {
				return formatS3ErrorValue(err)
			}

			rules := convertLifecycleRules(resp.Rules)
			outFmt := OutputFormat(format)
			if outFmt != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), outFmt, cliLifecycleConfig{
					Bucket: args[0],
					Rules:  rules,
				})
			}
			if len(rules) == 0 {
				return WriteEmptyList(cmd, OutputTable, "lifecycle rules")
			}

			rows := make([][]string, len(rules))
			for i, r := range rules {
				rows[i] = []string{
					sanitizeDisplayText(r.ID),
					r.Status,
					sanitizeDisplayText(formatLifecycleFilterSummary(r.Filter)),
					sanitizeDisplayText(formatLifecycleActionsSummary(r)),
				}
			}
			return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"ID", "STATUS", "FILTER", "ACTIONS"}, rows)
		},
	}

	sFlags.bind(cmd.Flags())
	if f := cmd.Flags().Lookup("output"); f != nil {
		f.Usage = "Output format: table, json, yaml, or xml (SNOWY_OUTPUT)"
	}
	return cmd
}

func newBucketLifecycleSetCmd() *cobra.Command {
	var sFlags s3FlagValues
	var filePath string

	cmd := &cobra.Command{
		Use:   "set <bucket> --file <path|->",
		Short: "Upload an S3 Lifecycle XML configuration file to a bucket",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveBucketS3OutputFormat(cmd, &sFlags)
			if err != nil {
				return err
			}
			if strings.TrimSpace(filePath) == "" {
				return errors.New("--file is required (pass a path to an S3 Lifecycle XML file or '-' for stdin)")
			}

			xmlBody, err := readLifecycleXMLInput(cmd, filePath)
			if err != nil {
				return err
			}

			cfg, _, hc, err := connectBucketS3WithHTTP(cmd, &sFlags)
			if err != nil {
				return err
			}
			defer hc.Close()

			if err := rawS3PutBucketLifecycleXML(cmd.Context(), cfg, hc.client, args[0], xmlBody); err != nil {
				return err
			}

			if format != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), format, map[string]any{
					"bucket":     args[0],
					"configured": true,
				})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Updated lifecycle configuration for bucket %s.\n", sanitizeDisplayText(args[0]))
			return err
		},
	}

	sFlags.bind(cmd.Flags())
	cmd.Flags().StringVarP(&filePath, "file", "f", "", "Path to S3 Lifecycle XML file (or '-' for stdin)")
	return cmd
}

func newBucketLifecycleDeleteCmd() *cobra.Command {
	var sFlags s3FlagValues
	var yes bool

	cmd := &cobra.Command{
		Use:   "delete <bucket>",
		Short: "Delete a bucket's lifecycle configuration",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveBucketS3OutputFormat(cmd, &sFlags)
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Delete lifecycle configuration on bucket %q?", args[0])); err != nil {
				return err
			}

			_, client, cleanup, err := connectBucketS3(cmd, &sFlags)
			if err != nil {
				return err
			}
			defer cleanup()

			if _, err := client.DeleteBucketLifecycle(cmd.Context(), &s3.DeleteBucketLifecycleInput{
				Bucket: aws.String(args[0]),
			}); err != nil {
				return formatS3ErrorValue(err)
			}

			if format != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), format, map[string]any{
					"bucket":  args[0],
					"deleted": true,
				})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted lifecycle configuration for bucket %s.\n", sanitizeDisplayText(args[0]))
			return err
		},
	}

	sFlags.bind(cmd.Flags())
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func newBucketLifecycleRunCmd() *cobra.Command {
	var cFlags clientFlagValues
	var dryRun bool

	cmd := &cobra.Command{
		Use:   "run <bucket>",
		Short: "Evaluate a bucket's lifecycle rules immediately via the Control Plane",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}

			path := fmt.Sprintf("/snowy/api/v1/buckets/%s/lifecycle/run", url.PathEscape(args[0]))
			payload := map[string]bool{"dry_run": dryRun}
			var res apiLifecycleRunResult
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, path, payload, &res); err != nil {
				return err
			}

			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, res)
			}
			return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
				{"BUCKET", sanitizeDisplayText(res.Bucket)},
				{"DRY_RUN", strconv.FormatBool(res.DryRun)},
				{"RULES_EVALUATED", strconv.Itoa(res.RulesEvaluated)},
				{"EXPIRED_OBJECTS", strconv.FormatInt(res.ExpiredObjects, 10)},
				{"EXPIRED_DELETE_MARKERS", strconv.FormatInt(res.ExpiredDeleteMarkers, 10)},
				{"EXPIRED_NONCURRENT_VERSIONS", strconv.FormatInt(res.ExpiredNoncurrentVersions, 10)},
				{"SKIPPED_LOCKED_VERSIONS", strconv.FormatInt(res.SkippedLockedVersions, 10)},
				{"ABORTED_MULTIPARTS", strconv.FormatInt(res.AbortedMultiparts, 10)},
				{"BYTES_RECLAIMED", FormatIECBytes(res.BytesReclaimed)},
			})
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview lifecycle expirations without mutating objects or multipart uploads")
	return cmd
}

func resolveBucketS3OutputFormat(cmd *cobra.Command, flags *s3FlagValues) (OutputFormat, error) {
	raw, err := resolveS3OutputFormat(cmd.Flags(), flags, lookupEnv(cmd))
	if err != nil {
		return "", err
	}
	return OutputFormat(raw), nil
}

func resolveLifecycleGetOutputFormat(cmd *cobra.Command, flags *s3FlagValues) (string, error) {
	raw := "table"
	if v, ok := lookupEnvKey(cmd, "SNOWY_OUTPUT"); ok && strings.TrimSpace(v) != "" {
		raw = strings.TrimSpace(v)
	}
	if cmd.Flags().Changed("output") && flags != nil {
		raw = strings.TrimSpace(flags.output)
	}
	format := strings.ToLower(raw)
	switch format {
	case "table", "json", "yaml", "xml":
		return format, nil
	default:
		return "", fmt.Errorf("invalid output format %q: expected table, json, yaml, or xml", raw)
	}
}

func connectBucketS3(cmd *cobra.Command, flags *s3FlagValues) (S3ClientConfig, *s3.Client, func(), error) {
	cfg, err := ResolveS3ClientConfig(cmd.Flags(), flags, lookupEnv(cmd))
	if err != nil {
		return S3ClientConfig{}, nil, nil, err
	}
	client, hc, err := newS3Client(cmd.Context(), cfg)
	if err != nil {
		return S3ClientConfig{}, nil, nil, err
	}
	return cfg, client, hc.CloseIdleConnections, nil
}

func connectBucketS3WithHTTP(cmd *cobra.Command, flags *s3FlagValues) (S3ClientConfig, *s3.Client, *httpClientCloser, error) {
	cfg, err := ResolveS3ClientConfig(cmd.Flags(), flags, lookupEnv(cmd))
	if err != nil {
		return S3ClientConfig{}, nil, nil, err
	}
	client, hc, err := newS3Client(cmd.Context(), cfg)
	if err != nil {
		return S3ClientConfig{}, nil, nil, err
	}
	return cfg, client, &httpClientCloser{client: hc}, nil
}

func readLifecycleXMLInput(cmd *cobra.Command, filePath string) ([]byte, error) {
	var r io.Reader
	if filePath == "-" {
		r = cmd.InOrStdin()
	} else {
		f, err := os.Open(filepath.Clean(filePath)) //nolint:gosec // G304: user-specified lifecycle XML file path
		if err != nil {
			return nil, fmt.Errorf("open lifecycle file %s: %w", filePath, err)
		}
		defer func() { _ = f.Close() }()
		r = f
	}

	data, err := io.ReadAll(io.LimitReader(r, maxLifecycleFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read lifecycle XML: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("lifecycle XML input is empty")
	}
	if len(data) > maxLifecycleFileBytes {
		return nil, fmt.Errorf("lifecycle XML input exceeds maximum size of %d bytes", maxLifecycleFileBytes)
	}
	return data, nil
}

func rawS3GetBucketLifecycleXML(ctx context.Context, cfg S3ClientConfig, hc *http.Client, bucket string) ([]byte, error) {
	encodedPath := "/" + encodeS3Segment(bucket)
	rawURL := cfg.Addr + encodedPath + "?lifecycle"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build lifecycle get request: %w", err)
	}
	req.URL.RawPath = encodedPath
	req.Header.Set("x-amz-content-sha256", emptyPayloadSHA256)

	if err := signS3HTTPRequest(ctx, cfg, req, emptyPayloadSHA256); err != nil {
		return nil, fmt.Errorf("sign lifecycle get request: %w", err)
	}

	resp, err := hc.Do(req) //nolint:gosec // G704: user-configured SnowyS3 endpoint
	if err != nil {
		return nil, formatS3ErrorValue(err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxLifecycleFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read lifecycle response: %w", err)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return body, nil
	}
	return nil, formatRawS3HTTPError(resp.StatusCode, body)
}

func rawS3PutBucketLifecycleXML(ctx context.Context, cfg S3ClientConfig, hc *http.Client, bucket string, xmlBody []byte) error {
	encodedPath := "/" + encodeS3Segment(bucket)
	rawURL := cfg.Addr + encodedPath + "?lifecycle"

	shaSum := sha256.Sum256(xmlBody)
	payloadHash := hex.EncodeToString(shaSum[:])
	md5Sum := md5.Sum(xmlBody) //nolint:gosec // G401: AWS S3 Content-MD5 header requires MD5
	contentMD5 := base64.StdEncoding.EncodeToString(md5Sum[:])

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, rawURL, bytes.NewReader(xmlBody))
	if err != nil {
		return fmt.Errorf("build lifecycle put request: %w", err)
	}
	req.URL.RawPath = encodedPath
	req.ContentLength = int64(len(xmlBody))
	req.Header.Set("Content-Type", "application/xml")
	req.Header.Set("Content-MD5", contentMD5)
	req.Header.Set("x-amz-content-sha256", payloadHash)

	if err := signS3HTTPRequest(ctx, cfg, req, payloadHash); err != nil {
		return fmt.Errorf("sign lifecycle put request: %w", err)
	}

	resp, err := hc.Do(req) //nolint:gosec // G704: user-configured SnowyS3 endpoint
	if err != nil {
		return formatS3ErrorValue(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return formatRawS3HTTPError(resp.StatusCode, body)
}

func signS3HTTPRequest(ctx context.Context, cfg S3ClientConfig, req *http.Request, payloadHash string) error {
	signer := v4.NewSigner()
	creds := aws.Credentials{
		AccessKeyID:     cfg.AccessKeyID,
		SecretAccessKey: cfg.SecretAccessKey,
		SessionToken:    cfg.SessionToken,
	}
	return signer.SignHTTP(
		ctx,
		creds,
		req,
		payloadHash,
		"s3",
		defaultS3Region,
		time.Now().UTC(),
		func(o *v4.SignerOptions) {
			o.DisableURIPathEscaping = true
		},
	)
}

func convertLifecycleRules(src []types.LifecycleRule) []cliLifecycleRule {
	rules := make([]cliLifecycleRule, 0, len(src))
	for _, r := range src {
		rule := cliLifecycleRule{
			ID:     aws.ToString(r.ID),
			Status: string(r.Status),
			Filter: convertLifecycleFilter(r.Filter),
		}
		if r.Expiration != nil {
			exp := &cliLifecycleExpiration{
				Days:                      r.Expiration.Days,
				ExpiredObjectDeleteMarker: r.Expiration.ExpiredObjectDeleteMarker,
			}
			if r.Expiration.Date != nil {
				exp.Date = r.Expiration.Date.UTC().Format(time.RFC3339)
			}
			rule.Expiration = exp
		}
		if r.NoncurrentVersionExpiration != nil {
			rule.NoncurrentVersionExpiration = &cliLifecycleNoncurrentExp{
				NoncurrentDays:          r.NoncurrentVersionExpiration.NoncurrentDays,
				NewerNoncurrentVersions: r.NoncurrentVersionExpiration.NewerNoncurrentVersions,
			}
		}
		if r.AbortIncompleteMultipartUpload != nil {
			rule.AbortIncompleteMultipartUpload = &cliLifecycleAbortMPU{
				DaysAfterInitiation: r.AbortIncompleteMultipartUpload.DaysAfterInitiation,
			}
		}
		rules = append(rules, rule)
	}
	return rules
}

func convertLifecycleFilter(f *types.LifecycleRuleFilter) *cliLifecycleFilter {
	if f == nil {
		return nil
	}
	out := &cliLifecycleFilter{}
	if f.And != nil {
		out.Prefix = aws.ToString(f.And.Prefix)
		out.ObjectSizeGreaterThan = f.And.ObjectSizeGreaterThan
		out.ObjectSizeLessThan = f.And.ObjectSizeLessThan
		for _, t := range f.And.Tags {
			out.Tags = append(out.Tags, s3TagItem{Key: aws.ToString(t.Key), Value: aws.ToString(t.Value)})
		}
	} else {
		out.Prefix = aws.ToString(f.Prefix)
		out.ObjectSizeGreaterThan = f.ObjectSizeGreaterThan
		out.ObjectSizeLessThan = f.ObjectSizeLessThan
		if f.Tag != nil {
			out.Tags = []s3TagItem{{Key: aws.ToString(f.Tag.Key), Value: aws.ToString(f.Tag.Value)}}
		}
	}
	sort.Slice(out.Tags, func(i, j int) bool { return out.Tags[i].Key < out.Tags[j].Key })
	if out.Prefix == "" && len(out.Tags) == 0 && out.ObjectSizeGreaterThan == nil && out.ObjectSizeLessThan == nil {
		return nil
	}
	return out
}

func formatLifecycleFilterSummary(f *cliLifecycleFilter) string {
	if f == nil {
		return "(all)"
	}
	var parts []string
	if f.Prefix != "" {
		parts = append(parts, "prefix="+f.Prefix)
	}
	for _, t := range f.Tags {
		parts = append(parts, fmt.Sprintf("tag=%s=%s", t.Key, t.Value))
	}
	if f.ObjectSizeGreaterThan != nil {
		parts = append(parts, fmt.Sprintf("size>%d", *f.ObjectSizeGreaterThan))
	}
	if f.ObjectSizeLessThan != nil {
		parts = append(parts, fmt.Sprintf("size<%d", *f.ObjectSizeLessThan))
	}
	if len(parts) == 0 {
		return "(all)"
	}
	return strings.Join(parts, ", ")
}

func formatLifecycleActionsSummary(r cliLifecycleRule) string {
	var parts []string
	if r.Expiration != nil {
		if r.Expiration.Days != nil {
			parts = append(parts, fmt.Sprintf("expire=%dd", *r.Expiration.Days))
		}
		if r.Expiration.Date != "" {
			parts = append(parts, "expire="+r.Expiration.Date)
		}
		if r.Expiration.ExpiredObjectDeleteMarker != nil && *r.Expiration.ExpiredObjectDeleteMarker {
			parts = append(parts, "expired-delete-marker")
		}
	}
	if r.NoncurrentVersionExpiration != nil && r.NoncurrentVersionExpiration.NoncurrentDays != nil {
		s := fmt.Sprintf("noncurrent=%dd", *r.NoncurrentVersionExpiration.NoncurrentDays)
		if r.NoncurrentVersionExpiration.NewerNoncurrentVersions != nil {
			s += fmt.Sprintf(" (keep %d)", *r.NoncurrentVersionExpiration.NewerNoncurrentVersions)
		}
		parts = append(parts, s)
	}
	if r.AbortIncompleteMultipartUpload != nil && r.AbortIncompleteMultipartUpload.DaysAfterInitiation != nil {
		parts = append(parts, fmt.Sprintf("abort-mpu=%dd", *r.AbortIncompleteMultipartUpload.DaysAfterInitiation))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, "; ")
}
