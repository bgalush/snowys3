package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/lifecycle"
	s3proto "github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/storage"
)

type apiBucketVersioning struct {
	Bucket string                   `json:"bucket" yaml:"bucket"`
	Status storage.VersioningStatus `json:"status" yaml:"status"`
}

type apiBucketLifecycle struct {
	Bucket string           `json:"bucket" yaml:"bucket"`
	Rules  []lifecycle.Rule `json:"rules" yaml:"rules"`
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

func newBucketVersioningCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "versioning",
		Short: "Manage object versioning on a bucket",
		Long:  "Inspect, enable, or suspend object versioning on a cas or memory bucket via the Control Plane.",
		Example: "  snowy bucket versioning get artifacts\n" +
			"  snowy bucket versioning enable artifacts\n" +
			"  snowy bucket versioning suspend artifacts",
	}
	cmd.AddCommand(
		newBucketVersioningGetCmd(),
		newBucketVersioningSetCmd("enable", "Enable object versioning on a bucket", storage.VersioningEnabled),
		newBucketVersioningSetCmd("suspend", "Suspend object versioning on a bucket", storage.VersioningSuspended),
	)
	return cmd
}

func newBucketVersioningGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <bucket>",
		Short: "Show the object versioning status for a bucket",
		Long:  "Fetch a bucket's object versioning status (unversioned, enabled, or suspended).",
		Example: "  snowy bucket versioning get artifacts\n" +
			"  snowy bucket versioning get artifacts -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			var res apiBucketVersioning
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/versioning"
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &res); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(res.Status))
				return err
			}
			return renderBucketVersioning(cmd, cfg.Output, res)
		},
	}
}

func newBucketVersioningSetCmd(verb, short string, targetStatus storage.VersioningStatus) *cobra.Command {
	return &cobra.Command{
		Use:   verb + " <bucket>",
		Short: short,
		Long:  short + " via PUT /snowy/api/v1/buckets/{bucket}/versioning.",
		Example: fmt.Sprintf("  snowy bucket versioning %s artifacts\n", verb) +
			fmt.Sprintf("  snowy bucket versioning %s artifacts -o json", verb),
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			payload := map[string]storage.VersioningStatus{"status": targetStatus}
			var res apiBucketVersioning
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/versioning"
			if _, err := client.DoJSON(cmd.Context(), http.MethodPut, path, payload, &res); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				return nil
			}
			return renderBucketVersioning(cmd, cfg.Output, res)
		},
	}
}

func renderBucketVersioning(cmd *cobra.Command, format OutputFormat, res apiBucketVersioning) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
		{"BUCKET", sanitizeDisplayText(res.Bucket)},
		{"STATUS", string(res.Status)},
	})
}

func newBucketLifecycleCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "lifecycle",
		Short: "Manage bucket lifecycle rules and execute lifecycle evaluation runs",
		Long:  "Inspect, upload, delete, and run bucket lifecycle expiration policies via the Control Plane.",
		Example: "  snowy bucket lifecycle set artifacts -f lifecycle.json\n" +
			"  snowy bucket lifecycle get artifacts\n" +
			"  snowy bucket lifecycle run artifacts --dry-run",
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
	cmd := &cobra.Command{
		Use:   "get <bucket>",
		Short: "Display a bucket's lifecycle configuration",
		Long: "Fetch a bucket's lifecycle rules from the Control Plane and render them as a table,\n" +
			"JSON, YAML, or canonical S3 Lifecycle XML (-o xml).",
		Example: "  snowy bucket lifecycle get artifacts\n" +
			"  snowy bucket lifecycle get artifacts -o json\n" +
			"  snowy bucket lifecycle get artifacts -o xml",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveLifecycleGetOutputFormat(cmd)
			if err != nil {
				return err
			}
			cfg, err := resolveClientConfigWithoutOutputCheck(cmd)
			if err != nil {
				return err
			}
			if err := requireAuthToken(cfg); err != nil {
				return err
			}
			client, err := NewControlPlaneClient(cfg)
			if err != nil {
				return err
			}

			var res apiBucketLifecycle
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/lifecycle"
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &res); err != nil {
				return err
			}

			if format == "xml" {
				rawXML, err := s3proto.MarshalLifecycleConfigurationXML(lifecycle.Configuration{Rules: res.Rules})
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

			if res.Rules == nil {
				res.Rules = []lifecycle.Rule{}
			}
			outFmt := OutputFormat(format)
			if outFmt != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), outFmt, res)
			}
			if len(res.Rules) == 0 {
				return WriteEmptyList(cmd, OutputTable, "lifecycle rules")
			}
			if isQuiet(cmd) {
				ids := make([]string, len(res.Rules))
				for i, r := range res.Rules {
					ids[i] = r.ID
				}
				return WriteQuietList(cmd.OutOrStdout(), ids)
			}
			return renderBucketLifecycleRules(cmd, res.Rules)
		},
	}

	cmd.Flags().StringP("output", "o", "", "Output format: table, json, yaml, or xml (overrides SNOWY_OUTPUT)")
	_ = cmd.RegisterFlagCompletionFunc("output", completeLifecycleOutputFormats)
	return cmd
}

func newBucketLifecycleSetCmd() *cobra.Command {
	var filePath string

	cmd := &cobra.Command{
		Use:   "set <bucket>",
		Short: "Upload a lifecycle configuration file (JSON or S3 XML) to a bucket",
		Long: "Replace a bucket's lifecycle rules via PUT /snowy/api/v1/buckets/{bucket}/lifecycle.\n" +
			"Accepts either Control-Plane JSON ({\"rules\":[...]}) or S3 Lifecycle XML from a file or stdin ('-').",
		Example: "  snowy bucket lifecycle set artifacts -f lifecycle.json\n" +
			"  snowy bucket lifecycle set artifacts -f lifecycle.xml\n" +
			"  cat lifecycle.json | snowy bucket lifecycle set artifacts -f -",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(filePath) == "" {
				return usageError("--file is required (pass a path to a JSON or S3 XML lifecycle file, or '-' for stdin)")
			}

			lifecycleCfg, err := readLifecycleConfigInput(cmd, filePath)
			if err != nil {
				return err
			}

			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}

			var res apiBucketLifecycle
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/lifecycle"
			if _, err := client.DoJSON(cmd.Context(), http.MethodPut, path, lifecycleCfg, &res); err != nil {
				return err
			}

			if res.Rules == nil {
				res.Rules = []lifecycle.Rule{}
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, res)
			}
			if cfg.Quiet {
				return nil
			}
			if len(res.Rules) == 0 {
				return WriteEmptyList(cmd, OutputTable, "lifecycle rules")
			}
			return renderBucketLifecycleRules(cmd, res.Rules)
		},
	}

	cmd.Flags().StringVarP(&filePath, "file", "f", "", "Path to lifecycle JSON or S3 XML file (or '-' for stdin)")
	return cmd
}

func newBucketLifecycleDeleteCmd() *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <bucket>",
		Aliases: []string{"rm"},
		Short:   "Delete a bucket's lifecycle configuration",
		Long:    "Remove all lifecycle rules configured on a bucket via DELETE /snowy/api/v1/buckets/{bucket}/lifecycle.",
		Example: "  snowy bucket lifecycle delete artifacts -y\n" +
			"  snowy bucket lifecycle rm artifacts -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Delete lifecycle configuration on bucket %q?", args[0])); err != nil {
				return err
			}

			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/lifecycle"
			if _, err := client.DoJSON(cmd.Context(), http.MethodDelete, path, nil, nil); err != nil {
				return err
			}

			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{
					"bucket":  args[0],
					"deleted": true,
				})
			}
			if cfg.Quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted lifecycle configuration for bucket %s.\n", sanitizeDisplayText(args[0]))
			return err
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func newBucketLifecycleRunCmd() *cobra.Command {
	var dryRun bool

	cmd := &cobra.Command{
		Use:   "run <bucket>",
		Short: "Evaluate a bucket's lifecycle rules immediately",
		Long:  "Trigger an immediate lifecycle evaluation pass on a bucket (pass --dry-run to preview without mutating data).",
		Example: "  snowy bucket lifecycle run artifacts --dry-run\n" +
			"  snowy bucket lifecycle run artifacts -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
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
			if cfg.Quiet {
				return nil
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

	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview lifecycle expirations without mutating objects or multipart uploads")
	return cmd
}

func resolveLifecycleGetOutputFormat(cmd *cobra.Command) (string, error) {
	raw := "table"
	if v, ok := lookupEnvKey(cmd, "SNOWY_OUTPUT"); ok && strings.TrimSpace(v) != "" {
		raw = strings.TrimSpace(v)
	}
	if f := lookupCmdFlagAny(cmd, "output"); f != nil && f.Changed {
		raw = strings.TrimSpace(f.Value.String())
	}
	format := strings.ToLower(raw)
	switch format {
	case "table", "json", "yaml", "xml":
		return format, nil
	default:
		return "", usageErrorf("invalid output format %q: expected table, json, yaml, or xml", raw)
	}
}

func resolveClientConfigWithoutOutputCheck(cmd *cobra.Command) (ClientConfig, error) {
	baseLookup := lookupEnv(cmd)
	if baseLookup == nil {
		baseLookup = os.LookupEnv
	}
	overrideLookup := func(k string) (string, bool) {
		if k == "SNOWY_OUTPUT" {
			return "", false
		}
		if flagName, ok := clientEnvToFlagName[k]; ok {
			if f := lookupCmdFlagAny(cmd, flagName); f != nil && f.Changed {
				return f.Value.String(), true
			}
		}
		return baseLookup(k)
	}
	flags := clientFlagValues{
		output: string(OutputTable),
		quiet:  isQuiet(cmd),
	}
	return ResolveClientConfig(nil, &flags, overrideLookup, false)
}

var clientEnvToFlagName = map[string]string{
	"SNOWY_ADDR":     "addr",
	"SNOWY_TOKEN":    "token",
	"SNOWY_PROFILE":  "profile",
	"SNOWY_CA_CERT":  "ca-cert",
	"SNOWY_INSECURE": "insecure",
}

func readLifecycleConfigInput(cmd *cobra.Command, filePath string) (lifecycle.Configuration, error) {
	var r io.Reader
	if strings.TrimSpace(filePath) == "-" {
		r = cmd.InOrStdin()
	} else {
		f, err := os.Open(filepath.Clean(strings.TrimSpace(filePath))) //nolint:gosec // G304: user-specified lifecycle file path
		if err != nil {
			return lifecycle.Configuration{}, fmt.Errorf("open lifecycle file %s: %w", filePath, err)
		}
		defer func() { _ = f.Close() }()
		r = f
	}

	data, err := io.ReadAll(io.LimitReader(r, lifecycle.MaxLifecycleJSONBytes+1))
	if err != nil {
		return lifecycle.Configuration{}, fmt.Errorf("read lifecycle file: %w", err)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return lifecycle.Configuration{}, usageError("lifecycle configuration input is empty")
	}
	if len(data) > lifecycle.MaxLifecycleJSONBytes {
		return lifecycle.Configuration{}, usageErrorf("lifecycle configuration input exceeds maximum size of %d bytes", lifecycle.MaxLifecycleJSONBytes)
	}

	if trimmed[0] == '<' {
		cfg, parseErr := s3proto.ParseLifecycleConfigurationXML(bytes.NewReader(trimmed))
		if parseErr != nil {
			return lifecycle.Configuration{}, usageErrorf("parse lifecycle XML: %v", parseErr)
		}
		return cfg, nil
	}

	var cfg lifecycle.Configuration
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return lifecycle.Configuration{}, usageErrorf("parse lifecycle JSON: %v", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return lifecycle.Configuration{}, usageError("unexpected trailing JSON content in lifecycle configuration")
	}
	norm, err := cfg.NormalizeAndValidate()
	if err != nil {
		return lifecycle.Configuration{}, usageErrorf("invalid lifecycle configuration: %v", err)
	}
	return norm, nil
}

func renderBucketLifecycleRules(cmd *cobra.Command, rules []lifecycle.Rule) error {
	rows := make([][]string, len(rules))
	for i, r := range rules {
		rows[i] = []string{
			sanitizeDisplayText(r.ID),
			string(r.Status),
			sanitizeDisplayText(formatLifecycleFilterSummary(r.Filter)),
			sanitizeDisplayText(formatLifecycleActionsSummary(r)),
		}
	}
	return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"ID", "STATUS", "FILTER", "ACTIONS"}, rows)
}

func formatLifecycleFilterSummary(f lifecycle.Filter) string {
	if f.IsEmpty() {
		return "-"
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
		return "-"
	}
	return strings.Join(parts, ", ")
}

func formatLifecycleActionsSummary(r lifecycle.Rule) string {
	var parts []string
	if r.Expiration != nil {
		if r.Expiration.Days != nil {
			parts = append(parts, fmt.Sprintf("expire=%dd", *r.Expiration.Days))
		}
		if r.Expiration.Date != nil {
			parts = append(parts, "expire="+r.Expiration.Date.UTC().Format(time.RFC3339))
		}
		if r.Expiration.ExpiredObjectDeleteMarker != nil && *r.Expiration.ExpiredObjectDeleteMarker {
			parts = append(parts, "expired-delete-marker")
		}
	}
	if r.NoncurrentVersionExpiration != nil {
		s := fmt.Sprintf("noncurrent=%dd", r.NoncurrentVersionExpiration.NoncurrentDays)
		if r.NoncurrentVersionExpiration.NewerNoncurrentVersions != nil {
			s += fmt.Sprintf(" (keep %d)", *r.NoncurrentVersionExpiration.NewerNoncurrentVersions)
		}
		parts = append(parts, s)
	}
	if r.AbortIncompleteMultipartUpload != nil {
		parts = append(parts, fmt.Sprintf("abort-mpu=%dd", r.AbortIncompleteMultipartUpload.DaysAfterInitiation))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, "; ")
}
