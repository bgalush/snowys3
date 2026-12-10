package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/storage"
)

type apiBucket struct {
	Name              string             `json:"name" yaml:"name"`
	StorageType       string             `json:"storage_type" yaml:"storage_type"`
	OwnerID           *int64             `json:"owner_id" yaml:"owner_id"`
	Owner             *string            `json:"owner" yaml:"owner"`
	AnonymousAccess   string             `json:"anonymous_access" yaml:"anonymous_access"`
	CORSRules         []storage.CORSRule `json:"cors_rules" yaml:"cors_rules"`
	VersioningStatus  string             `json:"versioning_status" yaml:"versioning_status"`
	ObjectLockEnabled bool               `json:"object_lock_enabled" yaml:"object_lock_enabled"`
	MaxBytes          int64              `json:"max_bytes" yaml:"max_bytes"`
	MaxObjects        int64              `json:"max_objects" yaml:"max_objects"`
	LogicalBytes      int64              `json:"logical_bytes" yaml:"logical_bytes"`
	ObjectCount       int64              `json:"object_count" yaml:"object_count"`
	DirtyScan         bool               `json:"dirty_scan" yaml:"dirty_scan"`
	CreatedAt         string             `json:"created_at" yaml:"created_at"`
	UpdatedAt         string             `json:"updated_at" yaml:"updated_at"`
}

type apiBucketGrant struct {
	Bucket      string   `json:"bucket" yaml:"bucket"`
	UserID      int64    `json:"user_id" yaml:"user_id"`
	Username    string   `json:"username" yaml:"username"`
	Permissions []string `json:"permissions" yaml:"permissions"`
	CreatedByID *int64   `json:"created_by_id" yaml:"created_by_id"`
	CreatedAt   string   `json:"created_at" yaml:"created_at"`
	UpdatedAt   string   `json:"updated_at" yaml:"updated_at"`
}

type apiDryRunResult struct {
	Bucket         string `json:"bucket" yaml:"bucket"`
	Added          int64  `json:"added" yaml:"added"`
	Modified       int64  `json:"modified" yaml:"modified"`
	Missing        int64  `json:"missing" yaml:"missing"`
	Prune          bool   `json:"prune" yaml:"prune"`
	TotalDiskFiles int64  `json:"total_disk_files" yaml:"total_disk_files"`
	TotalDiskBytes int64  `json:"total_disk_bytes" yaml:"total_disk_bytes"`
}

type apiScanDryRunResponse struct {
	Bucket string          `json:"bucket" yaml:"bucket"`
	DryRun bool            `json:"dry_run" yaml:"dry_run"`
	Prune  bool            `json:"prune" yaml:"prune"`
	Status string          `json:"status" yaml:"status"`
	Result apiDryRunResult `json:"result" yaml:"result"`
}

type apiScanProgress struct {
	KeysTotal        int `json:"keys_total" yaml:"keys_total"`
	BatchesTotal     int `json:"batches_total" yaml:"batches_total"`
	BatchesCompleted int `json:"batches_completed" yaml:"batches_completed"`
}

type apiScanResult struct {
	Bucket         string `json:"bucket" yaml:"bucket"`
	Prune          bool   `json:"prune" yaml:"prune"`
	Added          int64  `json:"added" yaml:"added"`
	Modified       int64  `json:"modified" yaml:"modified"`
	Unchanged      int64  `json:"unchanged" yaml:"unchanged"`
	Pruned         int64  `json:"pruned" yaml:"pruned"`
	Skipped        int64  `json:"skipped" yaml:"skipped"`
	BytesRead      int64  `json:"bytes_read" yaml:"bytes_read"`
	TotalDiskFiles int64  `json:"total_disk_files" yaml:"total_disk_files"`
	LogicalBytes   int64  `json:"logical_bytes" yaml:"logical_bytes"`
	ObjectCount    int64  `json:"object_count" yaml:"object_count"`
}

type apiScanRunResponse struct {
	RunID     string           `json:"run_id" yaml:"run_id"`
	Bucket    string           `json:"bucket" yaml:"bucket"`
	DryRun    bool             `json:"dry_run" yaml:"dry_run"`
	Prune     bool             `json:"prune" yaml:"prune"`
	Status    string           `json:"status" yaml:"status"`
	Phase     string           `json:"phase,omitempty" yaml:"phase,omitempty"`
	Progress  *apiScanProgress `json:"progress,omitempty" yaml:"progress,omitempty"`
	Result    *apiScanResult   `json:"result,omitempty" yaml:"result,omitempty"`
	Error     string           `json:"error,omitempty" yaml:"error,omitempty"`
	CreatedAt string           `json:"created_at" yaml:"created_at"`
	UpdatedAt string           `json:"updated_at" yaml:"updated_at"`
}

const scanStatusCancelled = "cancelled" //nolint:misspell // matches OpenAPI ScanRunResponse status enum

func newBucketCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "bucket",
		Short: "Manage storage buckets, versioning, Object Lock, encryption, public access block, website hosting, lifecycle rules, scans, and grants",
	}
	cmd.AddCommand(
		newBucketListCmd(),
		newBucketGetCmd(),
		newBucketCreateCmd(),
		newBucketUpdateCmd(),
		newBucketDeleteCmd(),
		newBucketScanCmd(),
		newBucketGrantsCmd(),
		newBucketGrantCmd(),
		newBucketUngrantCmd(),
		newBucketVersioningCmd(),
		newBucketLifecycleCmd(),
		newBucketLockCmd(),
		newBucketEncryptionCmd(),
		newBucketPublicAccessBlockCmd(),
		newBucketWebsiteCmd(),
		newBucketNotificationCmd(),
	)
	return cmd
}

func newBucketListCmd() *cobra.Command {
	var cFlags clientFlagValues

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List storage buckets",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			buckets, err := listAllPages[apiBucket](cmd.Context(), client, "/snowy/api/v1/buckets")
			if err != nil {
				return err
			}
			if len(buckets) == 0 {
				return WriteEmptyList(cmd, cfg.Output, "buckets")
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, buckets)
			}
			rows := make([][]string, len(buckets))
			for i, b := range buckets {
				rows[i] = []string{
					b.Name,
					b.StorageType,
					b.AnonymousAccess,
					strconv.FormatInt(b.ObjectCount, 10),
					FormatIECBytes(b.LogicalBytes),
					optionalString(b.Owner),
					FormatTimestamp(b.CreatedAt),
				}
			}
			return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"NAME", "TYPE", "ACCESS", "OBJECTS", "SIZE", "OWNER", "CREATED"}, rows)
		},
	}

	cFlags.bind(cmd.Flags())
	return cmd
}

func newBucketGetCmd() *cobra.Command {
	var cFlags clientFlagValues

	cmd := &cobra.Command{
		Use:   "get <bucket>",
		Short: "Get details for a storage bucket",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			var bucket apiBucket
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &bucket); err != nil {
				return err
			}
			return renderBucketDetail(cmd, cfg.Output, bucket)
		},
	}

	cFlags.bind(cmd.Flags())
	return cmd
}

func newBucketCreateCmd() *cobra.Command {
	var cFlags clientFlagValues
	var storageType, access, maxBytesRaw, owner, cors string
	var maxObjects int64
	var objectLock bool

	cmd := &cobra.Command{
		Use:   "create <bucket>",
		Short: "Create a storage bucket",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			payload := map[string]any{"name": args[0]}
			if cmd.Flags().Changed("type") {
				payload["storage_type"] = strings.TrimSpace(storageType)
			}
			if cmd.Flags().Changed("access") {
				payload["anonymous_access"] = strings.TrimSpace(access)
			}
			if cmd.Flags().Changed("max-bytes") {
				n, err := ParseByteSize(maxBytesRaw)
				if err != nil {
					return fmt.Errorf("invalid --max-bytes: %w", err)
				}
				payload["max_bytes"] = n
			}
			if cmd.Flags().Changed("max-objects") {
				payload["max_objects"] = maxObjects
			}
			if cmd.Flags().Changed("owner") {
				payload["owner"] = strings.TrimSpace(owner)
			}
			if cmd.Flags().Changed("cors") {
				rules, err := parseCLICORSRulesFlag(cors)
				if err != nil {
					return err
				}
				payload["cors_rules"] = rules
			}
			if cmd.Flags().Changed("object-lock") {
				payload["object_lock_enabled"] = objectLock
			}

			var bucket apiBucket
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, "/snowy/api/v1/buckets", payload, &bucket); err != nil {
				return err
			}
			return renderBucketDetail(cmd, cfg.Output, bucket)
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().StringVar(&storageType, "type", "", "Storage backend type: cas, filetree, or memory")
	cmd.Flags().StringVar(&access, "access", "", "Anonymous access: private, download, or public")
	cmd.Flags().StringVar(&maxBytesRaw, "max-bytes", "", "Maximum logical bytes quota (e.g. 10GiB, 0 for unlimited)")
	cmd.Flags().Int64Var(&maxObjects, "max-objects", 0, "Maximum object count quota (0 for unlimited)")
	cmd.Flags().StringVar(&owner, "owner", "", "Bucket owner username (admin only)")
	cmd.Flags().StringVar(&cors, "cors", "", "CORS rules JSON document")
	cmd.Flags().BoolVar(&objectLock, "object-lock", false, "Enable S3 Object Lock (WORM) and object versioning on bucket creation (cas/memory only)")
	return cmd
}

func newBucketUpdateCmd() *cobra.Command {
	var cFlags clientFlagValues
	var access, cors, maxBytesRaw, owner string
	var maxObjects int64

	cmd := &cobra.Command{
		Use:   "update <bucket>",
		Short: "Update bucket access, CORS, quotas, or owner",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			payload := make(map[string]any)
			if cmd.Flags().Changed("access") {
				payload["anonymous_access"] = strings.TrimSpace(access)
			}
			if cmd.Flags().Changed("cors") {
				if strings.TrimSpace(cors) == "" {
					payload["cors_rules"] = []storage.CORSRule{}
				} else {
					rules, err := parseCLICORSRulesFlag(cors)
					if err != nil {
						return err
					}
					payload["cors_rules"] = rules
				}
			}
			if cmd.Flags().Changed("max-bytes") {
				n, err := ParseByteSize(maxBytesRaw)
				if err != nil {
					return fmt.Errorf("invalid --max-bytes: %w", err)
				}
				payload["max_bytes"] = n
			}
			if cmd.Flags().Changed("max-objects") {
				payload["max_objects"] = maxObjects
			}
			if cmd.Flags().Changed("owner") {
				if strings.TrimSpace(owner) == "" {
					payload["owner"] = nil
				} else {
					payload["owner"] = strings.TrimSpace(owner)
				}
			}
			if len(payload) == 0 {
				return errors.New("at least one of --access, --cors, --max-bytes, --max-objects, or --owner must be specified")
			}

			var bucket apiBucket
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodPatch, path, payload, &bucket); err != nil {
				return err
			}
			return renderBucketDetail(cmd, cfg.Output, bucket)
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().StringVar(&access, "access", "", "Anonymous access: private, download, or public")
	cmd.Flags().StringVar(&cors, "cors", "", "CORS rules JSON document (empty string clears CORS)")
	cmd.Flags().StringVar(&maxBytesRaw, "max-bytes", "", "Maximum logical bytes quota (e.g. 10GiB, 0 for unlimited)")
	cmd.Flags().Int64Var(&maxObjects, "max-objects", 0, "Maximum object count quota (0 for unlimited)")
	cmd.Flags().StringVar(&owner, "owner", "", "Bucket owner username (admin only; empty clears owner)")
	return cmd
}

func newBucketDeleteCmd() *cobra.Command {
	var cFlags clientFlagValues
	var force, bypassGovernance, yes bool

	cmd := &cobra.Command{
		Use:   "delete <bucket>",
		Short: "Delete a storage bucket",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if bypassGovernance && !force {
				return errors.New("--bypass-governance requires --force")
			}
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			prompt := fmt.Sprintf("Delete bucket %q?", args[0])
			if force && bypassGovernance {
				prompt = fmt.Sprintf("Force-delete bucket %q and all its objects (bypassing GOVERNANCE Object Lock retention)?", args[0])
			} else if force {
				prompt = fmt.Sprintf("Force-delete bucket %q and all its objects?", args[0])
			}
			if err := ConfirmDestructive(cmd, yes, prompt); err != nil {
				return err
			}

			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0])
			if force {
				path += "?force=true"
				if bypassGovernance {
					path += "&bypass_governance=true"
				}
			}
			if _, err := client.DoJSON(cmd.Context(), http.MethodDelete, path, nil, nil); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				res := map[string]any{"deleted": args[0], "force": force}
				if bypassGovernance {
					res["bypass_governance"] = true
				}
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, res)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted bucket %s.\n", args[0])
			return err
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().BoolVar(&force, "force", false, "Delete bucket even if it contains objects or active multipart uploads")
	cmd.Flags().BoolVar(&bypassGovernance, "bypass-governance", false, "Bypass active GOVERNANCE Object Lock retention during --force deletion (admin/owner only)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func newBucketScanCmd() *cobra.Command {
	var cFlags clientFlagValues
	var dryRun, prune, noWait, yes bool

	cmd := &cobra.Command{
		Use:   "scan <bucket>",
		Short: "Scan a filetree bucket to reconcile on-disk files with SQLite metadata",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			if prune && !dryRun {
				if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Prune missing metadata entries from bucket %q?", args[0])); err != nil {
					return err
				}
			}

			payload := map[string]bool{
				"dry_run": dryRun,
				"prune":   prune,
			}
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/scan"
			var raw json.RawMessage
			statusCode, err := client.DoJSON(cmd.Context(), http.MethodPost, path, payload, &raw)
			if err != nil {
				return err
			}

			if dryRun || statusCode == http.StatusOK {
				var dry apiScanDryRunResponse
				if err := json.Unmarshal(raw, &dry); err != nil {
					return fmt.Errorf("decode dry-run scan response: %w", err)
				}
				return renderDryRunScan(cmd, cfg.Output, dry)
			}

			var run apiScanRunResponse
			if err := json.Unmarshal(raw, &run); err != nil {
				return fmt.Errorf("decode scan run response: %w", err)
			}

			if !noWait && !isTerminalScanStatus(run.Status) {
				run, err = pollBucketScan(cmd.Context(), client, args[0], run.RunID)
				if err != nil {
					return err
				}
			}

			if err := renderScanRun(cmd, cfg.Output, run); err != nil {
				return err
			}
			if run.Status == "failed" || run.Status == scanStatusCancelled {
				if run.Error != "" {
					return fmt.Errorf("bucket scan %s: %s", run.Status, run.Error)
				}
				return fmt.Errorf("bucket scan %s", run.Status)
			}
			return nil
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview filetree differences without modifying metadata")
	cmd.Flags().BoolVar(&prune, "prune", false, "Remove SQLite rows for files no longer present on disk")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return immediately after starting the durable scan workflow")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm --prune without interactive prompt")
	return cmd
}

func pollBucketScan(ctx context.Context, client *ControlPlaneClient, bucket, runID string) (apiScanRunResponse, error) {
	path := fmt.Sprintf("/snowy/api/v1/buckets/%s/scan/%s", url.PathEscape(bucket), url.PathEscape(runID))
	interval := 200 * time.Millisecond
	const maxInterval = time.Second

	for {
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return apiScanRunResponse{}, ctx.Err()
		case <-timer.C:
		}

		var run apiScanRunResponse
		if _, err := client.DoJSON(ctx, http.MethodGet, path, nil, &run); err != nil {
			return apiScanRunResponse{}, err
		}
		if isTerminalScanStatus(run.Status) {
			return run, nil
		}
		if interval < maxInterval {
			interval *= 2
			if interval > maxInterval {
				interval = maxInterval
			}
		}
	}
}

func isTerminalScanStatus(status string) bool {
	switch status {
	case "completed", "failed", scanStatusCancelled:
		return true
	default:
		return false
	}
}

func newBucketGrantsCmd() *cobra.Command {
	var cFlags clientFlagValues

	cmd := &cobra.Command{
		Use:   "grants <bucket>",
		Short: "List collaboration grants on a bucket",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/grants"
			grants, err := listAllPages[apiBucketGrant](cmd.Context(), client, path)
			if err != nil {
				return err
			}
			if len(grants) == 0 {
				return WriteEmptyList(cmd, cfg.Output, "bucket grants")
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, grants)
			}
			rows := make([][]string, len(grants))
			for i, g := range grants {
				rows[i] = []string{
					g.Username,
					strings.Join(g.Permissions, ","),
					FormatTimestamp(g.CreatedAt),
				}
			}
			return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"NAME", "PERMISSIONS", "CREATED"}, rows)
		},
	}

	cFlags.bind(cmd.Flags())
	return cmd
}

func newBucketGrantCmd() *cobra.Command {
	var cFlags clientFlagValues
	var permsRaw string

	cmd := &cobra.Command{
		Use:   "grant <bucket> <user>",
		Short: "Create or replace a principal's permissions on a bucket",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			perms := parseCSV(permsRaw)
			if len(perms) == 0 {
				return errors.New("--permissions is required (comma-separated: read,write,delete,list,manage)")
			}
			payload := map[string]any{"permissions": perms}
			path := fmt.Sprintf("/snowy/api/v1/buckets/%s/grants/%s", url.PathEscape(args[0]), url.PathEscape(args[1]))
			var grant apiBucketGrant
			if _, err := client.DoJSON(cmd.Context(), http.MethodPut, path, payload, &grant); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, grant)
			}
			return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
				{"BUCKET", grant.Bucket},
				{"USER", grant.Username},
				{"PERMISSIONS", strings.Join(grant.Permissions, ",")},
				{"CREATED", FormatTimestamp(grant.CreatedAt)},
			})
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().StringVar(&permsRaw, "permissions", "", "Comma-separated permissions: read,write,delete,list,manage")
	return cmd
}

func newBucketUngrantCmd() *cobra.Command {
	var cFlags clientFlagValues

	cmd := &cobra.Command{
		Use:   "ungrant <bucket> <user>",
		Short: "Revoke a principal's permissions on a bucket",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			path := fmt.Sprintf("/snowy/api/v1/buckets/%s/grants/%s", url.PathEscape(args[0]), url.PathEscape(args[1]))
			if _, err := client.DoJSON(cmd.Context(), http.MethodDelete, path, nil, nil); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{
					"bucket":  args[0],
					"user":    args[1],
					"revoked": true,
				})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Revoked grant for %s on %s.\n", args[1], args[0])
			return err
		},
	}

	cFlags.bind(cmd.Flags())
	return cmd
}

func renderBucketDetail(cmd *cobra.Command, format OutputFormat, b apiBucket) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, b)
	}
	maxBytesStr := "unlimited"
	if b.MaxBytes > 0 {
		maxBytesStr = FormatIECBytes(b.MaxBytes)
	}
	maxObjStr := "unlimited"
	if b.MaxObjects > 0 {
		maxObjStr = strconv.FormatInt(b.MaxObjects, 10)
	}
	versioning := b.VersioningStatus
	if versioning == "" {
		versioning = "unversioned"
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
		{"NAME", b.Name},
		{"TYPE", b.StorageType},
		{"ACCESS", b.AnonymousAccess},
		{"VERSIONING", versioning},
		{"OBJECT_LOCK", strconv.FormatBool(b.ObjectLockEnabled)},
		{"OWNER", optionalString(b.Owner)},
		{"OBJECTS", strconv.FormatInt(b.ObjectCount, 10)},
		{"SIZE", FormatIECBytes(b.LogicalBytes)},
		{"MAX_BYTES", maxBytesStr},
		{"MAX_OBJECTS", maxObjStr},
		{"DIRTY_SCAN", strconv.FormatBool(b.DirtyScan)},
		{"CREATED", FormatTimestamp(b.CreatedAt)},
		{"UPDATED", FormatTimestamp(b.UpdatedAt)},
	})
}

func renderDryRunScan(cmd *cobra.Command, format OutputFormat, dry apiScanDryRunResponse) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, dry)
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
		{"BUCKET", dry.Bucket},
		{"STATUS", dry.Status},
		{"DRY_RUN", "true"},
		{"ADDED", strconv.FormatInt(dry.Result.Added, 10)},
		{"MODIFIED", strconv.FormatInt(dry.Result.Modified, 10)},
		{"MISSING", strconv.FormatInt(dry.Result.Missing, 10)},
		{"DISK_FILES", strconv.FormatInt(dry.Result.TotalDiskFiles, 10)},
		{"DISK_BYTES", FormatIECBytes(dry.Result.TotalDiskBytes)},
	})
}

func renderScanRun(cmd *cobra.Command, format OutputFormat, run apiScanRunResponse) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, run)
	}
	pairs := [][2]string{
		{"RUN_ID", run.RunID},
		{"BUCKET", run.Bucket},
		{"STATUS", run.Status},
		{"PRUNE", strconv.FormatBool(run.Prune)},
	}
	if run.Result != nil {
		pairs = append(pairs,
			[2]string{"ADDED", strconv.FormatInt(run.Result.Added, 10)},
			[2]string{"MODIFIED", strconv.FormatInt(run.Result.Modified, 10)},
			[2]string{"UNCHANGED", strconv.FormatInt(run.Result.Unchanged, 10)},
			[2]string{"PRUNED", strconv.FormatInt(run.Result.Pruned, 10)},
			[2]string{"SKIPPED", strconv.FormatInt(run.Result.Skipped, 10)},
			[2]string{"BYTES_READ", FormatIECBytes(run.Result.BytesRead)},
			[2]string{"OBJECTS", strconv.FormatInt(run.Result.ObjectCount, 10)},
			[2]string{"SIZE", FormatIECBytes(run.Result.LogicalBytes)},
		)
	}
	pairs = append(pairs, [2]string{"CREATED", FormatTimestamp(run.CreatedAt)})
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), pairs)
}

func optionalString(s *string) string {
	if s == nil || strings.TrimSpace(*s) == "" {
		return "-"
	}
	return *s
}

func parseCLICORSRulesFlag(raw string) ([]storage.CORSRule, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []storage.CORSRule{}, nil
	}
	rules, err := storage.DecodeCORSRulesJSON(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid --cors JSON array: %w", err)
	}
	return rules, nil
}
