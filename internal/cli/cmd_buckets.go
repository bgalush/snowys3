package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/storage"
)

type apiBucketCallerAccess struct {
	Role          string   `json:"role" yaml:"role"`
	Permissions   []string `json:"permissions" yaml:"permissions"`
	ViewConfig    bool     `json:"view_config" yaml:"view_config"`
	ManageConfig  bool     `json:"manage_config" yaml:"manage_config"`
	ManageGrants  bool     `json:"manage_grants" yaml:"manage_grants"`
	ManageVectors bool     `json:"manage_vectors" yaml:"manage_vectors"`
	RaiseQuota    bool     `json:"raise_quota" yaml:"raise_quota"`
	TransferOwner bool     `json:"transfer_owner" yaml:"transfer_owner"`
	Scan          bool     `json:"scan" yaml:"scan"`
	Delete        bool     `json:"delete" yaml:"delete"`
}

type apiBucket struct {
	Name              string                `json:"name" yaml:"name"`
	StorageType       string                `json:"storage_type" yaml:"storage_type"`
	OwnerID           *int64                `json:"owner_id" yaml:"owner_id"`
	Owner             *string               `json:"owner" yaml:"owner"`
	AnonymousAccess   string                `json:"anonymous_access" yaml:"anonymous_access"`
	CORSRules         []storage.CORSRule    `json:"cors_rules" yaml:"cors_rules"`
	VersioningStatus  string                `json:"versioning_status" yaml:"versioning_status"`
	ObjectLockEnabled bool                  `json:"object_lock_enabled" yaml:"object_lock_enabled"`
	MaxBytes          int64                 `json:"max_bytes" yaml:"max_bytes"`
	MaxObjects        int64                 `json:"max_objects" yaml:"max_objects"`
	LogicalBytes      int64                 `json:"logical_bytes" yaml:"logical_bytes"`
	ObjectCount       int64                 `json:"object_count" yaml:"object_count"`
	DirtyScan         bool                  `json:"dirty_scan" yaml:"dirty_scan"`
	CallerAccess      apiBucketCallerAccess `json:"caller_access" yaml:"caller_access"`
	CreatedAt         string                `json:"created_at" yaml:"created_at"`
	UpdatedAt         string                `json:"updated_at" yaml:"updated_at"`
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

const (
	scanStatusCancelled   = "cancelled" //nolint:misspell // matches OpenAPI ScanRunResponse status enum
	groupBucketManagement = "bucket-management"
	groupBucketPolicies   = "bucket-policies"
	maxCLICORSFileBytes   = 1 << 20
)

func newBucketCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "bucket",
		Short: "Manage storage buckets and bucket-level policies",
		Long: "Create, inspect, update, delete, scan, and configure storage buckets via the\n" +
			"Control-Plane API using Bearer authentication.\n\n" +
			"All bucket subcommands (grants, versioning, lifecycle, Object Lock, encryption,\n" +
			"public access block, website hosting, notifications, and vector indexes)\n" +
			"authenticate with your Control-Plane Bearer token. For object-level S3\n" +
			"operations, use `snowy s3`.",
		Example: "  snowy bucket list\n" +
			"  snowy bucket create backups --type cas --object-lock\n" +
			"  snowy bucket grant set backups alice --permissions read,list\n" +
			"  snowy bucket versioning enable backups\n" +
			"  snowy bucket vector index create docs --dimension 768 --metric cosine",
	}
	bindClientFlags(cmd, true)
	cmd.AddGroup(
		&cobra.Group{ID: groupBucketManagement, Title: "Bucket Management:"},
		&cobra.Group{ID: groupBucketPolicies, Title: "Bucket Policies & Features:"},
	)
	addGrouped := func(groupID string, cmds ...*cobra.Command) {
		for _, c := range cmds {
			c.GroupID = groupID
			cmd.AddCommand(c)
		}
	}
	addGrouped(groupBucketManagement,
		newBucketListCmd(),
		newBucketGetCmd(),
		newBucketCreateCmd(),
		newBucketUpdateCmd(),
		newBucketDeleteCmd(),
		newBucketScanCmd(),
		newBucketGrantCmd(),
	)
	addGrouped(groupBucketPolicies,
		newBucketVersioningCmd(),
		newBucketLifecycleCmd(),
		newBucketLockCmd(),
		newBucketEncryptionCmd(),
		newBucketPublicAccessBlockCmd(),
		newBucketWebsiteCmd(),
		newBucketNotificationCmd(),
		newBucketVectorsCmd(),
	)
	return cmd
}

func newBucketListCmd() *cobra.Command {
	var pageFlags paginationFlags

	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List storage buckets",
		Long: "List storage buckets visible to the authenticated principal.\n" +
			"Auto-paginates all pages by default; pass --limit or --cursor to fetch a single page.",
		Example: "  snowy bucket list\n" +
			"  snowy bucket list -q\n" +
			"  snowy bucket list --limit 25 -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			page, singlePage, err := fetchControlPlaneList[apiBucket](cmd, client, "/snowy/api/v1/buckets", &pageFlags)
			if err != nil {
				return err
			}
			for i := range page.Items {
				if page.Items[i].CallerAccess.Permissions == nil {
					page.Items[i].CallerAccess.Permissions = []string{}
				}
			}
			return renderControlPlaneList(cmd, cfg, page, singlePage, "buckets",
				func(b apiBucket) string { return b.Name },
				func(buckets []apiBucket) error {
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
			)
		},
	}

	pageFlags.bind(cmd, "buckets")
	return cmd
}

func newBucketGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <bucket>",
		Short: "Show details for a storage bucket",
		Long:  "Fetch storage type, quotas, versioning, Object Lock, owner, caller access, and usage statistics for a bucket.",
		Example: "  snowy bucket get backups\n" +
			"  snowy bucket get backups -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			var bucket apiBucket
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &bucket); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), bucket.Name)
				return err
			}
			return renderBucketDetail(cmd, cfg.Output, cfg.Quiet, bucket)
		},
	}
}

type bucketCreateFlags struct {
	storageType string
	access      string
	maxBytesRaw string
	owner       string
	cors        string
	maxObjects  int64
	objectLock  bool
}

func newBucketCreateCmd() *cobra.Command {
	var opts bucketCreateFlags

	cmd := &cobra.Command{
		Use:   "create <bucket>",
		Short: "Create a storage bucket",
		Long: "Create a new storage bucket backed by cas (content-addressed deduplicated),\n" +
			"filetree (plain POSIX files), or memory (ephemeral RAM).",
		Example: "  snowy bucket create media --type filetree\n" +
			"  snowy bucket create backups --type cas --object-lock --max-bytes 100GiB",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			payload, err := buildBucketCreatePayload(cmd, args[0], opts)
			if err != nil {
				return err
			}

			var bucket apiBucket
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, "/snowy/api/v1/buckets", payload, &bucket); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), bucket.Name)
				return err
			}
			return renderBucketDetail(cmd, cfg.Output, cfg.Quiet, bucket)
		},
	}

	cmd.Flags().StringVar(&opts.storageType, "type", "", "Storage backend type: cas, filetree, or memory")
	cmd.Flags().StringVar(&opts.access, "access", "", "Anonymous access: private, download, or public")
	cmd.Flags().StringVar(&opts.maxBytesRaw, "max-bytes", "", "Maximum logical bytes quota (e.g. 10GiB, 0 for unlimited)")
	cmd.Flags().Int64Var(&opts.maxObjects, "max-objects", 0, "Maximum object count quota (0 for unlimited)")
	cmd.Flags().StringVar(&opts.owner, "owner", "", "Bucket owner username (admin only)")
	cmd.Flags().StringVar(&opts.cors, "cors", "", "CORS rules JSON document (or '@<path>' / '@-')")
	cmd.Flags().BoolVar(&opts.objectLock, "object-lock", false, "Enable S3 Object Lock (WORM) and object versioning on bucket creation (cas/memory only)")
	_ = cmd.RegisterFlagCompletionFunc("type", completeBucketTypes)
	_ = cmd.RegisterFlagCompletionFunc("access", completeBucketAccess)
	_ = cmd.RegisterFlagCompletionFunc("max-bytes", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("max-objects", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("owner", completeUsers)
	_ = cmd.RegisterFlagCompletionFunc("cors", cobra.NoFileCompletions)
	return cmd
}

func buildBucketCreatePayload(cmd *cobra.Command, bucketName string, opts bucketCreateFlags) (map[string]any, error) {
	fs := cmd.Flags()
	payload := map[string]any{"name": bucketName}
	if fs.Changed("type") {
		payload["storage_type"] = strings.TrimSpace(opts.storageType)
	}
	if fs.Changed("access") {
		payload["anonymous_access"] = strings.TrimSpace(opts.access)
	}
	if fs.Changed("max-bytes") {
		n, err := ParseByteSize(opts.maxBytesRaw)
		if err != nil {
			return nil, usageErrorf("invalid --max-bytes: %v", err)
		}
		payload["max_bytes"] = n
	}
	if fs.Changed("max-objects") {
		payload["max_objects"] = opts.maxObjects
	}
	if fs.Changed("owner") {
		payload["owner"] = strings.TrimSpace(opts.owner)
	}
	if fs.Changed("cors") {
		rules, err := parseCLICORSRulesFlag(cmd.InOrStdin(), opts.cors)
		if err != nil {
			return nil, err
		}
		payload["cors_rules"] = rules
	}
	if fs.Changed("object-lock") {
		payload["object_lock_enabled"] = opts.objectLock
	}
	return payload, nil
}

func newBucketUpdateCmd() *cobra.Command {
	var access, cors, maxBytesRaw, owner string
	var maxObjects int64
	var clearOwner, clearCors bool

	cmd := &cobra.Command{
		Use:   "update <bucket>",
		Short: "Update bucket access, CORS, quotas, or owner",
		Long:  "Modify a bucket's anonymous access policy, CORS rules, byte/object quotas, or owner.",
		Example: "  snowy bucket update backups --max-bytes 200GiB --max-objects 50000\n" +
			"  snowy bucket update assets --access download --clear-cors\n" +
			"  snowy bucket update shared --clear-owner",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			payload, err := buildBucketUpdatePayload(cmd, access, cors, maxBytesRaw, owner, maxObjects, clearOwner, clearCors)
			if err != nil {
				return err
			}
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}

			var bucket apiBucket
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodPatch, path, payload, &bucket); err != nil {
				return err
			}
			return renderBucketDetail(cmd, cfg.Output, cfg.Quiet, bucket)
		},
	}

	cmd.Flags().StringVar(&access, "access", "", "Anonymous access: private, download, or public")
	cmd.Flags().StringVar(&cors, "cors", "", "CORS rules JSON document (or '@<path>' / '@-')")
	cmd.Flags().BoolVar(&clearCors, "clear-cors", false, "Clear all CORS rules on the bucket")
	cmd.Flags().StringVar(&maxBytesRaw, "max-bytes", "", "Maximum logical bytes quota (e.g. 10GiB, 0 for unlimited)")
	cmd.Flags().Int64Var(&maxObjects, "max-objects", 0, "Maximum object count quota (0 for unlimited)")
	cmd.Flags().StringVar(&owner, "owner", "", "Bucket owner username (admin only)")
	cmd.Flags().BoolVar(&clearOwner, "clear-owner", false, "Clear the bucket owner (admin only)")
	_ = cmd.RegisterFlagCompletionFunc("access", completeBucketAccess)
	_ = cmd.RegisterFlagCompletionFunc("cors", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("max-bytes", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("max-objects", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("owner", completeUsers)
	return cmd
}

func buildBucketUpdatePayload(
	cmd *cobra.Command,
	access, cors, maxBytesRaw, owner string,
	maxObjects int64,
	clearOwner, clearCors bool,
) (map[string]any, error) {
	fs := cmd.Flags()
	if fs.Changed("owner") && clearOwner {
		return nil, usageError("--owner and --clear-owner cannot be combined")
	}
	if fs.Changed("cors") && clearCors {
		return nil, usageError("--cors and --clear-cors cannot be combined")
	}

	payload := make(map[string]any)
	if fs.Changed("access") {
		payload["anonymous_access"] = strings.TrimSpace(access)
	}
	if clearCors {
		payload["cors_rules"] = []storage.CORSRule{}
	} else if fs.Changed("cors") {
		if strings.TrimSpace(cors) == "" {
			return nil, usageError("--cors must not be empty; use --clear-cors to clear CORS rules")
		}
		rules, err := parseCLICORSRulesFlag(cmd.InOrStdin(), cors)
		if err != nil {
			return nil, err
		}
		payload["cors_rules"] = rules
	}
	if fs.Changed("max-bytes") {
		n, err := ParseByteSize(maxBytesRaw)
		if err != nil {
			return nil, usageErrorf("invalid --max-bytes: %v", err)
		}
		payload["max_bytes"] = n
	}
	if fs.Changed("max-objects") {
		payload["max_objects"] = maxObjects
	}
	if clearOwner {
		payload["owner"] = nil
	} else if fs.Changed("owner") {
		trimmed := strings.TrimSpace(owner)
		if trimmed == "" {
			return nil, usageError("--owner must not be empty; use --clear-owner to clear the bucket owner")
		}
		payload["owner"] = trimmed
	}
	if len(payload) == 0 {
		return nil, usageError("at least one of --access, --cors, --clear-cors, --max-bytes, --max-objects, --owner, or --clear-owner must be specified")
	}
	return payload, nil
}

func newBucketDeleteCmd() *cobra.Command {
	var force, bypassGovernance, yes bool

	cmd := &cobra.Command{
		Use:     "delete <bucket>",
		Aliases: []string{"rm"},
		Short:   "Delete a storage bucket",
		Long: "Delete a storage bucket. By default the bucket must be empty; pass --force to\n" +
			"purge all objects and active multipart uploads, and --bypass-governance to clear\n" +
			"active GOVERNANCE Object Lock retention.",
		Example: "  snowy bucket delete scratch -y\n" +
			"  snowy bucket rm backups --force --bypass-governance -y",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			if bypassGovernance && !force {
				return usageError("--bypass-governance requires --force")
			}
			cfg, client, err := authenticatedClient(cmd)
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
				res := map[string]any{
					"deleted": true,
					"bucket":  args[0],
					"force":   force,
				}
				if bypassGovernance {
					res["bypass_governance"] = true
				}
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, res)
			}
			if cfg.Quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted bucket %s.\n", args[0])
			return err
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "Delete bucket even if it contains objects or active multipart uploads")
	cmd.Flags().BoolVar(&bypassGovernance, "bypass-governance", false, "Bypass active GOVERNANCE Object Lock retention during --force deletion (admin/owner only)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func newBucketScanCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan a filetree bucket and inspect scan workflow runs",
		Long: "Reconcile out-of-band filesystem changes in a filetree bucket with SQLite metadata\n" +
			"using `snowy bucket scan run <bucket>`, and inspect workflow progress with\n" +
			"`snowy bucket scan status <bucket> <run-id>`.",
		Example: "  snowy bucket scan run media --dry-run\n" +
			"  snowy bucket scan run media --prune -y\n" +
			"  snowy bucket scan run media --no-wait -o json\n" +
			"  snowy bucket scan status media 01JQ...",
	}
	cmd.AddCommand(
		newBucketScanRunCmd(),
		newBucketScanStatusCmd(),
	)
	return cmd
}

func newBucketScanRunCmd() *cobra.Command {
	var dryRun, prune, noWait, yes bool

	cmd := &cobra.Command{
		Use:   "run <bucket>",
		Short: "Scan a filetree bucket to reconcile files with metadata",
		Long: "Reconcile out-of-band filesystem changes in a filetree bucket with SQLite metadata.\n" +
			"By default, waits until the durable scan workflow completes; pass --no-wait and\n" +
			"inspect progress later with `snowy bucket scan status <bucket> <run-id>`.",
		Example: "  snowy bucket scan run media --dry-run\n" +
			"  snowy bucket scan run media --prune -y\n" +
			"  snowy bucket scan run media --no-wait -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeFiletreeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runBucketScanCmd(cmd, args[0], dryRun, prune, noWait, yes)
		},
	}

	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview filetree differences without modifying metadata")
	cmd.Flags().BoolVar(&prune, "prune", false, "Remove SQLite rows for files no longer present on disk")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return immediately after starting the durable scan workflow")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm --prune without interactive prompt")
	return cmd
}

func runBucketScanCmd(cmd *cobra.Command, bucket string, dryRun, prune, noWait, yes bool) error {
	cfg, client, err := authenticatedClient(cmd)
	if err != nil {
		return err
	}
	if prune && !dryRun {
		if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Prune missing metadata entries from bucket %q?", bucket)); err != nil {
			return err
		}
	}

	payload := map[string]bool{
		"dry_run": dryRun,
		"prune":   prune,
	}
	path := "/snowy/api/v1/buckets/" + url.PathEscape(bucket) + "/scan"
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
		return renderDryRunScan(cmd, cfg.Output, cfg.Quiet, dry)
	}

	var run apiScanRunResponse
	if err := json.Unmarshal(raw, &run); err != nil {
		return fmt.Errorf("decode scan run response: %w", err)
	}
	if !noWait && !isTerminalScanStatus(run.Status) {
		prog := newTTYProgress(cmd, cfg.Output, cfg.Quiet)
		run, err = pollBucketScan(cmd.Context(), client, bucket, run.RunID, prog)
		prog.Done()
		if err != nil {
			return err
		}
	}
	return finishScanRunOutput(cmd, cfg, run, run.RunID)
}

func scanFailureError(run apiScanRunResponse) error {
	var err error
	if run.Error != "" {
		err = fmt.Errorf("bucket scan %s: %s", run.Status, run.Error)
	} else {
		err = fmt.Errorf("bucket scan %s", run.Status)
	}
	return withErrorDetails(err, run)
}

func finishScanRunOutput(cmd *cobra.Command, cfg ClientConfig, run apiScanRunResponse, quietValue string) error {
	failed := run.Status == "failed" || run.Status == scanStatusCancelled
	if failed && cfg.Output != OutputTable {
		return scanFailureError(run)
	}
	if cfg.Output == OutputTable && cfg.Quiet {
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), quietValue); err != nil {
			return err
		}
	} else if err := renderScanRun(cmd, cfg.Output, cfg.Quiet, run); err != nil {
		return err
	}
	if failed {
		return scanFailureError(run)
	}
	return nil
}

func newBucketScanStatusCmd() *cobra.Command {
	var wait bool

	cmd := &cobra.Command{
		Use:   "status <bucket> <run-id>",
		Short: "Check the status of a filetree bucket scan workflow run",
		Long:  "Fetch progress and results for a durable filetree bucket scan run started with `snowy bucket scan run --no-wait`.",
		Example: "  snowy bucket scan status media 01JQ...\n" +
			"  snowy bucket scan status media 01JQ... --wait -o json",
		Args: cobra.ExactArgs(2),
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if len(args) == 0 {
				return completeFiletreeBuckets(cmd, args, toComplete)
			}
			return nil, cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			path := fmt.Sprintf("/snowy/api/v1/buckets/%s/scan/%s", url.PathEscape(args[0]), url.PathEscape(args[1]))
			var run apiScanRunResponse
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &run); err != nil {
				return err
			}
			if wait && !isTerminalScanStatus(run.Status) {
				prog := newTTYProgress(cmd, cfg.Output, cfg.Quiet)
				run, err = pollBucketScan(cmd.Context(), client, args[0], args[1], prog)
				prog.Done()
				if err != nil {
					return err
				}
			}
			return finishScanRunOutput(cmd, cfg, run, run.Status)
		},
	}

	cmd.Flags().BoolVar(&wait, "wait", false, "Wait until the scan run reaches a terminal status")
	return cmd
}

func pollBucketScan(ctx context.Context, client *ControlPlaneClient, bucket, runID string, prog *ttyProgress) (apiScanRunResponse, error) {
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
		if prog != nil {
			prog.Update(formatScanProgressLine(bucket, run))
		}
		if interval < maxInterval {
			interval *= 2
			if interval > maxInterval {
				interval = maxInterval
			}
		}
	}
}

func formatScanProgressLine(bucket string, run apiScanRunResponse) string {
	phase := run.Phase
	if phase == "" {
		phase = run.Status
	}
	if run.Progress != nil && (run.Progress.BatchesTotal > 0 || run.Progress.KeysTotal > 0) {
		return fmt.Sprintf("Scanning %s (%s): %d/%d batches (%d keys)...",
			sanitizeDisplayText(bucket), phase, run.Progress.BatchesCompleted, run.Progress.BatchesTotal, run.Progress.KeysTotal)
	}
	return fmt.Sprintf("Scanning %s (%s)...", sanitizeDisplayText(bucket), phase)
}

func isTerminalScanStatus(status string) bool {
	switch status {
	case "completed", "failed", scanStatusCancelled:
		return true
	default:
		return false
	}
}

func newBucketGrantCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "grant",
		Short: "Manage principal collaboration grants on a bucket",
		Long:  "List, assign, or revoke per-principal permissions (read, write, delete, list, manage) on a bucket.",
		Example: "  snowy bucket grant list backups\n" +
			"  snowy bucket grant set backups alice --permissions read,list\n" +
			"  snowy bucket grant delete backups alice -y",
	}
	cmd.AddCommand(
		newBucketGrantListCmd(),
		newBucketGrantSetCmd(),
		newBucketGrantDeleteCmd(),
	)
	return cmd
}

func newBucketGrantListCmd() *cobra.Command {
	var pageFlags paginationFlags

	cmd := &cobra.Command{
		Use:     "list <bucket>",
		Aliases: []string{"ls"},
		Short:   "List collaboration grants on a bucket",
		Long: "List principals granted access to a storage bucket and their assigned permissions.\n" +
			"Auto-paginates all pages by default; pass --limit or --cursor to fetch a single page.",
		Example: "  snowy bucket grant list backups\n" +
			"  snowy bucket grant list backups --limit 25 -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/grants"
			page, singlePage, err := fetchControlPlaneList[apiBucketGrant](cmd, client, path, &pageFlags)
			if err != nil {
				return err
			}
			return renderControlPlaneList(cmd, cfg, page, singlePage, "bucket grants",
				func(g apiBucketGrant) string { return g.Username },
				func(grants []apiBucketGrant) error {
					rows := make([][]string, len(grants))
					for i, g := range grants {
						rows[i] = []string{
							g.Username,
							strings.Join(g.Permissions, ","),
							FormatTimestamp(g.CreatedAt),
						}
					}
					return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"USER", "PERMISSIONS", "CREATED"}, rows)
				},
			)
		},
	}

	pageFlags.bind(cmd, "bucket grants")
	return cmd
}

func newBucketGrantSetCmd() *cobra.Command {
	var permsRaw string

	cmd := &cobra.Command{
		Use:   "set <bucket> <user>",
		Short: "Create or replace a principal's permissions on a bucket",
		Long:  "Create or replace the bucket-level permissions granted to a principal.",
		Example: "  snowy bucket grant set backups alice --permissions read,list\n" +
			"  snowy bucket grant set backups ci-bot --permissions read,write,delete,list -o json",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: completeBucketThenUser,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			perms := parseCSV(permsRaw)
			if len(perms) == 0 {
				return usageError("--permissions is required (comma-separated: read,write,delete,list,manage)")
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
			if cfg.Quiet {
				return nil
			}
			return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
				{"BUCKET", grant.Bucket},
				{"USER", grant.Username},
				{"PERMISSIONS", strings.Join(grant.Permissions, ",")},
				{"CREATED", FormatTimestamp(grant.CreatedAt)},
				{"UPDATED", FormatTimestamp(grant.UpdatedAt)},
			})
		},
	}

	cmd.Flags().StringVar(&permsRaw, "permissions", "", "Comma-separated permissions: read,write,delete,list,manage")
	_ = cmd.MarkFlagRequired("permissions")
	_ = cmd.RegisterFlagCompletionFunc("permissions", completeGrantPermissions)
	return cmd
}

func newBucketGrantDeleteCmd() *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <bucket> <user>",
		Aliases: []string{"rm"},
		Short:   "Revoke a principal's permissions on a bucket",
		Long:    "Remove a principal's collaboration grant from a bucket.",
		Example: "  snowy bucket grant delete backups alice -y\n" +
			"  snowy bucket grant rm backups ci-bot -y -o json",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: completeBucketGrantUsers,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Revoke grant for %q on bucket %q?", args[1], args[0])); err != nil {
				return err
			}
			path := fmt.Sprintf("/snowy/api/v1/buckets/%s/grants/%s", url.PathEscape(args[0]), url.PathEscape(args[1]))
			if _, err := client.DoJSON(cmd.Context(), http.MethodDelete, path, nil, nil); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{
					"deleted": true,
					"bucket":  args[0],
					"user":    args[1],
				})
			}
			if cfg.Quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Revoked grant for %s on %s.\n", args[1], args[0])
			return err
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm revocation without interactive prompt")
	return cmd
}

func renderBucketDetail(cmd *cobra.Command, format OutputFormat, quiet bool, b apiBucket) error {
	if format != OutputTable {
		if b.CallerAccess.Permissions == nil {
			b.CallerAccess.Permissions = []string{}
		}
		return WriteStructured(cmd.OutOrStdout(), format, b)
	}
	if quiet {
		return nil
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
	yourRole := strings.TrimSpace(b.CallerAccess.Role)
	if yourRole == "" {
		yourRole = "-"
	}
	yourPerms := "-"
	if len(b.CallerAccess.Permissions) > 0 {
		yourPerms = strings.Join(b.CallerAccess.Permissions, ",")
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
		{"NAME", b.Name},
		{"TYPE", b.StorageType},
		{"ACCESS", b.AnonymousAccess},
		{"VERSIONING", versioning},
		{"OBJECT_LOCK", strconv.FormatBool(b.ObjectLockEnabled)},
		{"CORS_RULES", strconv.Itoa(len(b.CORSRules))},
		{"OWNER", optionalString(b.Owner)},
		{"OBJECTS", strconv.FormatInt(b.ObjectCount, 10)},
		{"SIZE", FormatIECBytes(b.LogicalBytes)},
		{"MAX_BYTES", maxBytesStr},
		{"MAX_OBJECTS", maxObjStr},
		{"DIRTY_SCAN", strconv.FormatBool(b.DirtyScan)},
		{"CREATED", FormatTimestamp(b.CreatedAt)},
		{"UPDATED", FormatTimestamp(b.UpdatedAt)},
		{"YOUR_ROLE", yourRole},
		{"YOUR_PERMISSIONS", yourPerms},
	})
}

func renderDryRunScan(cmd *cobra.Command, format OutputFormat, quiet bool, dry apiScanDryRunResponse) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, dry)
	}
	if quiet {
		return nil
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
		{"BUCKET", dry.Bucket},
		{"STATUS", dry.Status},
		{"DRY_RUN", "true"},
		{"PRUNE", strconv.FormatBool(dry.Prune || dry.Result.Prune)},
		{"ADDED", strconv.FormatInt(dry.Result.Added, 10)},
		{"MODIFIED", strconv.FormatInt(dry.Result.Modified, 10)},
		{"MISSING", strconv.FormatInt(dry.Result.Missing, 10)},
		{"DISK_FILES", strconv.FormatInt(dry.Result.TotalDiskFiles, 10)},
		{"DISK_BYTES", FormatIECBytes(dry.Result.TotalDiskBytes)},
	})
}

func renderScanRun(cmd *cobra.Command, format OutputFormat, quiet bool, run apiScanRunResponse) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, run)
	}
	if quiet {
		return nil
	}
	pairs := [][2]string{
		{"RUN_ID", run.RunID},
		{"BUCKET", run.Bucket},
		{"STATUS", run.Status},
		{"PRUNE", strconv.FormatBool(run.Prune)},
	}
	if run.Phase != "" {
		pairs = append(pairs, [2]string{"PHASE", run.Phase})
	}
	if run.Progress != nil {
		pairs = append(pairs, [2]string{"PROGRESS", fmt.Sprintf("%d/%d (%d keys)", run.Progress.BatchesCompleted, run.Progress.BatchesTotal, run.Progress.KeysTotal)})
	}
	if run.Result != nil {
		pairs = append(pairs,
			[2]string{"ADDED", strconv.FormatInt(run.Result.Added, 10)},
			[2]string{"MODIFIED", strconv.FormatInt(run.Result.Modified, 10)},
			[2]string{"UNCHANGED", strconv.FormatInt(run.Result.Unchanged, 10)},
			[2]string{"PRUNED", strconv.FormatInt(run.Result.Pruned, 10)},
			[2]string{"SKIPPED", strconv.FormatInt(run.Result.Skipped, 10)},
			[2]string{"DISK_FILES", strconv.FormatInt(run.Result.TotalDiskFiles, 10)},
			[2]string{"BYTES_READ", FormatIECBytes(run.Result.BytesRead)},
			[2]string{"OBJECTS", strconv.FormatInt(run.Result.ObjectCount, 10)},
			[2]string{"SIZE", FormatIECBytes(run.Result.LogicalBytes)},
		)
	}
	if run.Error != "" {
		pairs = append(pairs, [2]string{"ERROR", sanitizeDisplayText(run.Error)})
	}
	pairs = append(pairs,
		[2]string{"CREATED", FormatTimestamp(run.CreatedAt)},
		[2]string{"UPDATED", FormatTimestamp(run.UpdatedAt)},
	)
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), pairs)
}

func optionalString(s *string) string {
	if s == nil || strings.TrimSpace(*s) == "" {
		return "-"
	}
	return *s
}

func parseCLICORSRulesFlag(in io.Reader, raw string) ([]storage.CORSRule, error) {
	resolved, err := resolveInlineOrAtFile(in, raw, maxCLICORSFileBytes, "--cors")
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(resolved)
	if trimmed == "" {
		return []storage.CORSRule{}, nil
	}
	rules, err := storage.DecodeCORSRulesJSON(trimmed)
	if err != nil {
		return nil, usageErrorf("invalid --cors JSON array: %v", err)
	}
	return rules, nil
}
