package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/internal/audit"
)

type encryptionRotateResult struct {
	RewrappedBlobs       int64    `json:"rewrapped_blobs" yaml:"rewrapped_blobs"`
	RewrappedCredentials int64    `json:"rewrapped_credentials" yaml:"rewrapped_credentials"`
	RewrappedWebhooks    int64    `json:"rewrapped_webhooks" yaml:"rewrapped_webhooks"`
	SkippedCurrent       int64    `json:"skipped_current" yaml:"skipped_current"`
	FailedBlobs          int64    `json:"failed_blobs,omitempty" yaml:"failed_blobs,omitempty"`
	FailedCredentials    int64    `json:"failed_credentials,omitempty" yaml:"failed_credentials,omitempty"`
	FailedWebhooks       int64    `json:"failed_webhooks,omitempty" yaml:"failed_webhooks,omitempty"`
	FailedBlobIDs        []int64  `json:"failed_blob_ids,omitempty" yaml:"failed_blob_ids,omitempty"`
	FailedCredentialIDs  []int64  `json:"failed_credential_ids,omitempty" yaml:"failed_credential_ids,omitempty"`
	FailedWebhookNames   []string `json:"failed_webhook_names,omitempty" yaml:"failed_webhook_names,omitempty"`
	DryRun               bool     `json:"dry_run" yaml:"dry_run"`
}

func (r encryptionRotateResult) hasProgressOrFailures() bool {
	return r.RewrappedBlobs > 0 ||
		r.RewrappedCredentials > 0 ||
		r.RewrappedWebhooks > 0 ||
		r.SkippedCurrent > 0 ||
		r.FailedBlobs > 0 ||
		r.FailedCredentials > 0 ||
		r.FailedWebhooks > 0
}

func newEncryptionCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "encryption",
		Short: "Manage at-rest encryption and master key rotation",
		Long: "Manage at-rest encryption key rotation for stored SSE-S3 data encryption keys,\n" +
			"S3 credentials, and webhook secrets—either online against a running server or\n" +
			"offline directly against SQLite using `--offline`.",
		Example: "  # Rotate keys online against a running server\n" +
			"  snowy encryption rotate\n\n" +
			"  # Rotate keys offline while snowy serve is stopped\n" +
			"  snowy encryption rotate --offline --data-dir /var/lib/snowy \\\n" +
			"    --master-key-file ./new.key --previous-master-keys-file ./old.key",
	}
	cmd.AddCommand(newEncryptionRotateCmd())
	return cmd
}

var (
	onlineRotateOnlyFlags  = []string{"addr", "token", "profile", "ca-cert", "insecure"}
	offlineRotateOnlyFlags = []string{
		"data-dir", "db-dir",
		"master-key", "master-key-file",
		"previous-master-keys", "previous-master-keys-file",
		"log-level", "log-format",
		"audit-level", "audit-log-path", "audit-stdout",
	}
)

func newEncryptionRotateCmd() *cobra.Command {
	var offline bool
	var offlineFlags rotateKeyFlagValues

	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "Re-wrap stored secrets onto the current master key",
		Long: "Re-wrap stored SSE-S3 DEKs, S3 credentials, and webhook secrets onto the current\n" +
			"master encryption key.\n\n" +
			"By default, this command rotates keys online via the Control Plane (admin token\n" +
			"required). Pass --dry-run to preview candidate counts without mutating SQLite in\n" +
			"either online or offline mode. Pass --offline to rotate SQLite directly while\n" +
			"`snowy serve` is stopped (acquires exclusive db/snowy.lock). Online client flags\n" +
			"and --offline local flags cannot be mixed.",
		Example: "  # Online dry-run preview via Control Plane\n" +
			"  snowy encryption rotate --dry-run -o json\n\n" +
			"  # Online rotation via Control Plane (server configured with --master-key and --previous-master-keys)\n" +
			"  snowy encryption rotate -o json\n\n" +
			"  # Offline dry-run preview against local SQLite\n" +
			"  snowy encryption rotate --offline --dry-run --data-dir /var/lib/snowy \\\n" +
			"    --master-key-file ./new.key --previous-master-keys-file ./old.key\n\n" +
			"  # Offline rotation with audit log file\n" +
			"  snowy encryption rotate --offline --data-dir /var/lib/snowy \\\n" +
			"    --master-key-file ./new.key --previous-master-keys-file ./old.key \\\n" +
			"    --audit-log-path /var/log/snowy/audit.jsonl -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validateRotateModeFlags(cmd.Flags(), offline); err != nil {
				return err
			}
			if offline {
				return runEncryptionRotateOffline(cmd, &offlineFlags)
			}
			return runEncryptionRotateOnline(cmd, offlineFlags.dryRun)
		},
	}

	bindClientFlags(cmd, false)
	cmd.Flags().BoolVar(&offline, "offline", false, "Rotate SQLite directly on disk while snowy serve is stopped")
	offlineFlags.bindOffline(cmd.Flags())
	if f := cmd.Flags().Lookup("dry-run"); f != nil {
		f.Usage = "Inspect and count rows that would be rotated without modifying SQLite"
	}
	_ = cmd.RegisterFlagCompletionFunc("log-level", completeLogLevels)
	_ = cmd.RegisterFlagCompletionFunc("log-format", completeLogFormats)
	_ = cmd.RegisterFlagCompletionFunc("audit-level", completeAuditLevels)
	_ = cmd.MarkFlagDirname("data-dir")
	_ = cmd.MarkFlagDirname("db-dir")
	_ = cmd.MarkFlagFilename("ca-cert", "pem", "crt", "cer")
	_ = cmd.MarkFlagFilename("master-key-file")
	_ = cmd.MarkFlagFilename("previous-master-keys-file")
	_ = cmd.MarkFlagFilename("audit-log-path")
	registerNoFileFlagCompletions(cmd, "addr", "token", "master-key", "previous-master-keys")
	return cmd
}

func validateRotateModeFlags(fs *pflag.FlagSet, offline bool) error {
	if offline {
		for _, name := range onlineRotateOnlyFlags {
			if fs.Changed(name) {
				return usageErrorf("--%s cannot be used with --offline", name)
			}
		}
		return nil
	}
	for _, name := range offlineRotateOnlyFlags {
		if fs.Changed(name) {
			return usageErrorf("--%s requires --offline", name)
		}
	}
	return nil
}

func runEncryptionRotateOnline(cmd *cobra.Command, dryRun bool) error {
	cfg, client, err := authenticatedClient(cmd)
	if err != nil {
		return err
	}

	var reqBody any
	if dryRun {
		reqBody = struct {
			DryRun bool `json:"dry_run"`
		}{DryRun: true}
	}

	var res encryptionRotateResult
	if _, err := client.DoJSONLong(cmd.Context(), http.MethodPost, "/snowy/api/v1/encryption/rotate", reqBody, &res); err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && len(apiErr.RawBody) > 0 {
			var partial encryptionRotateResult
			if json.Unmarshal(apiErr.RawBody, &partial) == nil && partial.hasProgressOrFailures() {
				if dryRun {
					partial.DryRun = true
				}
				if cfg.Output != OutputTable {
					return withErrorDetails(err, partial)
				}
				_ = renderEncryptionRotateResultTo(cmd.ErrOrStderr(), lookupEnv(cmd), cfg.Output, partial)
			}
		}
		return err
	}
	if cfg.Output == OutputTable && cfg.Quiet {
		return nil
	}
	return renderEncryptionRotateResult(cmd, cfg.Output, res)
}

func runEncryptionRotateOffline(cmd *cobra.Command, flags *rotateKeyFlagValues) error {
	if f := lookupCmdFlagAny(cmd, "output"); f != nil && f.Changed {
		flags.output = f.Value.String()
	}
	cfg, err := ResolveRotateKeyConfig(cmd.Flags(), flags, lookupEnv(cmd))
	if err != nil {
		return usageError(err.Error())
	}
	if err := validateOfflineStructuredAuditOutput(cfg.Output, cfg.AuditLevel, cfg.AuditLogPath, cfg.AuditStdout); err != nil {
		return err
	}
	auditToStdout := cfg.AuditLevel != string(audit.LevelOff) && (cfg.AuditLogPath == "" || cfg.AuditStdout)
	res, err := runOfflineRotateKey(cmd, cfg)
	if err != nil {
		if res.hasProgressOrFailures() {
			if cfg.Output != OutputTable {
				return withErrorDetails(err, res)
			}
			_ = renderEncryptionRotateResultTo(cmd.ErrOrStderr(), lookupEnv(cmd), cfg.Output, res)
		}
		return err
	}
	if auditToStdout {
		if cfg.LogFormat != bootstrap.LogFormatJSON && !isQuiet(cmd) {
			return renderEncryptionRotateResultTo(cmd.ErrOrStderr(), lookupEnv(cmd), cfg.Output, res)
		}
		return nil
	}
	if cfg.Output == OutputTable && isQuiet(cmd) {
		return nil
	}
	return renderEncryptionRotateResult(cmd, cfg.Output, res)
}

func renderEncryptionRotateResult(cmd *cobra.Command, format OutputFormat, res encryptionRotateResult) error {
	return renderEncryptionRotateResultTo(cmd.OutOrStdout(), lookupEnv(cmd), format, res)
}

func renderEncryptionRotateResultTo(w io.Writer, lookup envLookup, format OutputFormat, res encryptionRotateResult) error {
	if format != OutputTable {
		return WriteStructured(w, format, res)
	}
	rows := [][2]string{
		{"REWRAPPED_BLOBS", strconv.FormatInt(res.RewrappedBlobs, 10)},
		{"REWRAPPED_CREDENTIALS", strconv.FormatInt(res.RewrappedCredentials, 10)},
		{"REWRAPPED_WEBHOOKS", strconv.FormatInt(res.RewrappedWebhooks, 10)},
		{"SKIPPED_CURRENT", strconv.FormatInt(res.SkippedCurrent, 10)},
	}
	if res.DryRun {
		rows = append(rows, [2]string{"DRY_RUN", "true"})
	}
	if res.FailedBlobs > 0 {
		rows = append(rows, [2]string{"FAILED_BLOBS", strconv.FormatInt(res.FailedBlobs, 10)})
	}
	if len(res.FailedBlobIDs) > 0 {
		rows = append(rows, [2]string{"FAILED_BLOB_IDS", joinInt64s(res.FailedBlobIDs)})
	}
	if res.FailedCredentials > 0 {
		rows = append(rows, [2]string{"FAILED_CREDENTIALS", strconv.FormatInt(res.FailedCredentials, 10)})
	}
	if len(res.FailedCredentialIDs) > 0 {
		rows = append(rows, [2]string{"FAILED_CREDENTIAL_IDS", joinInt64s(res.FailedCredentialIDs)})
	}
	if res.FailedWebhooks > 0 {
		rows = append(rows, [2]string{"FAILED_WEBHOOKS", strconv.FormatInt(res.FailedWebhooks, 10)})
	}
	if len(res.FailedWebhookNames) > 0 {
		rows = append(rows, [2]string{"FAILED_WEBHOOK_NAMES", strings.Join(res.FailedWebhookNames, ",")})
	}
	return WriteKeyValueTable(w, lookup, rows)
}

func joinInt64s(ids []int64) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.FormatInt(id, 10)
	}
	return strings.Join(parts, ",")
}

func formatPartialRotationSummary(res encryptionRotateResult) string {
	parts := []string{
		fmt.Sprintf("rewrapped_blobs=%d", res.RewrappedBlobs),
		fmt.Sprintf("rewrapped_credentials=%d", res.RewrappedCredentials),
		fmt.Sprintf("rewrapped_webhooks=%d", res.RewrappedWebhooks),
		fmt.Sprintf("skipped_current=%d", res.SkippedCurrent),
	}
	if res.FailedBlobs > 0 {
		parts = append(parts, fmt.Sprintf("failed_blobs=%d", res.FailedBlobs))
	}
	if len(res.FailedBlobIDs) > 0 {
		parts = append(parts, fmt.Sprintf("failed_blob_ids=[%s]", joinInt64s(res.FailedBlobIDs)))
	}
	if res.FailedCredentials > 0 {
		parts = append(parts, fmt.Sprintf("failed_credentials=%d", res.FailedCredentials))
	}
	if len(res.FailedCredentialIDs) > 0 {
		parts = append(parts, fmt.Sprintf("failed_credential_ids=[%s]", joinInt64s(res.FailedCredentialIDs)))
	}
	if res.FailedWebhooks > 0 {
		parts = append(parts, fmt.Sprintf("failed_webhooks=%d", res.FailedWebhooks))
	}
	if len(res.FailedWebhookNames) > 0 {
		parts = append(parts, fmt.Sprintf("failed_webhook_names=[%s]", strings.Join(res.FailedWebhookNames, ",")))
	}
	return strings.Join(parts, ", ")
}
