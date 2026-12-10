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
	DryRun               bool     `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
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
	}
	cmd.AddCommand(newEncryptionRotateCmd())
	return cmd
}

func newEncryptionRotateCmd() *cobra.Command {
	var cFlags clientFlagValues

	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "Re-wrap stored SSE-S3 DEKs, S3 credentials, and webhook secrets onto the server's current master key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}

			var res encryptionRotateResult
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, "/snowy/api/v1/encryption/rotate", nil, &res); err != nil {
				var apiErr *APIError
				if errors.As(err, &apiErr) && len(apiErr.RawBody) > 0 {
					var partial encryptionRotateResult
					if json.Unmarshal(apiErr.RawBody, &partial) == nil && partial.hasProgressOrFailures() {
						_ = renderEncryptionRotateResultTo(cmd.ErrOrStderr(), lookupEnv(cmd), cfg.Output, partial)
					}
				}
				return err
			}
			return renderEncryptionRotateResult(cmd, cfg.Output, res)
		},
	}

	cFlags.bind(cmd.Flags())
	return cmd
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
