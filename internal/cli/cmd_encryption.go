package cli

import (
	"net/http"
	"os"
	"strconv"

	"github.com/spf13/cobra"
)

type encryptionRotateResult struct {
	RewrappedBlobs       int64 `json:"rewrapped_blobs" yaml:"rewrapped_blobs"`
	RewrappedCredentials int64 `json:"rewrapped_credentials" yaml:"rewrapped_credentials"`
	SkippedCurrent       int64 `json:"skipped_current" yaml:"skipped_current"`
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
		Short: "Re-wrap stored SSE-S3 DEKs and S3 credentials onto the server's current master key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}

			var res encryptionRotateResult
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, "/snowy/api/v1/encryption/rotate", nil, &res); err != nil {
				return err
			}
			return renderEncryptionRotateResult(cmd, cfg.Output, res)
		},
	}

	cFlags.bind(cmd.Flags())
	return cmd
}

func renderEncryptionRotateResult(cmd *cobra.Command, format OutputFormat, res encryptionRotateResult) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), os.LookupEnv, [][2]string{
		{"REWRAPPED_BLOBS", strconv.FormatInt(res.RewrappedBlobs, 10)},
		{"REWRAPPED_CREDENTIALS", strconv.FormatInt(res.RewrappedCredentials, 10)},
		{"SKIPPED_CURRENT", strconv.FormatInt(res.SkippedCurrent, 10)},
	})
}
