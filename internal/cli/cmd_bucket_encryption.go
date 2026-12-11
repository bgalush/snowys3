package cli

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/storage"
)

type apiBucketEncryption struct {
	Bucket       string               `json:"bucket" yaml:"bucket"`
	SSEAlgorithm storage.SSEAlgorithm `json:"sse_algorithm" yaml:"sse_algorithm"`
}

func newBucketEncryptionCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "encryption",
		Short: "Manage default S3 server-side encryption on a bucket",
		Long:  "Inspect, enable, or disable default AES256 (SSE-S3) server-side encryption on a bucket via the Control Plane.",
		Example: "  snowy bucket encryption enable vault\n" +
			"  snowy bucket encryption get vault\n" +
			"  snowy bucket encryption disable vault -y",
	}
	cmd.AddCommand(
		newBucketEncryptionGetCmd(),
		newBucketEncryptionEnableCmd(),
		newBucketEncryptionDisableCmd(),
	)
	return cmd
}

func newBucketEncryptionGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <bucket>",
		Short: "Show default server-side encryption for a bucket",
		Long:  "Show a bucket's default server-side encryption algorithm configured on the Control Plane.",
		Example: "  snowy bucket encryption get vault\n" +
			"  snowy bucket encryption get vault -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			var res apiBucketEncryption
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/encryption"
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &res); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(res.SSEAlgorithm))
				return err
			}
			return renderBucketEncryptionResult(cmd, cfg.Output, res)
		},
	}
}

func newBucketEncryptionEnableCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "enable <bucket>",
		Short: "Enable default AES256 (SSE-S3) encryption on a bucket",
		Long:  "Configure default AES256 (SSE-S3) server-side encryption for new object uploads on a bucket.",
		Example: "  snowy bucket encryption enable vault\n" +
			"  snowy bucket encryption enable vault -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			payload := map[string]storage.SSEAlgorithm{"sse_algorithm": storage.SSEAlgorithmAES256}
			var res apiBucketEncryption
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/encryption"
			if _, err := client.DoJSON(cmd.Context(), http.MethodPut, path, payload, &res); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				return nil
			}
			return renderBucketEncryptionResult(cmd, cfg.Output, res)
		},
	}
}

func newBucketEncryptionDisableCmd() *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "disable <bucket>",
		Aliases: []string{"delete", "rm"},
		Short:   "Disable default server-side encryption on a bucket",
		Long:    "Remove default SSE-S3 server-side encryption from a bucket. Existing encrypted objects remain readable.",
		Example: "  snowy bucket encryption disable vault -y\n" +
			"  snowy bucket encryption delete vault -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Disable default encryption configuration on bucket %q?", args[0])); err != nil {
				return err
			}

			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/encryption"
			if _, err := client.DoJSON(cmd.Context(), http.MethodDelete, path, nil, nil); err != nil {
				return err
			}

			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{
					"deleted":  true,
					"disabled": true,
					"bucket":   args[0],
				})
			}
			if cfg.Quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Disabled encryption configuration for bucket %s.\n", sanitizeDisplayText(args[0]))
			return err
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm removal without interactive prompt")
	return cmd
}

func renderBucketEncryptionResult(cmd *cobra.Command, format OutputFormat, res apiBucketEncryption) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	if isQuiet(cmd) {
		return nil
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
		{"BUCKET", sanitizeDisplayText(res.Bucket)},
		{"SSE_ALGORITHM", sanitizeDisplayText(string(res.SSEAlgorithm))},
	})
}
