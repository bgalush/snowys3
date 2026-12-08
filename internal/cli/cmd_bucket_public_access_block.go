package cli

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"

	"github.com/spf13/cobra"
)

type apiBucketPublicAccessBlock struct {
	Bucket                string `json:"bucket" yaml:"bucket"`
	BlockPublicAcls       bool   `json:"block_public_acls" yaml:"block_public_acls"`
	IgnorePublicAcls      bool   `json:"ignore_public_acls" yaml:"ignore_public_acls"`
	BlockPublicPolicy     bool   `json:"block_public_policy" yaml:"block_public_policy"`
	RestrictPublicBuckets bool   `json:"restrict_public_buckets" yaml:"restrict_public_buckets"`
}

func newBucketPublicAccessBlockCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "public-access-block",
		Short: "Manage S3 Public Access Block configuration on a bucket",
	}
	cmd.AddCommand(
		newBucketPublicAccessBlockGetCmd(),
		newBucketPublicAccessBlockSetCmd(),
		newBucketPublicAccessBlockDeleteCmd(),
	)
	return cmd
}

func newBucketPublicAccessBlockGetCmd() *cobra.Command {
	var cFlags clientFlagValues

	cmd := &cobra.Command{
		Use:   "get <bucket>",
		Short: "Show Public Access Block configuration for a bucket",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			var res apiBucketPublicAccessBlock
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/public-access-block"
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &res); err != nil {
				return err
			}
			return renderBucketPublicAccessBlockResult(cmd, cfg.Output, res)
		},
	}

	cFlags.bind(cmd.Flags())
	return cmd
}

func newBucketPublicAccessBlockSetCmd() *cobra.Command {
	var cFlags clientFlagValues
	var blockPublicAcls, ignorePublicAcls, blockPublicPolicy, restrictPublicBuckets, all bool

	cmd := &cobra.Command{
		Use:   "set <bucket>",
		Short: "Configure Public Access Block flags on a bucket",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			fs := cmd.Flags()
			if !fs.Changed("all") &&
				!fs.Changed("block-public-acls") &&
				!fs.Changed("ignore-public-acls") &&
				!fs.Changed("block-public-policy") &&
				!fs.Changed("restrict-public-buckets") {
				return errors.New("at least one of --all, --block-public-acls, --ignore-public-acls, --block-public-policy, or --restrict-public-buckets must be specified")
			}

			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}

			payload := map[string]bool{
				"block_public_acls":       all,
				"ignore_public_acls":      all,
				"block_public_policy":     all,
				"restrict_public_buckets": all,
			}
			if fs.Changed("block-public-acls") {
				payload["block_public_acls"] = blockPublicAcls
			}
			if fs.Changed("ignore-public-acls") {
				payload["ignore_public_acls"] = ignorePublicAcls
			}
			if fs.Changed("block-public-policy") {
				payload["block_public_policy"] = blockPublicPolicy
			}
			if fs.Changed("restrict-public-buckets") {
				payload["restrict_public_buckets"] = restrictPublicBuckets
			}

			var res apiBucketPublicAccessBlock
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/public-access-block"
			if _, err := client.DoJSON(cmd.Context(), http.MethodPut, path, payload, &res); err != nil {
				return err
			}
			return renderBucketPublicAccessBlockResult(cmd, cfg.Output, res)
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().BoolVar(&blockPublicAcls, "block-public-acls", false, "Reject public ACLs on bucket and object operations")
	cmd.Flags().BoolVar(&ignorePublicAcls, "ignore-public-acls", false, "Ignore any public ACLs on bucket and object operations")
	cmd.Flags().BoolVar(&blockPublicPolicy, "block-public-policy", false, "Reject bucket policies and anonymous access updates granting public access")
	cmd.Flags().BoolVar(&restrictPublicBuckets, "restrict-public-buckets", false, "Block all anonymous access even when the bucket has a public access policy")
	cmd.Flags().BoolVar(&all, "all", false, "Enable all four Public Access Block flags")
	return cmd
}

func newBucketPublicAccessBlockDeleteCmd() *cobra.Command {
	var cFlags clientFlagValues
	var yes bool

	cmd := &cobra.Command{
		Use:   "delete <bucket>",
		Short: "Remove Public Access Block configuration from a bucket",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Delete public access block configuration on bucket %q?", args[0])); err != nil {
				return err
			}

			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/public-access-block"
			if _, err := client.DoJSON(cmd.Context(), http.MethodDelete, path, nil, nil); err != nil {
				return err
			}

			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{
					"bucket":  args[0],
					"deleted": true,
				})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted public access block configuration for bucket %s.\n", sanitizeDisplayText(args[0]))
			return err
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func renderBucketPublicAccessBlockResult(cmd *cobra.Command, format OutputFormat, res apiBucketPublicAccessBlock) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), os.LookupEnv, [][2]string{
		{"BUCKET", sanitizeDisplayText(res.Bucket)},
		{"BLOCK_PUBLIC_ACLS", strconv.FormatBool(res.BlockPublicAcls)},
		{"IGNORE_PUBLIC_ACLS", strconv.FormatBool(res.IgnorePublicAcls)},
		{"BLOCK_PUBLIC_POLICY", strconv.FormatBool(res.BlockPublicPolicy)},
		{"RESTRICT_PUBLIC_BUCKETS", strconv.FormatBool(res.RestrictPublicBuckets)},
	})
}
