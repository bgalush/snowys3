package cli

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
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
		Long:  "Inspect, set, or remove the four S3 Public Access Block flags on a bucket via the Control Plane.",
		Example: "  snowy bucket public-access-block get assets\n" +
			"  snowy bucket public-access-block set assets --all\n" +
			"  snowy bucket public-access-block delete assets -y",
	}
	cmd.AddCommand(
		newBucketPublicAccessBlockGetCmd(),
		newBucketPublicAccessBlockSetCmd(),
		newBucketPublicAccessBlockDeleteCmd(),
	)
	return cmd
}

func newBucketPublicAccessBlockGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <bucket>",
		Short: "Show Public Access Block configuration for a bucket",
		Long:  "Fetch a bucket's Public Access Block flags via GET /snowy/api/v1/buckets/{bucket}/public-access-block.",
		Example: "  snowy bucket public-access-block get assets\n" +
			"  snowy bucket public-access-block get assets -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			var res apiBucketPublicAccessBlock
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/public-access-block"
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &res); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				allEnabled := res.BlockPublicAcls && res.IgnorePublicAcls && res.BlockPublicPolicy && res.RestrictPublicBuckets
				_, err = fmt.Fprintln(cmd.OutOrStdout(), strconv.FormatBool(allEnabled))
				return err
			}
			return renderBucketPublicAccessBlockResult(cmd, cfg.Output, res)
		},
	}
}

func newBucketPublicAccessBlockSetCmd() *cobra.Command {
	var blockPublicAcls, ignorePublicAcls, blockPublicPolicy, restrictPublicBuckets, all bool

	cmd := &cobra.Command{
		Use:   "set <bucket>",
		Short: "Configure Public Access Block flags on a bucket",
		Long: "Set one or more Public Access Block flags (or --all) on a bucket via PUT /snowy/api/v1/buckets/{bucket}/public-access-block.\n" +
			"Partial flag updates without --all preserve existing flag values via read-modify-write.",
		Example: "  snowy bucket public-access-block set assets --all\n" +
			"  snowy bucket public-access-block set assets --block-public-policy=false --restrict-public-buckets=true",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			fs := cmd.Flags()
			if !fs.Changed("all") &&
				!fs.Changed("block-public-acls") &&
				!fs.Changed("ignore-public-acls") &&
				!fs.Changed("block-public-policy") &&
				!fs.Changed("restrict-public-buckets") {
				return usageError("at least one of --all, --block-public-acls, --ignore-public-acls, --block-public-policy, or --restrict-public-buckets must be specified")
			}

			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}

			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/public-access-block"
			payload, err := resolvePublicAccessBlockPayload(cmd, client, path, all, blockPublicAcls, ignorePublicAcls, blockPublicPolicy, restrictPublicBuckets)
			if err != nil {
				return err
			}

			var res apiBucketPublicAccessBlock
			if _, err := client.DoJSON(cmd.Context(), http.MethodPut, path, payload, &res); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				return nil
			}
			return renderBucketPublicAccessBlockResult(cmd, cfg.Output, res)
		},
	}

	cmd.Flags().BoolVar(&blockPublicAcls, "block-public-acls", false, "Reject public ACLs on bucket and object operations")
	cmd.Flags().BoolVar(&ignorePublicAcls, "ignore-public-acls", false, "Ignore any public ACLs on bucket and object operations")
	cmd.Flags().BoolVar(&blockPublicPolicy, "block-public-policy", false, "Reject bucket policies and anonymous access updates granting public access")
	cmd.Flags().BoolVar(&restrictPublicBuckets, "restrict-public-buckets", false, "Block all anonymous access even when the bucket has a public access policy")
	cmd.Flags().BoolVar(&all, "all", false, "Enable all four Public Access Block flags")
	return cmd
}

func newBucketPublicAccessBlockDeleteCmd() *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <bucket>",
		Aliases: []string{"rm"},
		Short:   "Remove Public Access Block configuration from a bucket",
		Long:    "Delete a bucket's Public Access Block configuration via DELETE /snowy/api/v1/buckets/{bucket}/public-access-block.",
		Example: "  snowy bucket public-access-block delete assets -y\n" +
			"  snowy bucket public-access-block rm assets -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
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
			if cfg.Quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted public access block configuration for bucket %s.\n", sanitizeDisplayText(args[0]))
			return err
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func resolvePublicAccessBlockPayload(
	cmd *cobra.Command,
	client *ControlPlaneClient,
	path string,
	all, blockPublicAcls, ignorePublicAcls, blockPublicPolicy, restrictPublicBuckets bool,
) (map[string]bool, error) {
	fs := cmd.Flags()
	allFourChanged := fs.Changed("block-public-acls") &&
		fs.Changed("ignore-public-acls") &&
		fs.Changed("block-public-policy") &&
		fs.Changed("restrict-public-buckets")

	payload := map[string]bool{
		"block_public_acls":       all,
		"ignore_public_acls":      all,
		"block_public_policy":     all,
		"restrict_public_buckets": all,
	}
	if !fs.Changed("all") && !allFourChanged {
		var cur apiBucketPublicAccessBlock
		if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &cur); err != nil {
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
				return nil, err
			}
		} else {
			payload["block_public_acls"] = cur.BlockPublicAcls
			payload["ignore_public_acls"] = cur.IgnorePublicAcls
			payload["block_public_policy"] = cur.BlockPublicPolicy
			payload["restrict_public_buckets"] = cur.RestrictPublicBuckets
		}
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
	return payload, nil
}

func renderBucketPublicAccessBlockResult(cmd *cobra.Command, format OutputFormat, res apiBucketPublicAccessBlock) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	if isQuiet(cmd) {
		return nil
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
		{"BUCKET", sanitizeDisplayText(res.Bucket)},
		{"BLOCK_PUBLIC_ACLS", strconv.FormatBool(res.BlockPublicAcls)},
		{"IGNORE_PUBLIC_ACLS", strconv.FormatBool(res.IgnorePublicAcls)},
		{"BLOCK_PUBLIC_POLICY", strconv.FormatBool(res.BlockPublicPolicy)},
		{"RESTRICT_PUBLIC_BUCKETS", strconv.FormatBool(res.RestrictPublicBuckets)},
	})
}
