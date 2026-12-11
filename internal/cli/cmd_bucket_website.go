package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/storage"
)

const maxCLIWebsiteFileBytes = 64 * 1024

type apiBucketWebsite struct {
	Bucket                string                        `json:"bucket" yaml:"bucket"`
	IndexDocument         *storage.WebsiteIndexDocument `json:"index_document,omitempty" yaml:"index_document,omitempty"`
	ErrorDocument         *storage.WebsiteErrorDocument `json:"error_document,omitempty" yaml:"error_document,omitempty"`
	RedirectAllRequestsTo *storage.WebsiteRedirectAll   `json:"redirect_all_requests_to,omitempty" yaml:"redirect_all_requests_to,omitempty"`
	RoutingRules          []storage.WebsiteRoutingRule  `json:"routing_rules,omitempty" yaml:"routing_rules,omitempty"`
}

func newBucketWebsiteCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "website",
		Short: "Manage S3 Static Website Hosting configuration on a bucket",
		Long:  "Inspect, configure, or delete S3 Static Website Hosting settings on a bucket via the Control Plane.",
		Example: "  snowy bucket website set docs --index index.html --error 404.html\n" +
			"  snowy bucket website get docs\n" +
			"  snowy bucket website delete docs -y",
	}
	cmd.AddCommand(
		newBucketWebsiteGetCmd(),
		newBucketWebsiteSetCmd(),
		newBucketWebsiteDeleteCmd(),
	)
	return cmd
}

func newBucketWebsiteGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <bucket>",
		Short: "Show Static Website Hosting configuration for a bucket",
		Long:  "Show a bucket's static website hosting configuration.",
		Example: "  snowy bucket website get docs\n" +
			"  snowy bucket website get docs -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			var res apiBucketWebsite
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/website"
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &res); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), websiteQuietSummary(res))
				return err
			}
			return renderBucketWebsiteResult(cmd, cfg.Output, res)
		},
	}
}

func newBucketWebsiteSetCmd() *cobra.Command {
	var (
		indexSuffix         string
		errorKey            string
		redirectAllHost     string
		redirectAllProtocol string
		configFile          string
	)

	cmd := &cobra.Command{
		Use:   "set <bucket>",
		Short: "Configure Static Website Hosting on a bucket",
		Long: "Configure static website index/error documents, full-bucket redirects, or a JSON\n" +
			"website document (including routing rules).",
		Example: "  snowy bucket website set docs --index index.html --error 404.html\n" +
			"  snowy bucket website set legacy --redirect-all-host docs.example --redirect-all-protocol https\n" +
			"  snowy bucket website set docs -f website.json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			fs := cmd.Flags()
			hasFile := fs.Changed("file")
			hasIndex := fs.Changed("index")
			hasError := fs.Changed("error")
			hasRedirectHost := fs.Changed("redirect-all-host")
			hasRedirectProto := fs.Changed("redirect-all-protocol")

			payload, err := buildWebsiteSetPayload(cmd.InOrStdin(), hasFile, configFile, hasIndex, indexSuffix, hasError, errorKey, hasRedirectHost, redirectAllHost, hasRedirectProto, redirectAllProtocol)
			if err != nil {
				return err
			}

			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}

			var res apiBucketWebsite
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/website"
			if _, err := client.DoJSON(cmd.Context(), http.MethodPut, path, payload, &res); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				return nil
			}
			return renderBucketWebsiteResult(cmd, cfg.Output, res)
		},
	}

	cmd.Flags().StringVar(&indexSuffix, "index", "", "Index document suffix (e.g. index.html)")
	cmd.Flags().StringVar(&errorKey, "error", "", "Error document object key (e.g. 404.html)")
	cmd.Flags().StringVar(&redirectAllHost, "redirect-all-host", "", "Redirect all website requests to this hostname")
	cmd.Flags().StringVar(&redirectAllProtocol, "redirect-all-protocol", "", "Protocol for --redirect-all-host (http or https)")
	cmd.Flags().StringVarP(&configFile, "file", "f", "", "Path to a JSON website configuration file (or '-' for stdin)")
	_ = cmd.RegisterFlagCompletionFunc("index", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("error", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("redirect-all-host", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("redirect-all-protocol", completeRedirectProtocols)
	_ = cmd.MarkFlagFilename("file", "json")
	return cmd
}

func buildWebsiteSetPayload(
	in io.Reader,
	hasFile bool, filePath string,
	hasIndex bool, indexSuffix string,
	hasError bool, errorKey string,
	hasRedirectHost bool, redirectAllHost string,
	hasRedirectProto bool, redirectAllProtocol string,
) (storage.WebsiteConfig, error) {
	if hasFile {
		if hasIndex || hasError || hasRedirectHost || hasRedirectProto {
			return storage.WebsiteConfig{}, usageError("--file cannot be combined with --index, --error, --redirect-all-host, or --redirect-all-protocol")
		}
		var (
			raw []byte
			err error
		)
		if strings.TrimSpace(filePath) == "-" {
			raw, err = io.ReadAll(io.LimitReader(in, maxCLIWebsiteFileBytes+1))
		} else {
			clean := filepath.Clean(strings.TrimSpace(filePath))
			var f *os.File
			f, err = os.Open(clean) //nolint:gosec // G304: user-supplied CLI config file path
			if err == nil {
				raw, err = io.ReadAll(io.LimitReader(f, maxCLIWebsiteFileBytes+1))
				_ = f.Close()
			}
		}
		if err != nil {
			return storage.WebsiteConfig{}, fmt.Errorf("read website config file: %w", err)
		}
		if len(raw) > maxCLIWebsiteFileBytes {
			return storage.WebsiteConfig{}, usageError("website config file exceeds 64 KiB limit")
		}
		var cfg storage.WebsiteConfig
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return storage.WebsiteConfig{}, usageErrorf("parse website config JSON: %v", err)
		}
		if err := storage.ValidateWebsiteConfig(cfg); err != nil {
			return storage.WebsiteConfig{}, usageError(err.Error())
		}
		return cfg, nil
	}

	if hasRedirectProto && !hasRedirectHost {
		return storage.WebsiteConfig{}, usageError("--redirect-all-protocol requires --redirect-all-host")
	}
	if hasRedirectHost {
		if hasIndex || hasError {
			return storage.WebsiteConfig{}, usageError("--redirect-all-host cannot be combined with --index or --error")
		}
		cfg := storage.WebsiteConfig{
			RedirectAllRequestsTo: &storage.WebsiteRedirectAll{
				HostName: strings.TrimSpace(redirectAllHost),
				Protocol: strings.TrimSpace(redirectAllProtocol),
			},
		}
		if err := storage.ValidateWebsiteConfig(cfg); err != nil {
			return storage.WebsiteConfig{}, usageError(err.Error())
		}
		return cfg, nil
	}

	if hasIndex {
		cfg := storage.WebsiteConfig{
			IndexDocument: &storage.WebsiteIndexDocument{Suffix: strings.TrimSpace(indexSuffix)},
		}
		if hasError {
			cfg.ErrorDocument = &storage.WebsiteErrorDocument{Key: strings.TrimSpace(errorKey)}
		}
		if err := storage.ValidateWebsiteConfig(cfg); err != nil {
			return storage.WebsiteConfig{}, usageError(err.Error())
		}
		return cfg, nil
	}

	return storage.WebsiteConfig{}, usageError("specify --index, --redirect-all-host, or --file")
}

func newBucketWebsiteDeleteCmd() *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <bucket>",
		Aliases: []string{"rm"},
		Short:   "Remove Static Website Hosting configuration from a bucket",
		Long:    "Remove static website hosting configuration from a bucket.",
		Example: "  snowy bucket website delete docs -y\n" +
			"  snowy bucket website rm docs -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Delete static website configuration on bucket %q?", args[0])); err != nil {
				return err
			}

			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/website"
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
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted static website configuration for bucket %s.\n", sanitizeDisplayText(args[0]))
			return err
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func websiteQuietSummary(res apiBucketWebsite) string {
	if res.RedirectAllRequestsTo != nil && res.RedirectAllRequestsTo.HostName != "" {
		if res.RedirectAllRequestsTo.Protocol != "" {
			return res.RedirectAllRequestsTo.Protocol + "://" + res.RedirectAllRequestsTo.HostName
		}
		return res.RedirectAllRequestsTo.HostName
	}
	if res.IndexDocument != nil && res.IndexDocument.Suffix != "" {
		return res.IndexDocument.Suffix
	}
	return res.Bucket
}

func renderBucketWebsiteResult(cmd *cobra.Command, format OutputFormat, res apiBucketWebsite) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	if isQuiet(cmd) {
		return nil
	}
	pairs := [][2]string{
		{"BUCKET", sanitizeDisplayText(res.Bucket)},
	}
	if res.RedirectAllRequestsTo != nil {
		pairs = append(pairs, [2]string{"REDIRECT_ALL_HOST", sanitizeDisplayText(res.RedirectAllRequestsTo.HostName)})
		if res.RedirectAllRequestsTo.Protocol != "" {
			pairs = append(pairs, [2]string{"REDIRECT_ALL_PROTOCOL", sanitizeDisplayText(res.RedirectAllRequestsTo.Protocol)})
		}
	}
	if res.IndexDocument != nil {
		pairs = append(pairs, [2]string{"INDEX_DOCUMENT", sanitizeDisplayText(res.IndexDocument.Suffix)})
	}
	if res.ErrorDocument != nil {
		pairs = append(pairs, [2]string{"ERROR_DOCUMENT", sanitizeDisplayText(res.ErrorDocument.Key)})
	}
	if len(res.RoutingRules) > 0 {
		pairs = append(pairs, [2]string{"ROUTING_RULES", strconv.Itoa(len(res.RoutingRules))})
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), pairs)
}
