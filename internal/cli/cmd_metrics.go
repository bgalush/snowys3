package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"
)

type apiMetricsOutput struct {
	ContentType string `json:"content_type" yaml:"content_type"`
	Metrics     string `json:"metrics" yaml:"metrics"`
}

func newMetricsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "metrics",
		Short: "Fetch Prometheus metrics from the SnowyS3 server",
		Long: "Fetch Prometheus exposition metrics from a SnowyS3 server.\n\n" +
			"Attaches a Control-Plane Bearer token when available via --token, SNOWY_TOKEN,\n" +
			"or profiles.yaml, and also works without a token when the server exposes public\n" +
			"metrics. Pass -q to emit only metric sample lines without comments.",
		Example: "  snowy metrics\n" +
			"  snowy metrics --addr http://127.0.0.1:9000\n" +
			"  snowy metrics -q\n" +
			"  snowy metrics -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := resolveClientConfigFromCmd(cmd, false)
			if err != nil {
				return err
			}
			client, err := NewControlPlaneClient(cfg)
			if err != nil {
				return err
			}

			raw, contentType, _, err := client.DoRaw(
				cmd.Context(),
				http.MethodGet,
				"/snowy/metrics",
				"text/plain; version=0.0.4; charset=utf-8, */*",
			)
			if err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, apiMetricsOutput{
					ContentType: contentType,
					Metrics:     string(raw),
				})
			}
			if cfg.Quiet {
				return writeQuietPrometheusSamples(cmd, string(raw))
			}
			_, err = cmd.OutOrStdout().Write(raw)
			return err
		},
	}

	bindClientFlags(cmd, false)
	return cmd
}

func writeQuietPrometheusSamples(cmd *cobra.Command, raw string) error {
	out := cmd.OutOrStdout()
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if _, err := fmt.Fprintln(out, trimmed); err != nil {
			return err
		}
	}
	return nil
}

func newOpenAPICmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "openapi",
		Short: "Fetch the Control-Plane OpenAPI specification",
		Long: "Fetch the SnowyS3 Control-Plane OpenAPI specification document from the server.\n\n" +
			"Outputs formatted JSON by default (and under -o json), compact JSON under -q,\n" +
			"or YAML under -o yaml.",
		Example: "  snowy openapi\n" +
			"  snowy openapi -o yaml\n" +
			"  snowy openapi --addr http://127.0.0.1:9000 -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := resolveClientConfigFromCmd(cmd, false)
			if err != nil {
				return err
			}
			client, err := NewControlPlaneClient(cfg)
			if err != nil {
				return err
			}

			raw, _, _, err := client.DoRaw(cmd.Context(), http.MethodGet, "/snowy/api/v1/openapi.json", "application/json")
			if err != nil {
				return err
			}
			return renderOpenAPIDocument(cmd, cfg.Output, cfg.Quiet, raw)
		},
	}

	bindClientFlags(cmd, false)
	return cmd
}

func renderOpenAPIDocument(cmd *cobra.Command, format OutputFormat, quiet bool, raw []byte) error {
	if format == OutputYAML {
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("decode openapi response: %w", err)
		}
		return WriteStructured(cmd.OutOrStdout(), OutputYAML, doc)
	}

	var buf bytes.Buffer
	if format == OutputTable && quiet {
		if err := json.Compact(&buf, raw); err != nil {
			return fmt.Errorf("decode openapi response: %w", err)
		}
	} else {
		if err := json.Indent(&buf, raw, "", "  "); err != nil {
			return fmt.Errorf("decode openapi response: %w", err)
		}
	}
	buf.WriteByte('\n')
	_, err := cmd.OutOrStdout().Write(buf.Bytes())
	return err
}
