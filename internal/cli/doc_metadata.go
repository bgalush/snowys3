package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/pflag"
)

// ServeFlagDoc describes a single `snowy serve` configuration option for documentation generation.
type ServeFlagDoc struct {
	Flag        string
	FileFlag    string
	EnvVar      string
	FileEnvVar  string
	Default     string
	Description string
}

// ServeFlagGroup groups related `snowy serve` configuration options under a plain-English heading.
type ServeFlagGroup struct {
	Title string
	Flags []ServeFlagDoc
}

type serveDocGroupSpec struct {
	title string
	flags []string
}

var serveDocGroupSpecs = []serveDocGroupSpec{
	{
		title: "Core and storage layout",
		flags: []string{
			"listen",
			"dev",
			"data-dir",
			"db-dir",
			"cas-dir",
			"buckets-dir",
			"backup-dir",
			"vectors-dir",
			"default-bucket-type",
			"worker-concurrency",
			"watch",
		},
	},
	{
		title: "Security and bootstrap",
		flags: []string{
			"master-key",
			"previous-master-keys",
			"bootstrap-admin-username",
			"bootstrap-admin-password",
			"allow-member-bucket-create",
			"default-block-public-access",
		},
	},
	{
		title: "Quotas and limits",
		flags: []string{
			"memory-max-bytes",
			"disk-max-bytes",
			"disk-min-free-bytes",
			"default-bucket-max-bytes",
			"default-bucket-max-objects",
			"multipart-ttl",
		},
	},
	{
		title: "Maintenance and backups",
		flags: []string{
			"lifecycle-interval",
			"scrubber-interval",
			"scrubber-budget",
			"backup-interval",
			"backup-retention",
		},
	},
	{
		title: "Logging and audit",
		flags: []string{
			"log-level",
			"log-format",
			"access-log",
			"otel-endpoint",
			"otel-service-name",
			"otel-sample-ratio",
			"otel-headers",
			"audit-level",
			"audit-mode",
			"audit-log-path",
			"audit-stdout",
			"audit-log-max-size",
			"audit-log-max-backups",
			"audit-log-max-age",
			"audit-log-compress",
			"audit-redact-pii",
			"audit-webhook-url",
			"audit-webhook-secret",
			"audit-webhook-token",
			"audit-webhook-batch-size",
			"audit-webhook-flush-interval",
		},
	},
	{
		title: "Networking and TLS",
		flags: []string{
			"s3-domain",
			"website-domain",
			"website-custom-domains",
			"website-compression",
			"website-compression-min-bytes",
			"public-url",
			"allowed-hosts",
			"trusted-proxies",
			"metrics-public",
			"tls-cert",
			"tls-key",
			"hsts-max-age",
			"shutdown-timeout",
			"shutdown-backup-timeout",
		},
	},
	{
		title: "Webhooks and notifications",
		flags: []string{
			"webhook-allowed-cidrs",
			"webhook-allow-http",
			"webhook-timeout",
			"webhook-queue-size",
			"webhook-concurrency",
		},
	},
}

// serveFlagDefaultOverrides documents dynamic defaults that depend on --data-dir,
// --dev, or runtime fallbacks rather than static pflag.Flag.DefValue strings.
var serveFlagDefaultOverrides = map[string]string{
	"db-dir":                "`<data-dir>/db`",
	"cas-dir":               "`<data-dir>/cas`",
	"buckets-dir":           "`<data-dir>/buckets`",
	"backup-dir":            "`<data-dir>/backups`",
	"vectors-dir":           "`<data-dir>/vectors`",
	"default-bucket-type":   "`cas` (`memory` in `--dev`)",
	"log-format":            "`json` (`text` in `--dev`)",
	"otel-service-name":     "`snowys3`",
	"otel-sample-ratio":     "`1.0`",
	"audit-level":           "`mutations` (`off` in `--dev`)",
	"webhook-allowed-cidrs": "*(unset; loopback in `--dev`)*",
	"webhook-allow-http":    "`false` (`true` in `--dev`)",
}

// ServeFlagGroups introspects `snowy serve` flags, defaults, SNOWY_SERVER_*
// environment variable bindings, and descriptions in logical documentation groups.
func ServeFlagGroups() ([]ServeFlagGroup, error) {
	fs := newServeCmd().Flags()
	for name := range serveFlagDefaultOverrides {
		if fs.Lookup(name) == nil {
			return nil, fmt.Errorf("cli: serve flag %q listed in serveFlagDefaultOverrides is not registered", name)
		}
	}

	groups := make([]ServeFlagGroup, 0, len(serveDocGroupSpecs))
	for _, spec := range serveDocGroupSpecs {
		docs := make([]ServeFlagDoc, 0, len(spec.flags))
		for _, name := range spec.flags {
			f := fs.Lookup(name)
			if f == nil {
				return nil, fmt.Errorf("cli: serve flag %q listed in serveDocGroupSpecs is not registered", name)
			}
			docs = append(docs, buildServeFlagDoc(fs, f))
		}
		groups = append(groups, ServeFlagGroup{
			Title: spec.title,
			Flags: docs,
		})
	}
	return groups, nil
}

func buildServeFlagDoc(fs *pflag.FlagSet, f *pflag.Flag) ServeFlagDoc {
	envVar := "SNOWY_SERVER_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
	doc := ServeFlagDoc{
		Flag:        f.Name,
		EnvVar:      envVar,
		Default:     formatServeFlagDefault(f),
		Description: cleanServeFlagUsage(f.Usage, envVar),
	}
	fileName := f.Name + "-file"
	if fs.Lookup(fileName) != nil {
		doc.FileFlag = fileName
		doc.FileEnvVar = envVar + "_FILE"
	}
	return doc
}

func formatServeFlagDefault(f *pflag.Flag) string {
	if override, ok := serveFlagDefaultOverrides[f.Name]; ok {
		return override
	}
	if f.DefValue == "" {
		return "*(unset)*"
	}
	return "`" + f.DefValue + "`"
}

func cleanServeFlagUsage(usage, envVar string) string {
	cleaned := strings.TrimSpace(usage)
	cleaned = strings.TrimSuffix(cleaned, " ("+envVar+")")
	return strings.TrimSpace(cleaned)
}
