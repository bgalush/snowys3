package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const (
	DefaultHealthcheckProbe   = "readyz"
	DefaultHealthcheckTimeout = "5s"
)

// HealthcheckConfig holds the resolved inputs for `snowy healthcheck`.
type HealthcheckConfig struct {
	URL      string
	Probe    string
	Timeout  time.Duration
	CACert   string
	Insecure bool
}

type healthcheckFlagValues struct {
	url      string
	probe    string
	timeout  string
	caCert   string
	insecure bool
}

type healthcheckOutput struct {
	Status     string `json:"status" yaml:"status"`
	Probe      string `json:"probe" yaml:"probe"`
	URL        string `json:"url" yaml:"url"`
	StatusCode int    `json:"status_code" yaml:"status_code"`
}

func (f *healthcheckFlagValues) bind(fs *pflag.FlagSet) {
	fs.StringVar(&f.url, "url", "", "Target server base URL or full probe URL (defaults from SNOWY_SERVER_LISTEN and SNOWY_SERVER_TLS_CERT)")
	fs.StringVar(&f.probe, "probe", DefaultHealthcheckProbe, "Probe endpoint to query: readyz or healthz")
	fs.StringVar(&f.timeout, "timeout", DefaultHealthcheckTimeout, "HTTP probe timeout")
	fs.StringVar(&f.caCert, "ca-cert", "", "Path to custom CA certificate PEM file (SNOWY_CA_CERT)")
	fs.BoolVar(&f.insecure, "insecure", false, "Skip TLS certificate verification (SNOWY_INSECURE)")
}

// ResolveHealthcheckConfigFromFlags reads parsed flag values from fs and resolves
// `snowy healthcheck` configuration.
func ResolveHealthcheckConfigFromFlags(fs *pflag.FlagSet, lookup func(string) (string, bool)) (HealthcheckConfig, error) {
	str := func(name string) string {
		v, _ := fs.GetString(name)
		return v
	}
	insecure, _ := fs.GetBool("insecure")
	flags := healthcheckFlagValues{
		url:      str("url"),
		probe:    str("probe"),
		timeout:  str("timeout"),
		caCert:   str("ca-cert"),
		insecure: insecure,
	}
	return ResolveHealthcheckConfig(fs, &flags, lookup)
}

// ResolveHealthcheckConfig resolves and validates `snowy healthcheck` flags and environment defaults.
func ResolveHealthcheckConfig(fs *pflag.FlagSet, flags *healthcheckFlagValues, lookup envLookup) (HealthcheckConfig, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}

	probe := strings.ToLower(strings.TrimSpace(flags.probe))
	if probe == "" {
		probe = DefaultHealthcheckProbe
	}
	if probe != "readyz" && probe != "healthz" {
		return HealthcheckConfig{}, usageErrorf("invalid --probe %q: expected readyz or healthz", flags.probe)
	}

	rawTimeout := strings.TrimSpace(flags.timeout)
	if rawTimeout == "" {
		rawTimeout = DefaultHealthcheckTimeout
	}
	timeout, err := ParseDuration(rawTimeout)
	if err != nil || timeout <= 0 {
		return HealthcheckConfig{}, usageErrorf("invalid --timeout %q: must be a positive duration", flags.timeout)
	}

	caCert, _, err := resolveStringFlag(fs, lookup, "ca-cert", "SNOWY_CA_CERT", flags.caCert, "", false)
	if err != nil {
		return HealthcheckConfig{}, usageError(err.Error())
	}
	caCert = strings.TrimSpace(caCert)

	insecure, _, err := resolveBoolFlag(fs, lookup, "insecure", "SNOWY_INSECURE", flags.insecure, false)
	if err != nil {
		return HealthcheckConfig{}, usageError(err.Error())
	}

	targetURL, err := resolveHealthcheckURL(flags.url, probe, lookup)
	if err != nil {
		return HealthcheckConfig{}, err
	}

	return HealthcheckConfig{
		URL:      targetURL,
		Probe:    probe,
		Timeout:  timeout,
		CACert:   caCert,
		Insecure: insecure,
	}, nil
}

func resolveHealthcheckURL(rawURL, probe string, lookup envLookup) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed != "" {
		parsed, err := url.Parse(trimmed)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return "", usageErrorf("invalid --url %q: expected http:// or https:// URL", rawURL)
		}
		if parsed.Path == "" || parsed.Path == "/" {
			parsed.Path = "/snowy/" + probe
		}
		return parsed.String(), nil
	}

	listenAddr := DefaultListenAddr
	if v, ok := lookup("SNOWY_SERVER_LISTEN"); ok && strings.TrimSpace(v) != "" {
		listenAddr = strings.TrimSpace(v)
	}
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil || strings.TrimSpace(port) == "" {
		return "", usageErrorf("invalid SNOWY_SERVER_LISTEN %q: expected host:port", listenAddr)
	}
	normHost := strings.TrimSpace(host)
	switch normHost {
	case "", "0.0.0.0", "*":
		normHost = "127.0.0.1"
	case "::":
		normHost = "::1"
	}

	scheme := "http"
	if cert, ok := lookup("SNOWY_SERVER_TLS_CERT"); ok && strings.TrimSpace(cert) != "" {
		scheme = "https"
	}

	return fmt.Sprintf("%s://%s/snowy/%s", scheme, net.JoinHostPort(normHost, port), probe), nil
}

func newHealthcheckCmd() *cobra.Command {
	var flags healthcheckFlagValues

	cmd := &cobra.Command{
		Use:   "healthcheck",
		Short: "Probe a running server's readiness or liveness endpoint",
		Long: "Probe a running SnowyS3 server over HTTP(S) without touching local SQLite or\n" +
			"storage files. Intended for container HEALTHCHECK directives and load-balancer\n" +
			"probes. Exits 0 only on HTTP 200.",
		Example: "  # Zero-flag container probe (derives URL from SNOWY_SERVER_LISTEN / SNOWY_SERVER_TLS_CERT)\n" +
			"  snowy healthcheck\n\n" +
			"  # Probe /snowy/healthz over HTTPS with a custom CA and JSON output\n" +
			"  snowy healthcheck --url https://127.0.0.1:9443 --probe healthz --ca-cert ./ca.pem -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := resolveCmdOutputFormat(cmd)
			if err != nil {
				return err
			}
			cfg, err := ResolveHealthcheckConfig(cmd.Flags(), &flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			if err := runHealthcheck(cmd.Context(), cfg); err != nil {
				return err
			}
			out := healthcheckOutput{
				Status:     "ok",
				Probe:      cfg.Probe,
				URL:        cfg.URL,
				StatusCode: http.StatusOK,
			}
			if format != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), format, out)
			}
			if isQuiet(cmd) {
				return nil
			}
			return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
				{"STATUS", out.Status},
				{"PROBE", out.Probe},
				{"URL", out.URL},
				{"STATUS_CODE", strconv.Itoa(out.StatusCode)},
			})
		},
	}

	flags.bind(cmd.Flags())
	bindOutputAndQuietFlags(cmd, false)
	_ = cmd.RegisterFlagCompletionFunc("probe", completeHealthcheckProbes)
	_ = cmd.MarkFlagFilename("ca-cert", "pem", "crt", "cer")
	registerNoFileFlagCompletions(cmd, "url", "timeout")
	return cmd
}

func runHealthcheck(ctx context.Context, cfg HealthcheckConfig) error {
	tlsCfg, err := buildClientTLSConfig(cfg.CACert, cfg.Insecure)
	if err != nil {
		return err
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsCfg
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.URL, nil)
	if err != nil {
		return fmt.Errorf("build healthcheck request: %w", err)
	}

	resp, err := client.Do(req) //nolint:gosec // G704: operator-configured local/remote healthcheck target
	if err != nil {
		return fmt.Errorf("healthcheck %s: %w", cfg.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		detail := strings.TrimSpace(string(body))
		if detail != "" {
			return fmt.Errorf("healthcheck %s failed: HTTP %d (%s)", cfg.URL, resp.StatusCode, detail)
		}
		return fmt.Errorf("healthcheck %s failed: HTTP %d", cfg.URL, resp.StatusCode)
	}
	return nil
}
