package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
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

func (f *healthcheckFlagValues) bind(fs *pflag.FlagSet) {
	fs.StringVar(&f.url, "url", "", "Target server base URL or full probe URL (defaults from SNOWY_SERVER_LISTEN and SNOWY_SERVER_TLS_CERT)")
	fs.StringVar(&f.probe, "probe", DefaultHealthcheckProbe, "Probe endpoint to query: readyz or healthz")
	fs.StringVar(&f.timeout, "timeout", DefaultHealthcheckTimeout, "HTTP probe timeout")
	fs.StringVar(&f.caCert, "ca-cert", "", "Path to PEM CA certificate bundle (SNOWY_CA_CERT)")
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
		return HealthcheckConfig{}, fmt.Errorf("invalid --probe %q: expected readyz or healthz", flags.probe)
	}

	rawTimeout := strings.TrimSpace(flags.timeout)
	if rawTimeout == "" {
		rawTimeout = DefaultHealthcheckTimeout
	}
	timeout, err := ParseDuration(rawTimeout)
	if err != nil || timeout <= 0 {
		return HealthcheckConfig{}, fmt.Errorf("invalid --timeout %q: must be a positive duration", flags.timeout)
	}

	caCert, _, err := resolveStringFlag(fs, lookup, "ca-cert", "SNOWY_CA_CERT", flags.caCert, "", false)
	if err != nil {
		return HealthcheckConfig{}, err
	}
	caCert = strings.TrimSpace(caCert)

	insecure, _, err := resolveBoolFlag(fs, lookup, "insecure", "SNOWY_INSECURE", flags.insecure, false)
	if err != nil {
		return HealthcheckConfig{}, err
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
			return "", fmt.Errorf("invalid --url %q: expected http:// or https:// URL", rawURL)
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
		return "", fmt.Errorf("invalid SNOWY_SERVER_LISTEN %q: expected host:port", listenAddr)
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
		Short: "Probe a running SnowyS3 server readiness or liveness endpoint",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := ResolveHealthcheckConfig(cmd.Flags(), &flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			return runHealthcheck(cmd.Context(), cfg)
		},
	}

	flags.bind(cmd.Flags())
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
