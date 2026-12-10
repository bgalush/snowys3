package bootstrap

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"net/url"
	"strconv"
	"strings"

	"go.laravel.com/config"

	snowycfg "github.com/bgalush/snowys3/internal/config"
)

const defaultOTELServiceName = "snowys3"

// ParseOTELEndpoint validates an opt-in OTLP HTTP tracing endpoint URL and normalizes
// base URLs (e.g. http://127.0.0.1:4318) by appending /v1/traces when absent.
func ParseOTELEndpoint(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("invalid otel-endpoint %q: must be an http:// or https:// URL with a host", raw)
	}
	if strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/v1/traces") {
		return trimmed, nil
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/v1/traces"
	return u.String(), nil
}

// ParseOTELSampleRatio validates an OTel trace sampling ratio in [0.0, 1.0].
func ParseOTELSampleRatio(raw string) (float64, error) {
	trimmed := strings.TrimSpace(raw)
	ratio, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || math.IsNaN(ratio) || math.IsInf(ratio, 0) || ratio < 0 || ratio > 1 {
		return 0, fmt.Errorf("invalid otel-sample-ratio %q: must be a number between 0 and 1", raw)
	}
	return ratio, nil
}

// ParseOTELHeaders parses comma-separated OpenTelemetry key=value header pairs
// (supporting percent-encoded values per the OTel OTLP specification).
func ParseOTELHeaders(raw string) (map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	headers := make(map[string]string)
	for pair := range strings.SplitSeq(trimmed, ",") {
		if strings.TrimSpace(pair) == "" {
			continue
		}
		key, valRaw, ok := strings.Cut(pair, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			return nil, errors.New("invalid otel-headers: must be comma-separated key=value pairs")
		}
		decoded, err := url.PathUnescape(strings.TrimSpace(valRaw))
		if err != nil {
			return nil, fmt.Errorf("invalid otel-headers value for %q: %w", key, err)
		}
		headers[key] = decoded
	}
	if len(headers) == 0 {
		return nil, nil
	}
	return headers, nil
}

// ConfigureTracing populates go.laravel.com's lcfg.Tracing strictly when opt-in OTel
// endpoint configuration is provided, keeping tracing disabled with zero env leakage otherwise.
func ConfigureTracing(lcfg *config.Config, cfg snowycfg.TelemetryConfig) error {
	if cfg.OTELSampleRatio != nil {
		r := *cfg.OTELSampleRatio
		if math.IsNaN(r) || math.IsInf(r, 0) || r < 0 || r > 1 {
			return fmt.Errorf("invalid otel-sample-ratio %v: must be between 0 and 1", r)
		}
	}

	endpoint, err := ParseOTELEndpoint(cfg.OTELEndpoint)
	if err != nil {
		return err
	}
	if endpoint == "" {
		lcfg.Tracing = config.Tracing{}
		return nil
	}

	serviceName := strings.TrimSpace(cfg.OTELServiceName)
	if serviceName == "" {
		serviceName = defaultOTELServiceName
	}

	sampler := "parentbased_always_on"
	ratio := 1.0
	if cfg.OTELSampleRatio != nil {
		sampler = "parentbased_traceidratio"
		ratio = *cfg.OTELSampleRatio
	}

	var headers map[string]string
	if len(cfg.OTELHeaders) > 0 {
		headers = maps.Clone(cfg.OTELHeaders)
	}

	lcfg.Tracing = config.Tracing{
		Endpoint:     endpoint,
		Headers:      headers,
		ServiceName:  serviceName,
		Sampler:      sampler,
		SamplerRatio: ratio,
	}
	return nil
}
