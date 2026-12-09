package webhook

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

var errDNSNoAddresses = errors.New("webhook: DNS lookup returned no addresses")

// sanitizedError wraps an underlying error for errors.Is/errors.As matching while
// exposing a strictly sanitized message free of target URLs, hosts, IPs, paths,
// query strings, or credentials.
type sanitizedError struct {
	msg string
	err error
}

func (e *sanitizedError) Error() string { return e.msg }
func (e *sanitizedError) Unwrap() error { return e.err }

const (
	// DefaultTimeout is the default per-delivery HTTP timeout for outbound webhooks.
	DefaultTimeout = 10 * time.Second
	// DefaultMaxResponseBodyBytes bounds response body draining to prevent memory/bandwidth abuse.
	DefaultMaxResponseBodyBytes int64 = 64 << 10 // 64 KiB
	// DefaultUserAgent identifies SnowyS3 outbound webhook deliveries.
	DefaultUserAgent = "SnowyS3-Webhook/1.0"
)

// Resolver abstracts DNS IP resolution for dial-time SSRF checking and deterministic tests.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// ClientConfig configures a hardened, SSRF-safe outbound webhook HTTP client.
type ClientConfig struct {
	AllowHTTP            bool
	AllowedCIDRs         []netip.Prefix
	Timeout              time.Duration
	MaxResponseBodyBytes int64
	Resolver             Resolver
	TLSConfig            *tls.Config
	UserAgent            string
	Dialer               *net.Dialer
}

// DeliveryError represents an HTTP non-2xx webhook delivery failure (including 3xx redirects).
type DeliveryError struct {
	StatusCode  int
	RetryAfter  string
	BodySnippet string
}

func (e *DeliveryError) Error() string {
	if e == nil {
		return "webhook: delivery failed"
	}
	return fmt.Sprintf("webhook: remote returned HTTP %d", e.StatusCode)
}

// Request describes a single outbound webhook POST delivery.
type Request struct {
	URL         string
	ContentType string
	Body        []byte
	Headers     http.Header
	Secret      []byte
	AuthToken   []byte
	DeliveryID  string
	Timestamp   time.Time
	CloudEvents *CloudEventsMeta
}

// Response describes a completed outbound webhook HTTP response.
type Response struct {
	StatusCode  int
	Duration    time.Duration
	BodySnippet string
	RetryAfter  string
}

// Client is a shared, concurrency-safe, SSRF-hardened outbound webhook HTTP client.
type Client struct {
	httpClient   *http.Client
	transport    *http.Transport
	policy       PolicyOptions
	timeout      time.Duration
	maxRespBytes int64
	resolver     Resolver
	dialer       *net.Dialer
	userAgent    string
}

// NewClient constructs a hardened outbound webhook Client enforcing fail-closed
// dial-time SSRF IP checks, disabled redirects, bounded response draining, and TLS 1.2+.
func NewClient(cfg ClientConfig) *Client {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxResp := cfg.MaxResponseBodyBytes
	if maxResp <= 0 {
		maxResp = DefaultMaxResponseBodyBytes
	}
	resolver := cfg.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	userAgent := strings.TrimSpace(cfg.UserAgent)
	if userAgent == "" {
		userAgent = DefaultUserAgent
	}

	var dialer *net.Dialer
	if cfg.Dialer != nil {
		dCopy := *cfg.Dialer
		dialer = &dCopy
	} else {
		dialer = &net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}
	}

	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	} else {
		tlsCfg = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}

	policy := PolicyOptions{
		AllowHTTP:    cfg.AllowHTTP,
		AllowedCIDRs: MergeAllowedCIDRs(cfg.AllowedCIDRs),
	}

	c := &Client{
		policy:       policy,
		timeout:      timeout,
		maxRespBytes: maxResp,
		resolver:     resolver,
		dialer:       dialer,
		userAgent:    userAgent,
	}

	c.transport = &http.Transport{
		Proxy:                 nil, // Never silently bypass SSRF policy via env proxies.
		DialContext:           c.dialContext,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   min(timeout, 10*time.Second),
		ResponseHeaderTimeout: timeout,
	}

	c.httpClient = &http.Client{
		Transport: c.transport,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return c
}

// Policy returns a copy of the client's URL/IP policy options.
func (c *Client) Policy() PolicyOptions {
	if c == nil {
		return PolicyOptions{}
	}
	return PolicyOptions{
		AllowHTTP:    c.policy.AllowHTTP,
		AllowedCIDRs: MergeAllowedCIDRs(c.policy.AllowedCIDRs),
	}
}

// Timeout returns the configured per-delivery timeout.
func (c *Client) Timeout() time.Duration {
	if c == nil {
		return DefaultTimeout
	}
	return c.timeout
}

// ValidateURL validates rawURL against this client's PolicyOptions.
func (c *Client) ValidateURL(rawURL string) (*url.URL, error) {
	if c == nil {
		return ValidateURL(rawURL, PolicyOptions{})
	}
	return ValidateURL(rawURL, c.policy)
}

// CloseIdleConnections releases idle keep-alive connections held by the underlying transport.
func (c *Client) CloseIdleConnections() {
	if c != nil && c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

// Post sends a single hardened outbound HTTP POST request, returning a *DeliveryError
// on any non-2xx HTTP response (including 3xx redirects).
func (c *Client) Post(ctx context.Context, req Request) (Response, error) {
	if c == nil {
		return Response{}, errors.New("webhook: nil client")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	parsedURL, err := c.ValidateURL(req.URL)
	if err != nil {
		return Response{}, sanitizeTransportError(err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, parsedURL.String(), bytes.NewReader(req.Body))
	if err != nil {
		return Response{}, sanitizeTransportError(err)
	}
	httpReq.ContentLength = int64(len(req.Body))

	for k, vals := range req.Headers {
		for _, v := range vals {
			httpReq.Header.Add(k, v)
		}
	}
	if req.ContentType != "" {
		httpReq.Header.Set("Content-Type", req.ContentType)
	}
	if httpReq.Header.Get("User-Agent") == "" {
		httpReq.Header.Set("User-Agent", c.userAgent)
	}

	ts := req.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	deliveryID := req.DeliveryID
	if deliveryID == "" {
		deliveryID = GenerateDeliveryID()
	}

	if len(req.Secret) > 0 {
		if err := SignHeaders(httpReq.Header, deliveryID, ts, req.Secret, req.Body); err != nil {
			return Response{}, err
		}
	}
	if len(req.AuthToken) > 0 {
		SetBearerAuthBytes(httpReq.Header, req.AuthToken)
		defer httpReq.Header.Del("Authorization")
	}
	if req.CloudEvents != nil {
		ce := *req.CloudEvents
		if ce.ID == "" {
			ce.ID = deliveryID
		}
		if ce.Time.IsZero() {
			ce.Time = ts
		}
		SetCloudEventsHeaders(httpReq.Header, ce)
	}

	start := time.Now()
	resp, err := c.httpClient.Do(httpReq) //nolint:gosec // G704: URL and dial-time resolved IPs are validated by SSRF-hardened transport
	duration := time.Since(start)
	if err != nil {
		return Response{Duration: duration}, sanitizeTransportError(err)
	}
	defer func() { _ = resp.Body.Close() }()

	// Drain up to maxRespBytes to allow connection reuse while bounding memory/bandwidth.
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, c.maxRespBytes))
	snippet := truncateSnippet(bodyBytes, 512)
	retryAfter := strings.TrimSpace(resp.Header.Get("Retry-After"))

	out := Response{
		StatusCode:  resp.StatusCode,
		Duration:    duration,
		BodySnippet: snippet,
		RetryAfter:  retryAfter,
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return out, &DeliveryError{
			StatusCode:  resp.StatusCode,
			RetryAfter:  retryAfter,
			BodySnippet: snippet,
		}
	}
	return out, nil
}

// dialContext resolves DNS immediately before dialing, validates EVERY resolved IP
// against the SSRF policy (after Unmap), and dials the validated literal IP directly
// to eliminate TOCTOU DNS rebinding while preserving TLS ServerName SNI.
func (c *Client) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("webhook: invalid dial address: %w", err)
	}

	var candidates []netip.Addr
	if literalIP, parseErr := netip.ParseAddr(host); parseErr == nil {
		if err := CheckIP(literalIP, c.policy.AllowedCIDRs); err != nil {
			return nil, err
		}
		candidates = []netip.Addr{literalIP.Unmap()}
	} else {
		ips, lookupErr := c.resolver.LookupNetIP(ctx, "ip", host)
		if lookupErr != nil {
			return nil, fmt.Errorf("webhook: DNS lookup failed: %w", lookupErr)
		}
		if len(ips) == 0 {
			return nil, errDNSNoAddresses
		}
		// Fail closed if ANY resolved record points to a blocked IP range.
		candidates = make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			if err := CheckIP(ip, c.policy.AllowedCIDRs); err != nil {
				return nil, fmt.Errorf("webhook: resolved to blocked address: %w", err)
			}
			candidates = append(candidates, ip.Unmap())
		}
	}

	var lastErr error
	for _, ip := range candidates {
		target := net.JoinHostPort(ip.String(), port)
		conn, dialErr := c.dialer.DialContext(ctx, network, target)
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

// sanitizeTransportError removes destination URLs, hosts, IPs, paths, query strings,
// and credentials from outbound webhook transport/policy errors so failure logs and
// delivery status endpoints never disclose target endpoints.
func sanitizeTransportError(err error) error {
	if err == nil {
		return nil
	}
	// Preserve top-level URL/policy sentinels (e.g. ValidateURL wraps *url.Error
	// alongside ErrInvalidURL) before unwrapping *url.Error for transport errors.
	switch {
	case errors.Is(err, ErrBlockedIP):
		return &sanitizedError{
			msg: "webhook request failed: destination IP is blocked by SSRF policy",
			err: ErrBlockedIP,
		}
	case errors.Is(err, ErrHTTPNotAllowed):
		return &sanitizedError{
			msg: "webhook request failed: http:// URLs require --webhook-allow-http (or --dev)",
			err: ErrHTTPNotAllowed,
		}
	case errors.Is(err, ErrInvalidURL):
		return &sanitizedError{
			msg: "webhook request failed: invalid destination URL",
			err: ErrInvalidURL,
		}
	}
	inner := err
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr != nil && urlErr.Err != nil {
		inner = urlErr.Err
	}
	return &sanitizedError{
		msg: "webhook request failed: " + classifyTransportError(inner),
		err: inner,
	}
}

func classifyTransportError(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "request timeout"
	case errors.Is(err, context.Canceled):
		return "request canceled"
	case errors.Is(err, errDNSNoAddresses):
		return "DNS lookup returned no addresses"
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr != nil {
		if dnsErr.IsTimeout {
			return "DNS lookup timeout"
		}
		if dnsErr.IsNotFound {
			return "DNS lookup failed: host not found"
		}
		return "DNS lookup failed"
	}

	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return "TLS certificate hostname mismatch"
	}
	var unkAuthErr x509.UnknownAuthorityError
	if errors.As(err, &unkAuthErr) {
		return "TLS certificate signed by unknown authority"
	}
	var certInvalidErr x509.CertificateInvalidError
	if errors.As(err, &certInvalidErr) {
		return "TLS certificate invalid"
	}
	var tlsRecErr tls.RecordHeaderError
	if errors.As(err, &tlsRecErr) {
		return "TLS handshake failed"
	}
	var tlsAlertErr tls.AlertError
	if errors.As(err, &tlsAlertErr) {
		return "TLS handshake failed: " + tlsAlertErr.Error()
	}

	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr != nil {
		switch {
		case errors.Is(opErr, syscall.ECONNREFUSED):
			return "connection refused"
		case errors.Is(opErr, syscall.ECONNRESET):
			return "connection reset by peer"
		case errors.Is(opErr, syscall.EHOSTUNREACH):
			return "no route to host"
		case errors.Is(opErr, syscall.ENETUNREACH):
			return "network is unreachable"
		case errors.Is(opErr, syscall.EPIPE):
			return "broken pipe"
		case errors.Is(opErr, io.EOF), errors.Is(opErr, io.ErrUnexpectedEOF):
			return "connection closed unexpectedly"
		}
		if opErr.Timeout() {
			return "request timeout"
		}
		if opErr.Op != "" {
			return opErr.Op + " error"
		}
		return "network error"
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "request timeout"
	}

	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "connection closed unexpectedly"
	}

	return "transport error"
}

func truncateSnippet(b []byte, maxLen int) string {
	trimmed := strings.TrimSpace(string(b))
	if len(trimmed) <= maxLen {
		return trimmed
	}
	return trimmed[:maxLen]
}
