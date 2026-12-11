package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// APIError represents an HTTP error response from the SnowyS3 Control-Plane API.
type APIError struct {
	StatusCode int
	Message    string
	Errors     map[string][]string
	RunID      string
	RawBody    []byte
}

func (e *APIError) baseMessage() string {
	msg := strings.TrimSpace(e.Message)
	if msg == "" {
		msg = http.StatusText(e.StatusCode)
	}
	return msg
}

func isRedundantSingleFieldError(msg string, fieldErrors map[string][]string) bool {
	if len(fieldErrors) != 1 {
		return false
	}
	for _, vals := range fieldErrors {
		return len(vals) == 1 && strings.TrimSpace(vals[0]) == msg
	}
	return false
}

func (e *APIError) Error() string {
	msg := e.baseMessage()
	var parts []string
	if len(e.Errors) > 0 && !isRedundantSingleFieldError(msg, e.Errors) {
		keys := make([]string, 0, len(e.Errors))
		for k := range e.Errors {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if len(e.Errors[k]) > 0 {
				parts = append(parts, fmt.Sprintf("%s: %s", k, strings.Join(e.Errors[k], ", ")))
			}
		}
	}
	if e.RunID != "" {
		parts = append(parts, fmt.Sprintf("active run_id: %s", e.RunID))
	}
	if len(parts) > 0 {
		return fmt.Sprintf("%s (%s)", msg, strings.Join(parts, "; "))
	}
	return msg
}

const (
	defaultControlPlaneTimeout = 30 * time.Second
	longControlPlaneTimeout    = 10 * time.Minute
	maxControlPlanePageLimit   = 1000
	maxRawResponseBytes        = 32 << 20

	errServerAddrRequired = "server address is required: pass --addr, set SNOWY_ADDR, or run 'snowy login'"
	errAuthTokenRequired  = "authentication token is required: pass --token, set SNOWY_TOKEN, or run 'snowy login'" //nolint:gosec // G101: user help text naming env var, not a credential
)

// ControlPlaneClient is a JSON/streaming HTTP client for /snowy/api/v1/*.
type ControlPlaneClient struct {
	baseURL        string
	profileName    string
	token          string
	httpClient     *http.Client
	longHTTPClient *http.Client
	downloadClient *http.Client
}

// NewControlPlaneClient builds a Control-Plane HTTP client with TLS 1.2+, optional custom CA, and optional insecure mode.
func NewControlPlaneClient(cfg ClientConfig) (*ControlPlaneClient, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.Addr), "/")
	if base == "" {
		return nil, usageError(errServerAddrRequired)
	}
	parsed, err := url.Parse(base)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, usageErrorf("invalid server address %q: expected http:// or https:// URL", base)
	}

	tlsCfg, err := buildClientTLSConfig(cfg.CACert, cfg.Insecure)
	if err != nil {
		return nil, err
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsCfg

	return &ControlPlaneClient{
		baseURL:        base,
		profileName:    strings.TrimSpace(cfg.ProfileName),
		token:          strings.TrimSpace(cfg.Token),
		httpClient:     &http.Client{Transport: transport, Timeout: defaultControlPlaneTimeout},
		longHTTPClient: &http.Client{Transport: transport, Timeout: longControlPlaneTimeout},
		downloadClient: &http.Client{Transport: transport},
	}, nil
}

func buildClientTLSConfig(caCertPath string, insecure bool) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if insecure {
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // G402: operator explicitly requested --insecure
	}
	if strings.TrimSpace(caCertPath) != "" {
		pemData, err := os.ReadFile(filepath.Clean(caCertPath)) //nolint:gosec // G304: operator-configured --ca-cert path
		if err != nil {
			return nil, fmt.Errorf("read --ca-cert %s: %w", caCertPath, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("parse --ca-cert %s: no valid PEM certificates found", caCertPath)
		}
		tlsCfg.RootCAs = pool
	}
	return tlsCfg, nil
}

func requireAuthToken(cfg ClientConfig) error {
	if strings.TrimSpace(cfg.Token) == "" {
		return authError(errAuthTokenRequired)
	}
	return nil
}

// DoJSON sends a JSON request to path (relative to baseURL) with the default metadata RPC timeout
// and decodes a JSON response into respOut.
func (c *ControlPlaneClient) DoJSON(ctx context.Context, method, path string, reqBody any, respOut any) (int, error) {
	return c.doJSON(ctx, c.httpClient, method, path, reqBody, respOut)
}

// DoJSONLong sends a JSON request to path with an extended timeout suitable for long synchronous
// Control-Plane operations such as online backups and encryption key rotation.
func (c *ControlPlaneClient) DoJSONLong(ctx context.Context, method, path string, reqBody any, respOut any) (int, error) {
	cli := c.longHTTPClient
	if cli == nil {
		cli = c.httpClient
	}
	return c.doJSON(ctx, cli, method, path, reqBody, respOut)
}

func (c *ControlPlaneClient) doJSON(ctx context.Context, cli *http.Client, method, path string, reqBody any, respOut any) (int, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return 0, fmt.Errorf("encode request: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return 0, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := cli.Do(req) //nolint:gosec // G704: operator-configured SnowyS3 server address
	if err != nil {
		return 0, fmt.Errorf("request %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 400 {
		return resp.StatusCode, c.decodeAPIError(resp, path)
	}
	if respOut == nil || resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, nil
	}
	if err := json.NewDecoder(resp.Body).Decode(respOut); err != nil {
		return resp.StatusCode, fmt.Errorf("decode response: %w", err)
	}
	return resp.StatusCode, nil
}

type apiPage[T any] struct {
	Items      []T    `json:"items" yaml:"items"`
	NextCursor string `json:"next_cursor,omitempty" yaml:"next_cursor,omitempty"`
}

// DoRaw sends an HTTP request to path with optional Accept header and Bearer auth,
// returning the raw response body, Content-Type header, and status code.
func (c *ControlPlaneClient) DoRaw(ctx context.Context, method, path, accept string) ([]byte, string, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, nil)
	if err != nil {
		return nil, "", 0, fmt.Errorf("build request: %w", err)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.httpClient.Do(req) //nolint:gosec // G704: operator-configured SnowyS3 server address
	if err != nil {
		return nil, "", 0, fmt.Errorf("request %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 400 {
		return nil, "", resp.StatusCode, c.decodeAPIError(resp, path)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRawResponseBytes+1))
	if err != nil {
		return nil, "", resp.StatusCode, fmt.Errorf("read response: %w", err)
	}
	if len(body) > maxRawResponseBytes {
		return nil, "", resp.StatusCode, fmt.Errorf("response body exceeds %s limit", FormatIECBytes(maxRawResponseBytes))
	}
	return body, resp.Header.Get("Content-Type"), resp.StatusCode, nil
}

type paginationFlags struct {
	limit  int
	cursor string
}

func (p *paginationFlags) bind(cmd *cobra.Command, itemPlural string) {
	cmd.Flags().IntVar(&p.limit, "limit", 0, fmt.Sprintf("Maximum number of %s to return in a single page (1..%d)", itemPlural, maxControlPlanePageLimit))
	cmd.Flags().StringVar(&p.cursor, "cursor", "", "Pagination cursor from a previous page")
	_ = cmd.RegisterFlagCompletionFunc("limit", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("cursor", cobra.NoFileCompletions)
}

func (p *paginationFlags) resolve(cmd *cobra.Command) (singlePage, hasLimit bool, err error) {
	hasLimit = cmd.Flags().Changed("limit")
	hasCursor := cmd.Flags().Changed("cursor")
	if hasLimit && (p.limit < 1 || p.limit > maxControlPlanePageLimit) {
		return false, false, usageErrorf("--limit must be between 1 and %d", maxControlPlanePageLimit)
	}
	return hasLimit || hasCursor, hasLimit, nil
}

func listControlPlanePage[T any](ctx context.Context, client *ControlPlaneClient, rawPath string, hasLimit bool, limit int, cursor string) (apiPage[T], error) {
	u, err := url.Parse(rawPath)
	if err != nil {
		return apiPage[T]{}, fmt.Errorf("parse list path %q: %w", rawPath, err)
	}
	q := u.Query()
	if hasLimit {
		q.Set("limit", strconv.Itoa(limit))
	}
	if c := strings.TrimSpace(cursor); c != "" {
		q.Set("cursor", c)
	}
	u.RawQuery = q.Encode()

	var page apiPage[T]
	if _, err := client.DoJSON(ctx, http.MethodGet, u.RequestURI(), nil, &page); err != nil {
		return apiPage[T]{}, err
	}
	if page.Items == nil {
		page.Items = []T{}
	}
	return page, nil
}

func fetchControlPlaneList[T any](cmd *cobra.Command, client *ControlPlaneClient, rawPath string, p *paginationFlags) (apiPage[T], bool, error) {
	singlePage, hasLimit, err := p.resolve(cmd)
	if err != nil {
		return apiPage[T]{}, false, err
	}
	if singlePage {
		page, err := listControlPlanePage[T](cmd.Context(), client, rawPath, hasLimit, p.limit, p.cursor)
		return page, true, err
	}
	items, err := listAllPages[T](cmd.Context(), client, rawPath)
	if err != nil {
		return apiPage[T]{}, false, err
	}
	if items == nil {
		items = []T{}
	}
	return apiPage[T]{Items: items}, false, nil
}

func renderControlPlaneList[T any](
	cmd *cobra.Command,
	cfg ClientConfig,
	page apiPage[T],
	singlePage bool,
	resourcePlural string,
	quietID func(T) string,
	renderTable func([]T) error,
) error {
	if cfg.Output != OutputTable {
		if singlePage {
			if page.Items == nil {
				page.Items = []T{}
			}
			return WriteStructured(cmd.OutOrStdout(), cfg.Output, page)
		}
		if len(page.Items) == 0 {
			return WriteEmptyList(cmd, cfg.Output, resourcePlural)
		}
		return WriteStructured(cmd.OutOrStdout(), cfg.Output, page.Items)
	}
	if len(page.Items) == 0 {
		if cfg.Quiet {
			return nil
		}
		return WriteEmptyList(cmd, OutputTable, resourcePlural)
	}
	if cfg.Quiet {
		ids := make([]string, len(page.Items))
		for i, item := range page.Items {
			ids[i] = quietID(item)
		}
		return WriteQuietList(cmd.OutOrStdout(), ids)
	}
	if err := renderTable(page.Items); err != nil {
		return err
	}
	if singlePage && page.NextCursor != "" {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Next cursor: %s\n", sanitizeTableCell(page.NextCursor))
	}
	return nil
}

func resolveInlineOrAtFile(in io.Reader, raw string, maxBytes int64, flagName string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if pathArg, isAtFile := strings.CutPrefix(trimmed, "@"); isAtFile {
		data, err := readBoundedCLIInput(in, pathArg, maxBytes, flagName)
		if err != nil {
			return "", err
		}
		return string(data), nil
	}
	return raw, nil
}

func listAllPages[T any](ctx context.Context, client *ControlPlaneClient, rawPath string) ([]T, error) {
	u, err := url.Parse(rawPath)
	if err != nil {
		return nil, fmt.Errorf("parse list path %q: %w", rawPath, err)
	}
	baseQuery := u.Query()
	var all []T
	seenCursors := make(map[string]struct{})
	cursor := ""

	for {
		q := make(url.Values, len(baseQuery)+2)
		for k, v := range baseQuery {
			q[k] = append([]string(nil), v...)
		}
		if q.Get("limit") == "" {
			q.Set("limit", "1000")
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		u.RawQuery = q.Encode()

		var page apiPage[T]
		if _, err := client.DoJSON(ctx, http.MethodGet, u.RequestURI(), nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		if page.NextCursor == "" {
			return all, nil
		}
		if _, dup := seenCursors[page.NextCursor]; dup {
			return nil, errors.New("server returned duplicate pagination cursor")
		}
		seenCursors[page.NextCursor] = struct{}{}
		cursor = page.NextCursor
	}
}

// DownloadToFile streams a GET response directly to destPath atomically via a temporary file.
func (c *ControlPlaneClient) DownloadToFile(ctx context.Context, path, destPath string) (int64, error) {
	return c.DownloadToFileWithProgress(ctx, path, destPath, nil)
}

// DownloadToWriterWithProgress streams a GET response directly to dst while reporting
// byte progress to onProgress when non-nil.
func (c *ControlPlaneClient) DownloadToWriterWithProgress(ctx context.Context, path string, dst io.Writer, onProgress func(written, total int64)) (int64, error) {
	resp, err := c.openDownloadStream(ctx, path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	src := wrapDownloadProgress(resp.Body, resp.ContentLength, onProgress)
	written, err := io.Copy(dst, src)
	if err != nil {
		return 0, fmt.Errorf("write download: %w", err)
	}
	return written, nil
}

// DownloadToFileWithProgress streams a GET response directly to destPath atomically via a
// temporary file while reporting byte progress to onProgress when non-nil.
func (c *ControlPlaneClient) DownloadToFileWithProgress(ctx context.Context, path, destPath string, onProgress func(written, total int64)) (int64, error) {
	resp, err := c.openDownloadStream(ctx, path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	cleanDest := filepath.Clean(destPath)
	parent := filepath.Dir(cleanDest)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return 0, fmt.Errorf("create destination directory %s: %w", parent, err)
	}

	tmp, err := os.CreateTemp(parent, ".snowy-download-*.tmp")
	if err != nil {
		return 0, fmt.Errorf("create temp file in %s: %w", parent, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	src := wrapDownloadProgress(resp.Body, resp.ContentLength, onProgress)
	written, copyErr := io.Copy(tmp, src)
	if copyErr != nil {
		_ = tmp.Close()
		return 0, fmt.Errorf("write download: %w", copyErr)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return 0, fmt.Errorf("chmod download: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return 0, fmt.Errorf("close download: %w", err)
	}
	if err := os.Rename(tmpPath, cleanDest); err != nil {
		return 0, fmt.Errorf("move download to %s: %w", cleanDest, err)
	}
	cleanup = false
	return written, nil
}

func (c *ControlPlaneClient) openDownloadStream(ctx context.Context, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("build download request: %w", err)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.downloadClient.Do(req) //nolint:gosec // G704: operator-configured SnowyS3 server address
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", path, err)
	}
	if resp.StatusCode >= 400 {
		defer func() { _ = resp.Body.Close() }()
		return nil, c.decodeAPIError(resp, path)
	}
	return resp, nil
}

func wrapDownloadProgress(r io.Reader, total int64, onProgress func(written, total int64)) io.Reader {
	if onProgress == nil {
		return r
	}
	return &progressReader{
		r: r,
		onProgress: func(read int64) {
			onProgress(read, total)
		},
	}
}

func (c *ControlPlaneClient) decodeAPIError(resp *http.Response, path string) error {
	err := decodeAPIError(resp)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		return err
	}
	// Skip re-authentication guidance on credential submission endpoints where the
	// user is already attempting to authenticate or bootstrap.
	if path == "/snowy/api/v1/login" || path == "/snowy/api/v1/bootstrap" {
		return err
	}
	base := strings.TrimRight(apiErr.baseMessage(), ".")
	target := fmt.Sprintf("addr %s", c.baseURL)
	if c.profileName != "" {
		target = fmt.Sprintf("profile %q, addr %s", c.profileName, c.baseURL)
	}
	apiErr.Message = fmt.Sprintf("%s (%s). Run 'snowy login' to re-authenticate.", base, target)
	return apiErr
}

func decodeAPIError(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	apiErr := &APIError{StatusCode: resp.StatusCode, RawBody: raw}

	var envelope struct {
		Message string              `json:"message"`
		Errors  map[string][]string `json:"errors"`
		RunID   string              `json:"run_id"`
	}
	if err := json.Unmarshal(raw, &envelope); err == nil && (envelope.Message != "" || len(envelope.Errors) > 0 || envelope.RunID != "") {
		apiErr.Message = envelope.Message
		apiErr.Errors = envelope.Errors
		apiErr.RunID = envelope.RunID
		return apiErr
	}

	text := strings.TrimSpace(string(raw))
	if text != "" {
		apiErr.Message = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, text)
	} else {
		apiErr.Message = fmt.Sprintf("HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	return apiErr
}

// parseExpiresFlag parses an expiration flag as either an RFC3339 timestamp or a relative duration (e.g. "24h", "7d").
func parseExpiresFlag(raw string) (*string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		formatted := t.UTC().Format(time.RFC3339)
		return &formatted, nil
	}
	d, err := ParseDuration(s)
	if err != nil || d <= 0 {
		return nil, fmt.Errorf("invalid --expires %q: expected RFC3339 timestamp or positive duration (e.g. 24h, 7d)", raw)
	}
	formatted := time.Now().UTC().Add(d).Format(time.RFC3339)
	return &formatted, nil
}
