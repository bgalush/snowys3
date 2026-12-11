package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"
)

const (
	maxDeviceClientLabelBytes = 64
	browserLaunchGraceWindow  = 1500 * time.Millisecond
)

type (
	browserOpenerCtxKey    struct{}
	interactiveInputCtxKey struct{}
	devicePollUnitCtxKey   struct{}
)

type browserOpenerFunc func(ctx context.Context, targetURL string) error

// withBrowserOpener binds a test browser opener to ctx so parallel unit tests
// never launch a real system browser.
func withBrowserOpener(ctx context.Context, fn browserOpenerFunc) context.Context {
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, browserOpenerCtxKey{}, fn)
}

// withInteractiveInput overrides TTY detection on ctx for unit tests.
func withInteractiveInput(ctx context.Context, interactive bool) context.Context {
	return context.WithValue(ctx, interactiveInputCtxKey{}, interactive)
}

// withDevicePollUnit overrides the base duration unit used to convert server poll
// interval seconds (default time.Second) for deterministic unit tests.
func withDevicePollUnit(ctx context.Context, unit time.Duration) context.Context {
	if unit <= 0 {
		return ctx
	}
	return context.WithValue(ctx, devicePollUnitCtxKey{}, unit)
}

func isInteractiveLoginInput(cmd *cobra.Command) bool {
	if cmd != nil && cmd.Context() != nil {
		if interactive, ok := cmd.Context().Value(interactiveInputCtxKey{}).(bool); ok {
			return interactive
		}
	}
	if cmd == nil {
		return false
	}
	return isTerminalReader(cmd.InOrStdin())
}

// isSSHSession reports whether the current environment indicates a remote SSH shell.
func isSSHSession(lookup envLookup) bool {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	for _, key := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"} {
		if v, ok := lookup(key); ok && strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

// validateBrowserURL ensures rawURL is a clean http:// or https:// URL safe to hand
// to an OS browser opener without control characters or alternative URI schemes.
func validateBrowserURL(rawURL string) (string, error) {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return "", errors.New("browser URL is empty")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return "", fmt.Errorf("invalid browser URL %q: contains control or whitespace character", rawURL)
		}
	}
	parsed, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("invalid browser URL %q: %w", rawURL, err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.Opaque != "" {
		return "", fmt.Errorf("invalid browser URL %q: expected http:// or https:// URL", rawURL)
	}
	return parsed.String(), nil
}

// checkAutoOpenDeviceURL verifies defense-in-depth safety invariants before automatically
// launching a server-supplied verification URL in the user's browser:
//  1. URL must have no embedded userinfo and exact path /snowy/login/device.
//  2. When serverAddr uses https://, targetURL must also use https:// unless targeting loopback.
//  3. When a code query parameter is present, it must match userCode (case/hyphen-insensitive).
func checkAutoOpenDeviceURL(serverAddr, targetURL, userCode string) (bool, string) {
	parsed, err := url.Parse(targetURL)
	if err != nil {
		return false, "malformed verification URL"
	}
	if parsed.User != nil {
		return false, "verification URL must not contain userinfo"
	}
	if parsed.Path != "/snowy/login/device" {
		return false, fmt.Sprintf("unexpected verification path %q", parsed.Path)
	}
	if addrParsed, err := url.Parse(strings.TrimSpace(serverAddr)); err == nil &&
		strings.EqualFold(addrParsed.Scheme, "https") &&
		!strings.EqualFold(parsed.Scheme, "https") &&
		!isLoopbackHost(parsed.Hostname()) {
		return false, "refusing non-HTTPS verification URL for HTTPS server"
	}
	if q := parsed.Query(); q.Has("code") {
		if normalizeDeviceCodeForCompare(q.Get("code")) != normalizeDeviceCodeForCompare(userCode) {
			return false, "verification URL code does not match displayed one-time code"
		}
	}
	return true, ""
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.Unmap().IsLoopback()
}

func normalizeDeviceCodeForCompare(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if unicode.IsSpace(r) || r == '-' {
			continue
		}
		b.WriteRune(unicode.ToUpper(r))
	}
	return b.String()
}

func browserCommand(goos, targetURL string) (string, []string) {
	switch goos {
	case "darwin":
		return "open", []string{targetURL}
	case "windows":
		return "rundll32", []string{"url.dll,FileProtocolHandler", targetURL}
	default:
		return "xdg-open", []string{targetURL}
	}
}

func openBrowser(ctx context.Context, rawURL string) error {
	targetURL, err := validateBrowserURL(rawURL)
	if err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if fn, ok := ctx.Value(browserOpenerCtxKey{}).(browserOpenerFunc); ok && fn != nil {
		return fn(ctx, targetURL)
	}
	return launchSystemBrowser(ctx, targetURL)
}

func launchSystemBrowser(ctx context.Context, targetURL string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	name, args := browserCommand(runtime.GOOS, targetURL)
	proc := exec.Command(name, args...) //nolint:gosec // G204: fixed OS browser opener with validated http/https URL
	proc.Stdin = nil
	proc.Stdout = nil
	proc.Stderr = nil
	if err := proc.Start(); err != nil {
		return err
	}

	done := make(chan error, 1)
	go func() {
		done <- proc.Wait()
	}()

	timer := time.NewTimer(browserLaunchGraceWindow)
	defer timer.Stop()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		// Opener remained attached (common with xdg-open launching a fresh browser);
		// continue polling while the background goroutine reaps the process.
		return nil
	}
}

func deviceClientLabel() string {
	host, err := os.Hostname()
	if err != nil {
		return ""
	}
	return sanitizeClientLabel(host)
}

func sanitizeClientLabel(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range trimmed {
		if !unicode.IsPrint(r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxDeviceClientLabelBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
