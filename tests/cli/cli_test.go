package cli_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rogpeppe/go-internal/testscript"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/internal/cli"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/testutil"
)

const (
	testscriptTemplateDBEnv    = "_SNOWY_TESTSCRIPT_TEMPLATE_DB"
	testscriptEnableWorkersEnv = "_SNOWY_TESTSCRIPT_ENABLE_WORKERS"
)

type (
	initialEnvKeysKey struct{}
	browserJarKey     struct{}
)

var csrfInputPattern = regexp.MustCompile(`name="_token"\s+value="([^"]+)"`)

func TestMain(m *testing.M) {
	testscript.Main(m, map[string]func(){
		"snowy-bin": func() {
			if tplPath := strings.TrimSpace(os.Getenv(testscriptTemplateDBEnv)); tplPath != "" {
				raw, err := os.ReadFile(tplPath) //nolint:gosec // G304: test-only template DB path
				if err != nil {
					_, _ = fmt.Fprintf(os.Stderr, "snowy-bin test harness: read %s (%s): %v\n", testscriptTemplateDBEnv, tplPath, err)
					os.Exit(2)
				}
				if len(raw) == 0 {
					_, _ = fmt.Fprintf(os.Stderr, "snowy-bin test harness: %s (%s) is empty\n", testscriptTemplateDBEnv, tplPath)
					os.Exit(2)
				}
				enableWorkers := os.Getenv(testscriptEnableWorkersEnv) == "1"
				cli.SetTestServerDefaults(func(cfg *server.Config) {
					if cfg.Security.HashingRounds == 0 {
						cfg.Security.HashingRounds = hash.MinRounds
					}
					if len(cfg.Storage.TemplateDB) == 0 {
						cfg.Storage.TemplateDB = raw
					}
					cfg.Storage.SQLiteSyncOff = true
					cfg.Maintenance.DisableShutdownBackup = true
					if !enableWorkers {
						cfg.Maintenance.DisableBackgroundWorkers = true
					}
				})
			}
			os.Exit(cli.Execute(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
		},
	})
}

func waitReadyCmd(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 1 {
		ts.Fatalf("usage: waitready <base-url>")
	}
	readyURL := strings.TrimRight(args[0], "/") + "/snowy/readyz"
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, readyURL, nil)
		if err != nil {
			ts.Fatalf("waitready build request: %v", err)
		}
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	ts.Fatalf("server at %s did not become ready in time", readyURL)
}

func startSinkCmd(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 0 {
		ts.Fatalf("usage: startsink")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	ts.Defer(srv.Close)
	ts.Setenv("SINK_URL", srv.URL)
}

func waitDeliveryCmd(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 2 {
		ts.Fatalf("usage: waitdelivery <webhook-name> <substring>")
	}
	ctx := cli.WithEnvLookup(context.Background(), buildScriptEnvLookup(ts))
	deadline := time.Now().Add(15 * time.Second)
	var lastOut, lastErr string
	for time.Now().Before(deadline) {
		var outBuf, errBuf bytes.Buffer
		code := cli.ExecuteContext(ctx, []string{"webhook", "deliveries", args[0], "-o", "json"}, strings.NewReader(""), &outBuf, &errBuf)
		lastOut, lastErr = outBuf.String(), errBuf.String()
		if code == 0 && strings.Contains(lastOut, args[1]) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	ts.Fatalf("timed out waiting for webhook %q delivery containing %q (stdout=%q stderr=%q)", args[0], args[1], lastOut, lastErr)
}

func captureCmd(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) < 2 {
		ts.Fatalf("usage: capture <ENV_VAR> <snowy-args...>")
	}
	envVar := args[0]
	resolved := resolveWorkArgs(ts.MkAbs("."), args[1:])
	ctx := cli.WithEnvLookup(context.Background(), buildScriptEnvLookup(ts))
	var outBuf, errBuf bytes.Buffer
	code := cli.ExecuteContext(ctx, resolved, strings.NewReader(""), &outBuf, &errBuf)
	if code != 0 {
		ts.Fatalf("capture %s failed (exit %d): %s", envVar, code, errBuf.String())
	}
	fields := strings.Fields(outBuf.String())
	if len(fields) == 0 {
		ts.Fatalf("capture %s got empty stdout", envVar)
	}
	ts.Setenv(envVar, fields[0])
}

func parseSetupTokenFromText(raw string) string {
	const prefix = "First-boot setup token (single-use): "
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if tok, ok := strings.CutPrefix(trimmed, prefix); ok && tok != "" {
			return strings.TrimSpace(tok)
		}
		if strings.HasPrefix(trimmed, "{") {
			var notice struct {
				SetupToken string `json:"setup_token"`
			}
			if err := json.Unmarshal([]byte(trimmed), &notice); err == nil && notice.SetupToken != "" {
				return notice.SetupToken
			}
		}
	}
	return ""
}

func extractSetupTokenCmd(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 2 {
		ts.Fatalf("usage: extract-setup-token <stderr-file> <ENV_VAR>")
	}
	filePath := resolveRelPath(ts.MkAbs("."), args[0])
	deadline := time.Now().Add(10 * time.Second)
	var lastRaw string
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(filePath) //nolint:gosec // G304: testscript-controlled work file
		if err == nil {
			lastRaw = string(raw)
			if tok := parseSetupTokenFromText(lastRaw); tok != "" {
				ts.Setenv(args[1], tok)
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	ts.Fatalf("setup token missing from %s (contents=%q)", filePath, lastRaw)
}

func isPathFlag(name string) bool {
	if name == "file" || strings.HasSuffix(name, "-file") {
		return true
	}
	switch name {
	case "ca-cert", "tls-cert", "tls-key",
		"data-dir", "db-dir", "cas-dir", "buckets-dir", "backup-dir", "vectors-dir",
		"audit-log-path":
		return true
	default:
		return false
	}
}

func isPathPositional(cmdPath string, posIdx int) bool {
	switch cmdPath {
	case "restore":
		return posIdx == 0
	case "backup download":
		return posIdx == 1
	case "s3 cp", "s3 mv":
		return posIdx == 0 || posIdx == 1
	default:
		return false
	}
}

func resolveRelPath(baseDir, v string) string {
	if baseDir == "" || v == "" || v == "-" || filepath.IsAbs(v) || strings.Contains(v, "://") {
		return v
	}
	return filepath.Join(baseDir, v)
}

func lookupCmdFlag(cmd *cobra.Command, name string) *pflag.Flag {
	if cmd == nil {
		return nil
	}
	if f := cmd.Flags().Lookup(name); f != nil {
		return f
	}
	return cmd.InheritedFlags().Lookup(name)
}

func lookupCmdShorthand(cmd *cobra.Command, short string) *pflag.Flag {
	if cmd == nil {
		return nil
	}
	if f := cmd.Flags().ShorthandLookup(short); f != nil {
		return f
	}
	return cmd.InheritedFlags().ShorthandLookup(short)
}

func findChildCommand(cmd *cobra.Command, token string) *cobra.Command {
	if cmd == nil {
		return nil
	}
	for _, sub := range cmd.Commands() {
		if sub.Name() == token || slices.Contains(sub.Aliases, token) {
			return sub
		}
	}
	return nil
}

type workArgRewriter struct {
	baseDir         string
	curCmd          *cobra.Command
	subPath         []string
	posIdx          int
	afterDoubleDash bool
	out             []string
}

func (r *workArgRewriter) rewriteLongFlag(i int) int {
	name, val, hasEq := strings.Cut(r.out[i][2:], "=")
	if hasEq {
		if isPathFlag(name) {
			r.out[i] = "--" + name + "=" + resolveRelPath(r.baseDir, val)
		}
		return i
	}
	flag := lookupCmdFlag(r.curCmd, name)
	takesVal := isPathFlag(name)
	if flag != nil {
		takesVal = flag.NoOptDefVal == ""
	}
	if takesVal && i+1 < len(r.out) {
		i++
		if isPathFlag(name) {
			r.out[i] = resolveRelPath(r.baseDir, r.out[i])
		}
	}
	return i
}

func (r *workArgRewriter) rewriteShortFlagCluster(i int) int {
	rest := r.out[i][1:]
	for j := range len(rest) {
		flag := lookupCmdShorthand(r.curCmd, rest[j:j+1])
		if flag == nil {
			return i
		}
		if flag.NoOptDefVal != "" {
			continue
		}
		tail := rest[j+1:]
		if tail != "" {
			if isPathFlag(flag.Name) {
				if eqVal, ok := strings.CutPrefix(tail, "="); ok {
					r.out[i] = "-" + rest[:j+1] + "=" + resolveRelPath(r.baseDir, eqVal)
				} else {
					r.out[i] = "-" + rest[:j+1] + resolveRelPath(r.baseDir, tail)
				}
			}
			return i
		}
		if i+1 < len(r.out) {
			i++
			if isPathFlag(flag.Name) {
				r.out[i] = resolveRelPath(r.baseDir, r.out[i])
			}
		}
		return i
	}
	return i
}

func (r *workArgRewriter) rewritePositional(i int) {
	arg := r.out[i]
	if !r.afterDoubleDash && r.posIdx == 0 {
		if sub := findChildCommand(r.curCmd, arg); sub != nil {
			r.curCmd = sub
			r.subPath = append(r.subPath, sub.Name())
			return
		}
	}
	if isPathPositional(strings.Join(r.subPath, " "), r.posIdx) {
		r.out[i] = resolveRelPath(r.baseDir, arg)
	}
	r.posIdx++
}

// resolveWorkArgs rewrites only explicitly known path-valued flags and
// positional arguments relative to baseDir (the testscript cwd / $WORK),
// without probing the filesystem via os.Stat.
func resolveWorkArgs(baseDir string, args []string) []string {
	r := workArgRewriter{
		baseDir: baseDir,
		curCmd:  cli.NewRootCmd(strings.NewReader(""), io.Discard, io.Discard),
		out:     slices.Clone(args),
	}
	for i := 0; i < len(r.out); i++ {
		arg := r.out[i]
		switch {
		case r.afterDoubleDash:
			r.rewritePositional(i)
		case arg == "--":
			r.afterDoubleDash = true
		case strings.HasPrefix(arg, "--"):
			i = r.rewriteLongFlag(i)
		case strings.HasPrefix(arg, "-") && len(arg) > 1:
			i = r.rewriteShortFlagCluster(i)
		default:
			r.rewritePositional(i)
		}
	}
	return r.out
}

func buildScriptEnvLookup(ts *testscript.TestScript) func(string) (string, bool) {
	initialKeys, _ := ts.Value(initialEnvKeysKey{}).(map[string]struct{})
	return func(key string) (string, bool) {
		if v := ts.Getenv(key); v != "" {
			return v, true
		}
		if _, wasSet := initialKeys[key]; wasSet {
			return "", true
		}
		return "", false
	}
}

func snowyCmd(ts *testscript.TestScript, neg bool, args []string) {
	resolved := resolveWorkArgs(ts.MkAbs("."), args)
	ctx := cli.WithEnvLookup(context.Background(), buildScriptEnvLookup(ts))
	code := cli.ExecuteContext(ctx, resolved, strings.NewReader(""), ts.Stdout(), ts.Stderr())
	if neg && code == 0 {
		ts.Fatalf("unexpected success: snowy %s", strings.Join(args, " "))
	}
	if !neg && code != 0 {
		ts.Fatalf("unexpected failure (exit %d): snowy %s", code, strings.Join(args, " "))
	}
}

func snowyExitCmd(ts *testscript.TestScript, neg bool, args []string) {
	if neg {
		ts.Fatalf("snowy-exit does not support negation")
	}
	if len(args) < 2 {
		ts.Fatalf("usage: snowy-exit <expected-code> <snowy args...>")
	}
	wantCode, err := strconv.Atoi(args[0])
	if err != nil {
		ts.Fatalf("snowy-exit invalid exit code %q: %v", args[0], err)
	}
	resolved := resolveWorkArgs(ts.MkAbs("."), args[1:])
	ctx := cli.WithEnvLookup(context.Background(), buildScriptEnvLookup(ts))
	gotCode := cli.ExecuteContext(ctx, resolved, strings.NewReader(""), ts.Stdout(), ts.Stderr())
	if gotCode != wantCode {
		ts.Fatalf("snowy %s exited %d, want %d", strings.Join(args[1:], " "), gotCode, wantCode)
	}
}

func deviceLoginCmd(ts *testscript.TestScript, neg bool, args []string) {
	if neg {
		ts.Fatalf("device-login does not support negation; pass expected exit code as second argument")
	}
	// Usage:
	//   device-login approve <want-exit> <username> <password> -- <snowy login args...>
	//   device-login approve-reuse <want-exit> -- <snowy login args...>
	//   device-login deny-reuse <want-exit> -- <snowy login args...>
	sepIdx := slices.Index(args, "--")
	if sepIdx < 2 || sepIdx+1 >= len(args) {
		ts.Fatalf("usage: device-login <approve|approve-reuse|deny-reuse> <want-exit> [user pass] -- <snowy args...>")
	}
	mode := args[0]
	wantCode, err := strconv.Atoi(args[1])
	if err != nil {
		ts.Fatalf("device-login invalid want-exit %q: %v", args[1], err)
	}
	var username, password, decision string
	var requireReuse bool
	switch mode {
	case "approve":
		if sepIdx != 4 {
			ts.Fatalf("device-login approve requires <want-exit> <username> <password> -- <args...>")
		}
		username, password, decision = args[2], args[3], "approve"
	case "approve-reuse":
		if sepIdx != 2 {
			ts.Fatalf("device-login approve-reuse takes only <want-exit> -- <args...>")
		}
		decision, requireReuse = "approve", true
	case "deny-reuse":
		if sepIdx != 2 {
			ts.Fatalf("device-login deny-reuse takes only <want-exit> -- <args...>")
		}
		decision, requireReuse = "deny", true
	default:
		ts.Fatalf("device-login unknown mode %q", mode)
	}

	jar, _ := ts.Value(browserJarKey{}).(*cookiejar.Jar)
	if jar == nil {
		ts.Fatalf("device-login missing testscript browser cookie jar")
	}

	cliArgs := resolveWorkArgs(ts.MkAbs("."), args[sepIdx+1:])
	pr, pw := io.Pipe()
	stderrTee := io.MultiWriter(ts.Stderr(), pw)

	browserErrCh := make(chan error, 1)
	go func() {
		defer func() { _ = pr.Close() }()
		targetURL, userCode, scanErr := scanDevicePrompt(pr)
		// Drain remaining stderr so cli never blocks writing to pw.
		go func() { _, _ = io.Copy(io.Discard, pr) }()
		if scanErr != nil {
			browserErrCh <- scanErr
			return
		}
		browserErrCh <- completeBrowserDeviceAuth(jar, targetURL, userCode, username, password, decision, requireReuse)
	}()

	ctx, cancel := context.WithTimeout(cli.WithEnvLookup(context.Background(), buildScriptEnvLookup(ts)), 20*time.Second)
	defer cancel()
	gotCode := cli.ExecuteContext(ctx, cliArgs, strings.NewReader(""), ts.Stdout(), stderrTee)
	_ = pw.Close()

	if bErr := <-browserErrCh; bErr != nil {
		ts.Fatalf("device-login browser simulation failed: %v", bErr)
	}
	if gotCode != wantCode {
		ts.Fatalf("device-login snowy %s exited %d, want %d", strings.Join(args[sepIdx+1:], " "), gotCode, wantCode)
	}
}

func scanDevicePrompt(r io.Reader) (targetURL, userCode string, err error) {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if v, ok := strings.CutPrefix(line, "Verification URL:"); ok {
			targetURL = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "One-time code:"); ok {
			userCode = strings.TrimSpace(v)
		}
		if targetURL != "" && userCode != "" {
			return targetURL, userCode, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", "", err
	}
	return "", "", fmt.Errorf("missing device verification prompt (url=%q code=%q)", targetURL, userCode)
}

func completeBrowserDeviceAuth(jar http.CookieJar, targetURL, userCode, username, password, decision string, requireReuse bool) error {
	httpClient := &http.Client{Jar: jar, Timeout: 10 * time.Second}

	body, finalURL, err := browserGet(httpClient, targetURL)
	if err != nil {
		return fmt.Errorf("GET %s: %w", targetURL, err)
	}
	if strings.HasPrefix(finalURL.Path, "/snowy/login") && !strings.HasPrefix(finalURL.Path, "/snowy/login/device") {
		if requireReuse {
			return fmt.Errorf("expected returning browser session without password redirect, landed on %s", finalURL.String())
		}
		csrf, ok := extractHiddenCSRF(body)
		if !ok {
			return errors.New("missing CSRF token on /snowy/login")
		}
		loginVals := url.Values{
			"_token":   {csrf},
			"username": {username},
			"password": {password},
			"next":     {finalURL.Query().Get("next")},
		}
		loginURL := finalURL.Scheme + "://" + finalURL.Host + "/snowy/login"
		body, finalURL, err = browserPostForm(httpClient, loginURL, loginVals)
		if err != nil {
			return fmt.Errorf("POST %s: %w", loginURL, err)
		}
	}
	if finalURL.Path != "/snowy/login/device" {
		return fmt.Errorf("expected /snowy/login/device confirm page, got %s", finalURL.String())
	}
	if !strings.Contains(body, userCode) {
		return fmt.Errorf("confirm page missing user code %q", userCode)
	}
	csrf, ok := extractHiddenCSRF(body)
	if !ok {
		return errors.New("missing CSRF token on /snowy/login/device")
	}
	decideVals := url.Values{
		"_token":   {csrf},
		"code":     {userCode},
		"decision": {decision},
	}
	decideURL := finalURL.Scheme + "://" + finalURL.Host + "/snowy/login/device"
	_, _, err = browserPostForm(httpClient, decideURL, decideVals)
	if err != nil {
		return fmt.Errorf("POST %s: %w", decideURL, err)
	}
	return nil
}

func browserGet(client *http.Client, rawURL string) (string, *url.URL, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
	if err != nil {
		return "", nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return "", resp.Request.URL, fmt.Errorf("status %d: %s", resp.StatusCode, string(raw))
	}
	return string(raw), resp.Request.URL, nil
}

func browserPostForm(client *http.Client, rawURL string, vals url.Values) (string, *url.URL, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, rawURL, bytes.NewBufferString(vals.Encode()))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return "", resp.Request.URL, fmt.Errorf("status %d: %s", resp.StatusCode, string(raw))
	}
	return string(raw), resp.Request.URL, nil
}

func extractHiddenCSRF(htmlBody string) (string, bool) {
	matches := csrfInputPattern.FindStringSubmatch(htmlBody)
	if len(matches) < 2 {
		return "", false
	}
	return matches[1], true
}

// testPortAllocator hands out distinct free loopback TCP ports to parallel
// .txtar scripts. It probes ports below 16384 first so dynamically allocated
// CLI test ports stay completely outside gVisor's ephemeral port range
// (16384..65535) as well as Linux/macOS/Windows ephemeral ranges, preventing
// collisions with concurrent 127.0.0.1:0 listeners from other test packages.
type testPortAllocator struct {
	mu   sync.Mutex
	next int
	used map[int]struct{}
}

func newTestPortAllocator() *testPortAllocator {
	const (
		minPort = 12000
		span    = 3500 // 12000..15499 (< 16384)
	)
	offset := int(time.Now().UnixNano()%span+span) % span
	return &testPortAllocator{
		next: minPort + offset,
		used: make(map[int]struct{}),
	}
}

func (a *testPortAllocator) pickFreePort() (int, error) {
	const (
		minPort = 12000
		maxPort = 15999
	)
	a.mu.Lock()
	defer a.mu.Unlock()

	for attempts := 0; attempts <= maxPort-minPort; attempts++ {
		port := a.next
		a.next++
		if a.next > maxPort {
			a.next = minPort
		}
		if _, taken := a.used[port]; taken {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			continue
		}
		_ = ln.Close()
		a.used[port] = struct{}{}
		return port, nil
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("allocate free test port: %w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	a.used[port] = struct{}{}
	return port, nil
}

func TestCLI(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "template.sqlite")
	testutil.SeedSQLiteDB(t, templatePath)
	ports := newTestPortAllocator()

	testscript.Run(t, testscript.Params{
		Dir: "testdata/script",
		Cmds: map[string]func(ts *testscript.TestScript, neg bool, args []string){
			"waitready":           waitReadyCmd,
			"snowy":               snowyCmd,
			"snowy-exit":          snowyExitCmd,
			"device-login":        deviceLoginCmd,
			"startsink":           startSinkCmd,
			"waitdelivery":        waitDeliveryCmd,
			"capture":             captureCmd,
			"extract-setup-token": extractSetupTokenCmd,
		},
		Setup: func(env *testscript.Env) error {
			jar, err := cookiejar.New(nil)
			if err != nil {
				return err
			}
			env.Values[browserJarKey{}] = jar
			home := filepath.Join(env.WorkDir, "home")
			xdg := filepath.Join(env.WorkDir, "xdg-config")
			if err := os.MkdirAll(home, 0o700); err != nil {
				return err
			}
			if err := os.MkdirAll(xdg, 0o700); err != nil {
				return err
			}
			port, err := ports.pickFreePort()
			if err != nil {
				return err
			}
			env.Setenv("HOME", home)
			env.Setenv("XDG_CONFIG_HOME", xdg)
			env.Setenv("PORT", strconv.Itoa(port))
			env.Setenv(testscriptTemplateDBEnv, templatePath)

			initialKeys := make(map[string]struct{}, len(env.Vars))
			for _, kv := range env.Vars {
				if k, _, ok := strings.Cut(kv, "="); ok {
					initialKeys[k] = struct{}{}
				}
			}
			env.Values[initialEnvKeysKey{}] = initialKeys
			return nil
		},
	})
}

func TestResolveWorkArgs(t *testing.T) {
	t.Parallel()

	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "docs"), []byte("collision"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	absFile := filepath.Join(work, "already-abs.txt")
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "restore non-existent relative snapshot and data-dir resolve inside work",
			args: []string{"restore", "missing.sqlite", "--data-dir", "target", "--audit-log-path=audit.jsonl", "-y"},
			want: []string{"restore", filepath.Join(work, "missing.sqlite"), "--data-dir", filepath.Join(work, "target"), "--audit-log-path=" + filepath.Join(work, "audit.jsonl"), "-y"},
		},
		{
			name: "non-path bucket name never collides with file in work",
			args: []string{"bucket", "create", "docs", "--type=cas"},
			want: []string{"bucket", "create", "docs", "--type=cas"},
		},
		{
			name: "lifecycle -f and --file resolve relative paths but keep stdin dash",
			args: []string{"bucket", "lifecycle", "set", "docs", "-f", "lifecycle.xml"},
			want: []string{"bucket", "lifecycle", "set", "docs", "-f", filepath.Join(work, "lifecycle.xml")},
		},
		{
			name: "lifecycle --file dash stays stdin",
			args: []string{"bucket", "lifecycle", "set", "docs", "--file", "-"},
			want: []string{"bucket", "lifecycle", "set", "docs", "--file", "-"},
		},
		{
			name: "backup download resolves only destination positional arg",
			args: []string{"backup", "download", "docs", "out/backup.sqlite"},
			want: []string{"backup", "download", "docs", filepath.Join(work, "out/backup.sqlite")},
		},
		{
			name: "s3 cp resolves local src and non-existent local dst while preserving s3 URI and bool/value flags",
			args: []string{"s3", "cp", "--recursive", "--checksum-algorithm", "CRC32C", "--sse-c-key-file", "ckey.b64", "local.txt", "s3://docs/a.txt"},
			want: []string{"s3", "cp", "--recursive", "--checksum-algorithm", "CRC32C", "--sse-c-key-file", filepath.Join(work, "ckey.b64"), filepath.Join(work, "local.txt"), "s3://docs/a.txt"},
		},
		{
			name: "s3 cp download into non-existent relative path resolves inside work",
			args: []string{"s3", "cp", "s3://docs/a.txt", "downloaded.txt"},
			want: []string{"s3", "cp", "s3://docs/a.txt", filepath.Join(work, "downloaded.txt")},
		},
		{
			name: "s3 cp stdout dash and absolute paths preserved",
			args: []string{"s3", "cp", "s3://docs/a.txt", "-"},
			want: []string{"s3", "cp", "s3://docs/a.txt", "-"},
		},
		{
			name: "s3 mv preserves s3 URIs and resolves local paths including after double dash",
			args: []string{"s3", "mv", "--", "-leading.txt", "s3://docs/moved.txt"},
			want: []string{"s3", "mv", "--", filepath.Join(work, "-leading.txt"), "s3://docs/moved.txt"},
		},
		{
			name: "webhook secret-file auth-token-file and ca-cert resolve relative paths while absolute stays unchanged",
			args: []string{"webhook", "create", "docs", "--url=https://hooks.example.com/s3", "--secret-file=secret.txt", "--auth-token-file", "token.txt", "--ca-cert", absFile},
			want: []string{"webhook", "create", "docs", "--url=https://hooks.example.com/s3", "--secret-file=" + filepath.Join(work, "secret.txt"), "--auth-token-file", filepath.Join(work, "token.txt"), "--ca-cert", absFile},
		},
		{
			name: "serve split dirs and tls files resolve relative paths",
			args: []string{"serve", "--db-dir=db", "--cas-dir", "cas", "--buckets-dir=bkts", "--backup-dir=bak", "--tls-cert=cert.pem", "--tls-key", "key.pem"},
			want: []string{"serve", "--db-dir=" + filepath.Join(work, "db"), "--cas-dir", filepath.Join(work, "cas"), "--buckets-dir=" + filepath.Join(work, "bkts"), "--backup-dir=" + filepath.Join(work, "bak"), "--tls-cert=" + filepath.Join(work, "cert.pem"), "--tls-key", filepath.Join(work, "key.pem")},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := resolveWorkArgs(work, tc.args)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("resolveWorkArgs(%q) =\n  %q\nwant:\n  %q", tc.args, got, tc.want)
			}
		})
	}
}
