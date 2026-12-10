package cli_test

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rogpeppe/go-internal/testscript"
	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/internal/cli"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/testutil"
)

const testscriptTemplateDBEnv = "_SNOWY_TESTSCRIPT_TEMPLATE_DB"

func TestMain(m *testing.M) {
	testscript.Main(m, map[string]func(){
		"snowy-bin": func() {
			if tplPath := strings.TrimSpace(os.Getenv(testscriptTemplateDBEnv)); tplPath != "" {
				if raw, err := os.ReadFile(tplPath); err == nil && len(raw) > 0 { //nolint:gosec // G304: test-only template DB path
					cli.SetTestServerDefaults(func(cfg *server.Config) {
						if cfg.HashingRounds == 0 {
							cfg.HashingRounds = hash.MinRounds
						}
						if len(cfg.TemplateDB) == 0 {
							cfg.TemplateDB = raw
						}
						cfg.SQLiteSyncOff = true
						cfg.DisableShutdownBackup = true
						cfg.DisableBackgroundWorkers = true
					})
				}
			}
			os.Exit(cli.Execute(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
		},
	})
}

func waitReadyCmd(ts *testscript.TestScript, neg bool, args []string) {
	if neg {
		ts.Fatalf("waitready does not support negation")
	}
	if len(args) != 1 {
		ts.Fatalf("usage: waitready <base-url>")
	}
	baseURL := strings.TrimRight(args[0], "/")
	readyURL := baseURL + "/snowy/readyz"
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

func resolveWorkArg(workDir, arg string) string {
	if arg == "" || arg == "-" || filepath.IsAbs(arg) || strings.Contains(arg, "://") {
		return arg
	}
	if strings.HasPrefix(arg, "--") {
		if k, v, ok := strings.Cut(arg, "="); ok && v != "" && !filepath.IsAbs(v) && !strings.Contains(v, "://") {
			candidate := filepath.Join(workDir, v)
			if _, err := os.Stat(candidate); err == nil {
				return k + "=" + candidate
			}
		}
		return arg
	}
	if strings.HasPrefix(arg, "-") {
		return arg
	}
	candidate := filepath.Join(workDir, arg)
	if _, err := os.Stat(candidate); err == nil {
		return candidate
	}
	return arg
}

func snowyCmd(ts *testscript.TestScript, neg bool, args []string) {
	workDir := ts.Getenv("WORK")
	resolved := make([]string, len(args))
	for i, a := range args {
		resolved[i] = resolveWorkArg(workDir, a)
	}
	lookup := func(key string) (string, bool) {
		v := ts.Getenv(key)
		if v == "" {
			return "", false
		}
		return v, true
	}
	ctx := cli.WithEnvLookup(context.Background(), lookup)
	code := cli.ExecuteContext(ctx, resolved, strings.NewReader(""), ts.Stdout(), ts.Stderr())
	if neg && code == 0 {
		ts.Fatalf("unexpected success: snowy %s", strings.Join(args, " "))
	}
	if !neg && code != 0 {
		ts.Fatalf("unexpected failure (exit %d): snowy %s", code, strings.Join(args, " "))
	}
}

func TestCLI(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "template.sqlite")
	testutil.SeedSQLiteDB(t, templatePath)

	testscript.Run(t, testscript.Params{
		Dir: "testdata/script",
		Cmds: map[string]func(ts *testscript.TestScript, neg bool, args []string){
			"waitready": waitReadyCmd,
			"snowy":     snowyCmd,
		},
		Setup: func(env *testscript.Env) error {
			home := filepath.Join(env.WorkDir, "home")
			xdg := filepath.Join(env.WorkDir, "xdg-config")
			if err := os.MkdirAll(home, 0o700); err != nil {
				return err
			}
			if err := os.MkdirAll(xdg, 0o700); err != nil {
				return err
			}
			env.Setenv("HOME", home)
			env.Setenv("XDG_CONFIG_HOME", xdg)
			env.Setenv(testscriptTemplateDBEnv, templatePath)
			return nil
		},
	})
}
