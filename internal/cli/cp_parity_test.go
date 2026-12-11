package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/tests"
)

func TestBucketNotificationAddAndRemoveParity(t *testing.T) {
	isolateHome(t)

	var (
		mu    sync.Mutex
		rules []storage.NotificationRule
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets/uploads/notifications":
			mu.Lock()
			out := append([]storage.NotificationRule(nil), rules...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(apiBucketNotifications{Bucket: "uploads", Rules: out})
		case r.Method == http.MethodPut && r.URL.Path == "/snowy/api/v1/buckets/uploads/notifications":
			var cfg storage.NotificationConfig
			if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			norm, err := storage.NormalizeAndValidateNotificationConfig(cfg)
			if err != nil {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(map[string]string{"message": err.Error()})
				return
			}
			mu.Lock()
			rules = norm.Rules
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(apiBucketNotifications{Bucket: "uploads", Rules: norm.Rules})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "test-tok")

	// 1. Add first rule with explicit ID.
	res := execCLI(nil, "bucket", "notification", "add", "uploads",
		"--id", "on-put", "--target", "alerts", "--event", "s3:ObjectCreated:Put", "--prefix", "in/", "-o", "json")
	var got apiBucketNotifications
	if res.Code != ExitOK || json.Unmarshal([]byte(res.Stdout), &got) != nil || len(got.Rules) != 1 || got.Rules[0].ID != "on-put" {
		t.Fatalf("notification add 1 = (%+v, parsed=%+v)", res, got)
	}

	// 2. Add second rule without --id (auto-assigned) while preserving first rule.
	res = execCLI(nil, "bucket", "notification", "add", "uploads",
		"--target", "alerts", "--event", "s3:ObjectRemoved:*", "--suffix", ".zip", "-o", "json")
	got = apiBucketNotifications{}
	if res.Code != ExitOK || json.Unmarshal([]byte(res.Stdout), &got) != nil || len(got.Rules) != 2 {
		t.Fatalf("notification add 2 = (%+v, parsed=%+v)", res, got)
	}
	autoID := got.Rules[1].ID
	if autoID == "" || autoID == "on-put" {
		t.Fatalf("expected distinct auto-assigned rule ID, got %+v", got.Rules)
	}

	// 3. Add with matching --id updates in place without wiping sibling rules.
	res = execCLI(nil, "bucket", "notification", "add", "uploads",
		"--id", "on-put", "--target", "alerts", "--event", "s3:ObjectCreated:*", "--prefix", "raw/", "-o", "json")
	got = apiBucketNotifications{}
	if res.Code != ExitOK || json.Unmarshal([]byte(res.Stdout), &got) != nil || len(got.Rules) != 2 ||
		got.Rules[0].ID != "on-put" || got.Rules[0].Prefix != "raw/" || got.Rules[1].ID != autoID {
		t.Fatalf("notification add update in-place = (%+v, parsed=%+v)", res, got)
	}

	// 4. Completion for `remove <bucket> ""` suggests existing rule IDs.
	compRes := execCLI(nil, "__complete", "bucket", "notification", "remove", "uploads", "")
	if compRes.Code != ExitOK || !strings.Contains(compRes.Stdout, "on-put\t") || !strings.Contains(compRes.Stdout, autoID+"\t") {
		t.Fatalf("notification remove arg 1 completion = %+v", compRes)
	}

	// 5. Missing rule ID returns ExitNotFound (4).
	if res := execCLI(nil, "bucket", "notification", "remove", "uploads", "does-not-exist", "-y"); res.Code != ExitNotFound {
		t.Fatalf("notification remove missing = %+v, want ExitNotFound (4)", res)
	}

	// 6. Non-TTY remove without -y fails with ExitUsage (2).
	if res := execCLI(nil, "bucket", "notification", "remove", "uploads", "on-put"); res.Code != ExitUsage || !strings.Contains(res.Stderr, "-y") {
		t.Fatalf("notification remove without -y = %+v, want ExitUsage", res)
	}

	// 7. Remove one rule preserves the other and emits deleted:true JSON.
	res = execCLI(nil, "bucket", "notification", "remove", "uploads", "on-put", "-y", "-o", "json")
	var rmJSON struct {
		Bucket  string                     `json:"bucket"`
		ID      string                     `json:"id"`
		Deleted bool                       `json:"deleted"`
		Rules   []storage.NotificationRule `json:"rules"`
	}
	if res.Code != ExitOK || json.Unmarshal([]byte(res.Stdout), &rmJSON) != nil ||
		!rmJSON.Deleted || rmJSON.ID != "on-put" || len(rmJSON.Rules) != 1 || rmJSON.Rules[0].ID != autoID {
		t.Fatalf("notification remove json = (%+v, parsed=%+v)", res, rmJSON)
	}

	// 8. Remove final rule with -q is silent on stdout.
	if res := execCLI(nil, "bucket", "notification", "remove", "uploads", autoID, "-y", "-q"); res.Code != ExitOK || res.Stdout != "" {
		t.Fatalf("notification remove -q = %+v", res)
	}
}

func startMockPaginatedControlPlaneServer(t *testing.T) (*httptest.Server, func(), func(string) int) {
	t.Helper()
	var (
		mu       sync.Mutex
		reqCount = make(map[string]int)
	)
	resetCounts := func() {
		mu.Lock()
		reqCount = make(map[string]int)
		mu.Unlock()
	}
	getCount := func(path string) int {
		mu.Lock()
		defer mu.Unlock()
		return reqCount[path]
	}

	pageHandler := func(w http.ResponseWriter, r *http.Request, page1, page2 any) {
		mu.Lock()
		reqCount[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("cursor") {
		case "":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": page1, "next_cursor": "c2"})
		case "c2":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": page2})
		default:
			http.Error(w, "bad cursor", http.StatusUnprocessableEntity)
		}
	}

	whURL := "https://hooks.example/s3"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/snowy/api/v1/users":
			pageHandler(w, r,
				[]apiUser{{ID: 1, Username: "alice", Kind: "human", Role: "admin", CreatedAt: "2026-12-01T00:00:00Z"}},
				[]apiUser{{ID: 2, Username: "bob", Kind: "service", Role: "member", CreatedAt: "2026-12-02T00:00:00Z"}},
			)
		case "/snowy/api/v1/keys":
			pageHandler(w, r,
				[]apiS3Credential{{AccessKeyID: "SNOWYKEY1", Name: "k1", Grants: "inherit", CreatedAt: "2026-12-01T00:00:00Z"}},
				[]apiS3Credential{{AccessKeyID: "SNOWYKEY2", Name: "k2", Grants: "inherit", CreatedAt: "2026-12-02T00:00:00Z"}},
			)
		case "/snowy/api/v1/auth/tokens":
			pageHandler(w, r,
				[]apiToken{{TokenID: "tok_1", Name: "t1", CreatedAt: "2026-12-01T00:00:00Z"}},
				[]apiToken{{TokenID: "tok_2", Name: "t2", CreatedAt: "2026-12-02T00:00:00Z"}},
			)
		case "/snowy/api/v1/buckets":
			pageHandler(w, r,
				[]apiBucket{{Name: "bkt-1", StorageType: "cas", AnonymousAccess: "private", CreatedAt: "2026-12-01T00:00:00Z"}},
				[]apiBucket{{Name: "bkt-2", StorageType: "filetree", AnonymousAccess: "private", CreatedAt: "2026-12-02T00:00:00Z"}},
			)
		case "/snowy/api/v1/buckets/docs/grants":
			pageHandler(w, r,
				[]apiBucketGrant{{Bucket: "docs", Username: "alice", Permissions: []string{"read"}, CreatedAt: "2026-12-01T00:00:00Z"}},
				[]apiBucketGrant{{Bucket: "docs", Username: "bob", Permissions: []string{"list"}, CreatedAt: "2026-12-02T00:00:00Z"}},
			)
		case "/snowy/api/v1/backups":
			pageHandler(w, r,
				[]apiBackupInfo{{Name: "snap-1.sqlite", Size: 1024, CreatedAt: "2026-12-01T00:00:00Z"}},
				[]apiBackupInfo{{Name: "snap-2.sqlite", Size: 2048, CreatedAt: "2026-12-02T00:00:00Z"}},
			)
		case "/snowy/api/v1/webhooks":
			pageHandler(w, r,
				[]apiWebhook{{Name: "wh-1", ARN: "arn:1", URL: &whURL, Enabled: true, CreatedAt: "2026-12-01T00:00:00Z"}},
				[]apiWebhook{{Name: "wh-2", ARN: "arn:2", URL: &whURL, Enabled: false, CreatedAt: "2026-12-02T00:00:00Z"}},
			)
		case "/snowy/api/v1/webhooks/alerts/deliveries":
			pageHandler(w, r,
				[]apiWebhookDelivery{{DeliveryID: "del-1", Bucket: "docs", EventName: "ObjectCreated:Put", ObjectKey: "a.txt", Status: "succeeded", Attempts: 1, LastHTTPStatus: 200, CreatedAt: "2026-12-01T00:00:00Z", LastAttemptAt: "2026-12-01T00:00:01Z"}},
				[]apiWebhookDelivery{{DeliveryID: "del-2", Bucket: "docs", EventName: "ObjectCreated:Put", ObjectKey: "b.txt", Status: "succeeded", Attempts: 1, LastHTTPStatus: 200, CreatedAt: "2026-12-02T00:00:00Z", LastAttemptAt: "2026-12-02T00:00:01Z"}},
			)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, resetCounts, getCount
}

func assertPaginatedCommand(t *testing.T, name, path string, args []string, resetCounts func(), getCount func(string) int) {
	t.Helper()

	// 1. Default auto-paginates both pages into bare JSON array.
	resetCounts()
	res := execCLI(nil, append(slices.Clone(args), "-o", "json")...)
	var all []map[string]any
	if res.Code != ExitOK || json.Unmarshal([]byte(res.Stdout), &all) != nil || len(all) != 2 {
		t.Fatalf("%s auto-paginate = (%+v, len=%d)", name, res, len(all))
	}
	if cAll := getCount(path); cAll != 2 {
		t.Fatalf("%s auto-paginate requests = %d, want 2", name, cAll)
	}

	// 2. --limit 1 fetches a single page and emits {items, next_cursor}.
	resetCounts()
	res = execCLI(nil, append(slices.Clone(args), "--limit", "1", "-o", "json")...)
	var page struct {
		Items      []map[string]any `json:"items"`
		NextCursor string           `json:"next_cursor"`
	}
	if res.Code != ExitOK || json.Unmarshal([]byte(res.Stdout), &page) != nil || len(page.Items) != 1 || page.NextCursor != "c2" {
		t.Fatalf("%s --limit 1 -o json = (%+v, parsed=%+v)", name, res, page)
	}
	if cOne := getCount(path); cOne != 1 {
		t.Fatalf("%s single-page requests = %d, want 1", name, cOne)
	}

	// 3. --cursor c2 -o yaml fetches page 2 and omits empty next_cursor.
	res = execCLI(nil, append(slices.Clone(args), "--cursor", "c2", "-o", "yaml")...)
	var yamlPage struct {
		Items      []map[string]any `yaml:"items"`
		NextCursor string           `yaml:"next_cursor"`
	}
	if res.Code != ExitOK || yaml.Unmarshal([]byte(res.Stdout), &yamlPage) != nil || len(yamlPage.Items) != 1 || yamlPage.NextCursor != "" {
		t.Fatalf("%s --cursor c2 -o yaml = (%+v, parsed=%+v)", name, res, yamlPage)
	}

	// 4. Table mode prints Next cursor hint on stderr; -q suppresses hint.
	res = execCLI(nil, append(slices.Clone(args), "--limit", "1")...)
	if res.Code != ExitOK || !strings.Contains(res.Stderr, "Next cursor: c2") {
		t.Fatalf("%s table pagination hint = %+v", name, res)
	}
	res = execCLI(nil, append(slices.Clone(args), "--limit", "1", "-q")...)
	if res.Code != ExitOK || res.Stderr != "" || strings.TrimSpace(res.Stdout) == "" {
		t.Fatalf("%s table quiet single-page = %+v", name, res)
	}

	// 5. Invalid --limit returns ExitUsage (2).
	for _, bad := range []string{"0", "-5", "1001"} {
		if res := execCLI(nil, append(slices.Clone(args), "--limit", bad)...); res.Code != ExitUsage {
			t.Fatalf("%s --limit %s = %+v, want ExitUsage", name, bad, res)
		}
	}
}

func TestControlPlaneUniformPaginationAcrossAll8Commands(t *testing.T) {
	isolateHome(t)
	srv, resetCounts, getCount := startMockPaginatedControlPlaneServer(t)

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "test-tok")

	commands := []struct {
		name string
		path string
		args []string
	}{
		{"user list", "/snowy/api/v1/users", []string{"user", "list"}},
		{"key list", "/snowy/api/v1/keys", []string{"key", "list"}},
		{"token list", "/snowy/api/v1/auth/tokens", []string{"token", "list"}},
		{"bucket list", "/snowy/api/v1/buckets", []string{"bucket", "list"}},
		{"bucket grant list", "/snowy/api/v1/buckets/docs/grants", []string{"bucket", "grant", "list", "docs"}},
		{"backup list", "/snowy/api/v1/backups", []string{"backup", "list"}},
		{"webhook list", "/snowy/api/v1/webhooks", []string{"webhook", "list"}},
		{"webhook deliveries", "/snowy/api/v1/webhooks/alerts/deliveries", []string{"webhook", "deliveries", "alerts"}},
	}

	for _, tc := range commands {
		t.Run(tc.name, func(t *testing.T) {
			assertPaginatedCommand(t, tc.name, tc.path, tc.args, resetCounts, getCount)
		})
	}
}

func TestMetricsAndOpenAPICommandsLive(t *testing.T) {
	// 1. Default auth-protected metrics + public openapi against a live server.
	env := startLiveCLIEnv(t, tests.WithDev(true))
	env.SetEnv(t)

	// Authenticated `snowy metrics` succeeds in table, -q, -o json, and -o yaml.
	res := execCLI(nil, "metrics")
	if res.Code != ExitOK || !strings.Contains(res.Stdout, "# HELP") || !strings.Contains(res.Stdout, "snowy_") {
		t.Fatalf("metrics table = %+v", res)
	}
	resQ := execCLI(nil, "metrics", "-q")
	if resQ.Code != ExitOK || strings.TrimSpace(resQ.Stdout) == "" || strings.Contains(resQ.Stdout, "# HELP") {
		t.Fatalf("metrics -q = %+v", resQ)
	}
	resJSON := execCLI(nil, "metrics", "-o", "json")
	var mJSON apiMetricsOutput
	if resJSON.Code != ExitOK || json.Unmarshal([]byte(resJSON.Stdout), &mJSON) != nil || !strings.Contains(mJSON.Metrics, "snowy_") || mJSON.ContentType == "" {
		t.Fatalf("metrics -o json = (%+v, parsed=%+v)", resJSON, mJSON)
	}
	resYAML := execCLI(nil, "metrics", "-o", "yaml")
	var mYAML apiMetricsOutput
	if resYAML.Code != ExitOK || yaml.Unmarshal([]byte(resYAML.Stdout), &mYAML) != nil || !strings.Contains(mYAML.Metrics, "snowy_") {
		t.Fatalf("metrics -o yaml = (%+v, parsed=%+v)", resYAML, mYAML)
	}

	// Unauthenticated `snowy metrics --token=` returns ExitAuth (3).
	if res := execCLI(nil, "metrics", "--token="); res.Code != ExitAuth {
		t.Fatalf("unauthenticated metrics = %+v, want ExitAuth (3)", res)
	}

	// `snowy openapi` works without token in table, -q, -o json, and -o yaml.
	for _, args := range [][]string{
		{"openapi", "--token="},
		{"openapi", "--token=", "-o", "json"},
		{"openapi", "--token=", "-q"},
	} {
		oa := execCLI(nil, args...)
		var doc map[string]any
		if oa.Code != ExitOK || json.Unmarshal([]byte(oa.Stdout), &doc) != nil || doc["openapi"] == nil {
			t.Fatalf("%v = %+v", args, oa)
		}
		if slices.Contains(args, "-q") && strings.Count(strings.TrimSpace(oa.Stdout), "\n") != 0 {
			t.Fatalf("openapi -q should be compact single-line JSON: %q", oa.Stdout)
		}
	}
	oaYAML := execCLI(nil, "openapi", "--token=", "-o", "yaml")
	var docYAML map[string]any
	if oaYAML.Code != ExitOK || yaml.Unmarshal([]byte(oaYAML.Stdout), &docYAML) != nil || docYAML["openapi"] == nil {
		t.Fatalf("openapi -o yaml = %+v", oaYAML)
	}

	// 2. Public metrics server (`--metrics-public`) works without a token.
	pubEnv := startLiveCLIEnv(t, tests.WithDev(true), tests.WithConfig(func(cfg *server.Config) {
		cfg.Telemetry.MetricsPublic = true
	}))
	pubRes := execCLI(nil, "metrics", "--addr", pubEnv.BaseURL, "--profile", "", "--token=")
	if pubRes.Code != ExitOK || !strings.Contains(pubRes.Stdout, "snowy_") {
		t.Fatalf("public metrics without token = %+v", pubRes)
	}
}

func assertProfileEnvExports(t *testing.T, trickyToken string) {
	t.Helper()

	envSnowy := execCLI(nil, "profile", "env")
	if envSnowy.Code != ExitOK ||
		!strings.Contains(envSnowy.Stdout, "export SNOWY_ADDR='https://s3.prod.example'\n") ||
		!strings.Contains(envSnowy.Stdout, "export SNOWY_INSECURE='true'\n") ||
		!strings.Contains(envSnowy.Stdout, `export SNOWY_TOKEN='tok'\''with $dollar`) {
		t.Fatalf("profile env snowy = %+v", envSnowy)
	}
	if shPath, err := exec.LookPath("sh"); err == nil {
		shCmd := exec.CommandContext(t.Context(), shPath, "-c", envSnowy.Stdout+`printf '%s' "$SNOWY_TOKEN"`) //nolint:gosec // G204: POSIX shell round-trip verification in test
		out, err := shCmd.Output()
		if err != nil || string(out) != trickyToken {
			t.Fatalf("POSIX sh round-trip of SNOWY_TOKEN = (%q, %v), want %q", string(out), err, trickyToken)
		}
	}

	envAWS := execCLI(nil, "profile", "env", "prod", "--format", "aws")
	for _, want := range []string{
		"export AWS_ENDPOINT_URL='https://s3.prod.example'\n",
		"export AWS_ACCESS_KEY_ID='SNOWYAK1'\n",
		`export AWS_SECRET_ACCESS_KEY='sec'\''ret$key'`,
		"export AWS_SESSION_TOKEN='sess-1'\n",
	} {
		if envAWS.Code != ExitOK || !strings.Contains(envAWS.Stdout, want) {
			t.Fatalf("profile env aws missing %q: %+v", want, envAWS)
		}
	}
	if strings.Contains(envAWS.Stdout, "SNOWY_TOKEN") {
		t.Fatalf("aws format leaked SNOWY_TOKEN: %s", envAWS.Stdout)
	}

	envAWSJSON := execCLI(nil, "profile", "env", "--format", "aws", "-o", "json")
	var awsMap map[string]string
	if envAWSJSON.Code != ExitOK || json.Unmarshal([]byte(envAWSJSON.Stdout), &awsMap) != nil || awsMap["AWS_ACCESS_KEY_ID"] != "SNOWYAK1" || awsMap["AWS_SECRET_ACCESS_KEY"] != "sec'ret$key" {
		t.Fatalf("profile env --format aws -o json = (%+v, parsed=%+v)", envAWSJSON, awsMap)
	}
	if res := execCLI(nil, "profile", "env", "--format", "bogus"); res.Code != ExitUsage {
		t.Fatalf("profile env --format bogus = %+v, want ExitUsage", res)
	}
	if comp := execCLI(nil, "__complete", "profile", "env", "--format", ""); comp.Code != ExitOK || !strings.Contains(comp.Stdout, "aws") || !strings.Contains(comp.Stdout, "snowy") {
		t.Fatalf("__complete profile env --format = %+v", comp)
	}
}

func TestProfileErgonomicsAndEnvOverrides(t *testing.T) {
	isolateHome(t)

	// 1. SNOWY_PROFILES_FILE overrides profiles.yaml location completely.
	customFile := filepath.Join(t.TempDir(), "custom", "my-profiles.yaml")
	t.Setenv("SNOWY_PROFILES_FILE", customFile)

	// No active profile -> profile current & profile get fail with ExitNotFound (4).
	if res := execCLI(nil, "profile", "current"); res.Code != ExitNotFound {
		t.Fatalf("profile current (none) = %+v, want ExitNotFound", res)
	}
	if res := execCLI(nil, "profile", "get"); res.Code != ExitNotFound {
		t.Fatalf("profile get (none) = %+v, want ExitNotFound", res)
	}

	// Create a profile with tricky POSIX shell characters in secrets.
	trickyToken := "tok'with $dollar `tick` and space"
	if res := execCLI(nil, "profile", "create", "prod",
		"--addr", "https://s3.prod.example",
		"--token", trickyToken,
		"--access-key", "SNOWYAK1",
		"--secret-key", "sec'ret$key",
		"--session-token", "sess-1",
		"--ca-cert", "/etc/ssl/ca.pem",
		"--insecure",
		"--use",
	); res.Code != ExitOK {
		t.Fatalf("profile create prod = %+v", res)
	}
	if _, err := os.Stat(customFile); err != nil {
		t.Fatalf("expected SNOWY_PROFILES_FILE %s to exist: %v", customFile, err)
	}

	// 2. `profile get` (no arg) resolves active profile.
	if res := execCLI(nil, "profile", "get"); res.Code != ExitOK || !strings.Contains(res.Stdout, "prod") || !strings.Contains(res.Stdout, "https://s3.prod.example") {
		t.Fatalf("profile get (active) = %+v", res)
	}
	if res := execCLI(nil, "profile", "get", "-q"); res.Code != ExitOK || strings.TrimSpace(res.Stdout) != "prod" {
		t.Fatalf("profile get -q = %+v", res)
	}

	// 3. `profile current` table, -q, json.
	if res := execCLI(nil, "profile", "current"); res.Code != ExitOK || strings.TrimSpace(res.Stdout) != "prod" {
		t.Fatalf("profile current = %+v", res)
	}
	resCurJSON := execCLI(nil, "profile", "current", "-o", "json")
	var curOut profileCurrentOutput
	if resCurJSON.Code != ExitOK || json.Unmarshal([]byte(resCurJSON.Stdout), &curOut) != nil || curOut.Profile != "prod" || curOut.Addr != "https://s3.prod.example" {
		t.Fatalf("profile current -o json = (%+v, parsed=%+v)", resCurJSON, curOut)
	}

	// 4. `profile env` snowy & aws formats, shell-safe quoting, and JSON/YAML.
	assertProfileEnvExports(t, trickyToken)

	// 5. Explicit `--profile ""` bypasses active profile completely.
	bypassRes := execCLI(nil, "status", "--profile", "")
	if bypassRes.Code != ExitUsage || !strings.Contains(bypassRes.Stderr, "server address is required") {
		t.Fatalf("--profile '' bypass = %+v, want server address required (not prod addr)", bypassRes)
	}

	// 6. SNOWY_QUIET=1 defaults -q, and --quiet=false overrides it.
	t.Setenv("SNOWY_QUIET", "1")
	if res := execCLI(nil, "version"); res.Code != ExitOK || strings.Contains(res.Stdout, "snowy ") {
		t.Fatalf("SNOWY_QUIET=1 version = %+v", res)
	}
	if res := execCLI(nil, "version", "--quiet=false"); res.Code != ExitOK || !strings.Contains(res.Stdout, "snowy ") {
		t.Fatalf("SNOWY_QUIET=1 version --quiet=false = %+v", res)
	}
	if res := execCLI(nil, "profile", "list"); res.Code != ExitOK || strings.TrimSpace(res.Stdout) != "prod" {
		t.Fatalf("SNOWY_QUIET=1 profile list = %+v", res)
	}
	t.Setenv("SNOWY_QUIET", "not-a-bool")
	if res := execCLI(nil, "profile", "list"); res.Code != ExitUsage {
		t.Fatalf("invalid SNOWY_QUIET = %+v, want ExitUsage", res)
	}
}

func TestNonArgvSecretInputsAndTTYPrompt(t *testing.T) {
	isolateHome(t)

	var (
		mu             sync.Mutex
		lastCreatePass string
		lastUpdatePass string
		lastInitSetup  string
		lastInitPass   string
		lastLoginPass  string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/users":
			lastCreatePass, _ = body["password"].(string)
			_ = json.NewEncoder(w).Encode(apiUser{ID: 1, Username: body["username"].(string), Kind: "human", Role: "member"})
		case r.Method == http.MethodPatch && r.URL.Path == "/snowy/api/v1/users/alice":
			lastUpdatePass, _ = body["password"].(string)
			_ = json.NewEncoder(w).Encode(apiUser{ID: 1, Username: "alice", Kind: "human", Role: "member"})
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/bootstrap":
			lastInitSetup, _ = body["setup_token"].(string)
			lastInitPass, _ = body["password"].(string)
			_ = json.NewEncoder(w).Encode(authSessionResponse{User: apiUser{ID: 1, Username: "admin", Role: "admin"}, Token: "tok-init"})
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/login":
			lastLoginPass, _ = body["password"].(string)
			_ = json.NewEncoder(w).Encode(authSessionResponse{User: apiUser{ID: 1, Username: "alice", Role: "member"}, Token: "tok-login"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "admin-tok")

	tmp := t.TempDir()
	passFile := filepath.Join(tmp, "pass.txt")
	setupFile := filepath.Join(tmp, "setup.txt")
	emptyFile := filepath.Join(tmp, "empty.txt")
	_ = os.WriteFile(passFile, []byte("FilePass!123\n"), 0o600)
	_ = os.WriteFile(setupFile, []byte("  snowy_setup_file_123 \n"), 0o600)
	_ = os.WriteFile(emptyFile, []byte("\n"), 0o600)

	// 1. user create --password-stdin & --password-file & TTY promptSecret.
	if res := execCLI(strings.NewReader("StdinPass!123\n"), "user", "create", "alice", "--kind", "human", "--password-stdin"); res.Code != ExitOK || lastCreatePass != "StdinPass!123" {
		t.Fatalf("user create --password-stdin = (%+v, pass=%q)", res, lastCreatePass)
	}
	if res := execCLI(nil, "user", "create", "alice", "--kind", "human", "--password-file", passFile); res.Code != ExitOK || lastCreatePass != "FilePass!123" {
		t.Fatalf("user create --password-file = (%+v, pass=%q)", res, lastCreatePass)
	}

	origPrompt := promptSecretFn
	t.Cleanup(func() { promptSecretFn = origPrompt })
	promptSecretFn = func(_ *cobra.Command, label string) (string, error) {
		if label != "Password" {
			t.Errorf("unexpected prompt label %q", label)
		}
		return "TTYPass!123", nil
	}
	if res := execCLI(nil, "user", "create", "alice", "--kind", "human"); res.Code != ExitOK || lastCreatePass != "TTYPass!123" {
		t.Fatalf("user create TTY prompt = (%+v, pass=%q)", res, lastCreatePass)
	}
	promptSecretFn = origPrompt

	// Non-TTY without password flags exits 2.
	if res := execCLI(nil, "user", "create", "alice", "--kind", "human"); res.Code != ExitUsage {
		t.Fatalf("user create non-TTY missing password = %+v, want ExitUsage", res)
	}

	// 2. user update --password-stdin & --password-file.
	if res := execCLI(strings.NewReader("UpdStdin!123\n"), "user", "update", "alice", "--password-stdin"); res.Code != ExitOK || lastUpdatePass != "UpdStdin!123" {
		t.Fatalf("user update --password-stdin = (%+v, pass=%q)", res, lastUpdatePass)
	}
	if res := execCLI(nil, "user", "update", "alice", "--password-file", passFile); res.Code != ExitOK || lastUpdatePass != "FilePass!123" {
		t.Fatalf("user update --password-file = (%+v, pass=%q)", res, lastUpdatePass)
	}

	// 3. init --setup-token-file + --password-file & --password-stdin.
	if res := execCLI(nil, "init", "--no-save", "--username", "admin", "--setup-token-file", setupFile, "--password-file", passFile); res.Code != ExitOK ||
		lastInitSetup != "snowy_setup_file_123" || lastInitPass != "FilePass!123" {
		t.Fatalf("init --*-file = (%+v, setup=%q, pass=%q)", res, lastInitSetup, lastInitPass)
	}
	if res := execCLI(strings.NewReader("InitStdin!123\n"), "init", "--no-save", "--username", "admin", "--setup-token-file", setupFile, "--password-stdin"); res.Code != ExitOK ||
		lastInitPass != "InitStdin!123" {
		t.Fatalf("init --password-stdin = (%+v, pass=%q)", res, lastInitPass)
	}

	// 4. login --password-stdin & --password-file.
	if res := execCLI(strings.NewReader("LoginStdin!123\n"), "login", "--no-save", "--username", "alice", "--password-stdin"); res.Code != ExitOK || lastLoginPass != "LoginStdin!123" {
		t.Fatalf("login --password-stdin = (%+v, pass=%q)", res, lastLoginPass)
	}
	if res := execCLI(nil, "login", "--no-save", "--username", "alice", "--password-file", passFile); res.Code != ExitOK || lastLoginPass != "FilePass!123" {
		t.Fatalf("login --password-file = (%+v, pass=%q)", res, lastLoginPass)
	}

	// 5. Mutual exclusion, missing file, empty file, empty stdin all exit 2.
	for _, bad := range [][]string{
		{"user", "create", "alice", "--password", "a", "--password-stdin"},
		{"user", "create", "alice", "--password-stdin", "--password-file", passFile},
		{"user", "create", "alice", "--password-file", filepath.Join(tmp, "missing.txt")},
		{"user", "create", "alice", "--password-file", emptyFile},
		{"user", "create", "alice", "--password-stdin"},
		{"user", "update", "alice", "--password", "a", "--password-file", passFile},
		{"init", "--no-save", "--username", "admin", "--setup-token", "a", "--setup-token-file", setupFile, "--password", "StrongPass!123"},
		{"init", "--no-save", "--username", "admin", "--setup-token-file", emptyFile, "--password", "StrongPass!123"},
		{"login", "--no-save", "--username", "alice", "--password", "a", "--password-file", passFile},
		{"login", "--no-save", "--username", "alice", "--password-file", filepath.Join(tmp, "missing.txt")},
	} {
		if res := execCLI(strings.NewReader(""), bad...); res.Code != ExitUsage {
			t.Fatalf("execCLI(%v) = %+v, want ExitUsage (2)", bad, res)
		}
	}
}

type mockParityCapture struct {
	mu            sync.Mutex
	lastCORS      []storage.CORSRule
	lastPutMeta   json.RawMessage
	lastFilter    json.RawMessage
	deletedKeys   []string
	backupPayload []byte
}

func startMockParityIOServer(t *testing.T) (*httptest.Server, *mockParityCapture) {
	t.Helper()
	capState := &mockParityCapture{
		backupPayload: []byte("SQLite format 3\x00binary-backup-payload\xff\x01\x02"),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capState.mu.Lock()
		defer capState.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/buckets":
			var body struct {
				Name      string             `json:"name"`
				CORSRules []storage.CORSRule `json:"cors_rules"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			capState.lastCORS = body.CORSRules
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(apiBucket{Name: body.Name, StorageType: "cas", AnonymousAccess: "private", CORSRules: body.CORSRules})
		case r.Method == http.MethodPatch && r.URL.Path == "/snowy/api/v1/buckets/docs":
			var body struct {
				CORSRules []storage.CORSRule `json:"cors_rules"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			capState.lastCORS = body.CORSRules
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(apiBucket{Name: "docs", StorageType: "cas", AnonymousAccess: "private", CORSRules: body.CORSRules})
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/buckets/docs/vectors/indexes/default/put":
			var body struct {
				Items []struct {
					Metadata json.RawMessage `json:"metadata"`
				} `json:"items"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.Items) > 0 {
				capState.lastPutMeta = body.Items[0].Metadata
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(apiVectorPutResponse{Upserted: len(body.Items)})
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/buckets/docs/vectors/indexes/default/query":
			var body struct {
				Filter json.RawMessage `json:"filter"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			capState.lastFilter = body.Filter
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(apiVectorQueryResponse{Items: []apiVectorQueryHit{{Key: "doc-1"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/buckets/docs/vectors/indexes/default/delete":
			var body struct {
				Keys []string `json:"keys"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			capState.deletedKeys = append(capState.deletedKeys, body.Keys...)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(apiVectorDeleteResponse{Deleted: len(body.Keys)})
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/backups/snap.sqlite":
			w.Header().Set("Content-Type", "application/vnd.sqlite3")
			_, _ = w.Write(capState.backupPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, capState
}

func TestAtFileJSONBackupStdoutAndVectorDeleteFileParity(t *testing.T) {
	isolateHome(t)
	srv, capState := startMockParityIOServer(t)

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "test-tok")

	tmp := t.TempDir()
	corsJSON := `[{"AllowedMethods":["GET"],"AllowedOrigins":["https://app.example"]}]`
	corsFile := filepath.Join(tmp, "cors.json")
	metaFile := filepath.Join(tmp, "meta.json")
	filterFile := filepath.Join(tmp, "filter.json")
	_ = os.WriteFile(corsFile, []byte(corsJSON), 0o600)
	_ = os.WriteFile(metaFile, []byte(`{"tier":"gold"}`), 0o600)
	_ = os.WriteFile(filterFile, []byte(`{"category":"tax"}`), 0o600)

	// 1. @<path> and @- on bucket create/update --cors.
	if res := execCLI(nil, "bucket", "create", "docs", "--cors", "@"+corsFile); res.Code != ExitOK || len(capState.lastCORS) != 1 || capState.lastCORS[0].AllowedOrigins[0] != "https://app.example" {
		t.Fatalf("bucket create --cors @file = (%+v, cors=%+v)", res, capState.lastCORS)
	}
	if res := execCLI(strings.NewReader(corsJSON), "bucket", "update", "docs", "--cors", "@-"); res.Code != ExitOK || len(capState.lastCORS) != 1 {
		t.Fatalf("bucket update --cors @- = (%+v, cors=%+v)", res, capState.lastCORS)
	}

	// 2. @<path> and @- on bucket vector put --metadata and query --filter.
	if res := execCLI(nil, "bucket", "vector", "put", "docs", "--key", "v1", "--vector", "[1,0]", "--metadata", "@"+metaFile); res.Code != ExitOK || !strings.Contains(string(capState.lastPutMeta), `"gold"`) {
		t.Fatalf("vector put --metadata @file = (%+v, meta=%s)", res, capState.lastPutMeta)
	}
	if res := execCLI(strings.NewReader(`{"tier":"silver"}`), "bucket", "vector", "put", "docs", "--key", "v2", "--vector", "[1,0]", "--metadata", "@-"); res.Code != ExitOK || !strings.Contains(string(capState.lastPutMeta), `"silver"`) {
		t.Fatalf("vector put --metadata @- = (%+v, meta=%s)", res, capState.lastPutMeta)
	}
	if res := execCLI(nil, "bucket", "vector", "query", "docs", "--vector", "[1,0]", "--filter", "@"+filterFile); res.Code != ExitOK || !strings.Contains(string(capState.lastFilter), `"tax"`) {
		t.Fatalf("vector query --filter @file = (%+v, filter=%s)", res, capState.lastFilter)
	}
	if res := execCLI(strings.NewReader(`{"category":"hr"}`), "bucket", "vector", "query", "docs", "--vector", "[1,0]", "--filter", "@-"); res.Code != ExitOK || !strings.Contains(string(capState.lastFilter), `"hr"`) {
		t.Fatalf("vector query --filter @- = (%+v, filter=%s)", res, capState.lastFilter)
	}
	if res := execCLI(strings.NewReader("[1,0]"), "bucket", "vector", "query", "docs", "--vector", "@-", "--filter", "@-"); res.Code != ExitUsage {
		t.Fatalf("vector query double stdin = %+v, want ExitUsage", res)
	}

	assertBackupStdoutAndVectorDeleteFile(t, tmp, capState)
}

func assertBackupStdoutAndVectorDeleteFile(t *testing.T, tmp string, capState *mockParityCapture) {
	t.Helper()

	keysTxt := filepath.Join(tmp, "keys.txt")
	keysJSON := filepath.Join(tmp, "keys.json")
	emptyKeys := filepath.Join(tmp, "empty.txt")
	_ = os.WriteFile(keysTxt, []byte("k1\n\nk2\r\nk3\n"), 0o600)
	_ = os.WriteFile(keysJSON, []byte(`["j1","j2"]`), 0o600)
	_ = os.WriteFile(emptyKeys, []byte("\n\n"), 0o600)

	// 3. backup download <id> - streams raw bytes directly to stdout.
	dlRes := execCLI(nil, "backup", "download", "snap.sqlite", "-")
	if dlRes.Code != ExitOK || !bytes.Equal([]byte(dlRes.Stdout), capState.backupPayload) {
		t.Fatalf("backup download - = (code=%d, len=%d, stderr=%q)", dlRes.Code, len(dlRes.Stdout), dlRes.Stderr)
	}
	for _, fmtName := range []string{"json", "yaml"} {
		if res := execCLI(nil, "backup", "download", "snap.sqlite", "-", "-o", fmtName); res.Code != ExitUsage || res.Stdout != "" {
			t.Fatalf("backup download - -o %s = %+v, want ExitUsage and empty stdout", fmtName, res)
		}
	}

	// 4. bucket vector delete -f <path|-> (newline, JSON array, stdin, and guardrails).
	capState.deletedKeys = nil
	if res := execCLI(nil, "bucket", "vector", "delete", "docs", "-f", keysTxt, "-y"); res.Code != ExitOK || !slices.Equal(capState.deletedKeys, []string{"k1", "k2", "k3"}) {
		t.Fatalf("vector delete -f txt = (%+v, keys=%v)", res, capState.deletedKeys)
	}
	capState.deletedKeys = nil
	if res := execCLI(nil, "bucket", "vector", "delete", "docs", "-f", keysJSON, "-y"); res.Code != ExitOK || !slices.Equal(capState.deletedKeys, []string{"j1", "j2"}) {
		t.Fatalf("vector delete -f json = (%+v, keys=%v)", res, capState.deletedKeys)
	}
	capState.deletedKeys = nil
	if res := execCLI(strings.NewReader("s1\ns2\n"), "bucket", "vector", "delete", "docs", "-f", "-", "-y"); res.Code != ExitOK || !slices.Equal(capState.deletedKeys, []string{"s1", "s2"}) {
		t.Fatalf("vector delete -f - = (%+v, keys=%v)", res, capState.deletedKeys)
	}
	for _, bad := range [][]string{
		{"bucket", "vector", "delete", "docs", "-f", "-"},
		{"bucket", "vector", "delete", "docs", "-f", keysTxt},
		{"bucket", "vector", "delete", "docs", "-f", keysTxt, "--key", "extra", "-y"},
		{"bucket", "vector", "delete", "docs", "-f", emptyKeys, "-y"},
	} {
		if res := execCLI(strings.NewReader("s1\n"), bad...); res.Code != ExitUsage {
			t.Fatalf("execCLI(%v) = %+v, want ExitUsage (2)", bad, res)
		}
	}
}

func TestControlPlaneParityHelpAndCompletions(t *testing.T) {
	t.Parallel()

	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	for _, path := range [][]string{
		{"metrics"},
		{"openapi"},
		{"profile", "current"},
		{"profile", "get"},
		{"profile", "env"},
		{"bucket", "notification", "add"},
		{"bucket", "notification", "remove"},
	} {
		cmd, _, err := root.Find(path)
		if err != nil {
			t.Fatalf("find %v: %v", path, err)
		}
		if len(cmd.Short) == 0 || len(cmd.Short) > 60 {
			t.Errorf("%s Short invalid len=%d: %q", cmd.CommandPath(), len(cmd.Short), cmd.Short)
		}
		if strings.Contains(cmd.Long, "/snowy/api/v1/") {
			t.Errorf("%s Long must not contain raw REST path: %q", cmd.CommandPath(), cmd.Long)
		}
		assertCommandMetadata(t, cmd)
		assertExamplesResolve(t, root, cmd)
	}
}

func TestPR87ReviewGuardrails(t *testing.T) {
	isolateHome(t)

	// 1. Invalid SNOWY_QUIET fails fast with ExitUsage on the S3 path too.
	t.Setenv("SNOWY_QUIET", "banana")
	if res := execCLI(nil, "s3", "ls"); res.Code != ExitUsage {
		t.Fatalf("SNOWY_QUIET=banana s3 ls = %+v, want ExitUsage (2)", res)
	}
	t.Setenv("SNOWY_QUIET", "")

	// 2. Pagination stderr hint sanitizes ANSI escapes in server-returned next_cursor.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{"id": 1, "username": "alice", "kind": "human", "role": "admin", "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"},
			},
			"next_cursor": "cur\x1b[31mevil\x1b[0m",
		})
	}))
	defer srv.Close()
	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "snowy_tok_test")

	res := execCLI(nil, "user", "list", "--limit", "1")
	if res.Code != ExitOK {
		t.Fatalf("user list --limit 1 = %+v", res)
	}
	if strings.Contains(res.Stderr, "\x1b") || !strings.Contains(res.Stderr, "Next cursor: curevil") {
		t.Fatalf("expected sanitized Next cursor on stderr, got %q", res.Stderr)
	}
}
