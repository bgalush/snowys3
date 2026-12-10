package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func TestRootHelpGroupsAndCommandMetadataHygiene(t *testing.T) {
	t.Parallel()

	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)

	wantGroups := []struct {
		id    string
		title string
	}{
		{groupServer, "Server & Maintenance:"},
		{groupAuth, "Auth & Profiles:"},
		{groupControl, "Control Plane:"},
		{groupS3, "S3 Data Plane:"},
		{groupUtilities, "Utilities:"},
	}
	groups := root.Groups()
	if len(groups) != len(wantGroups) {
		t.Fatalf("root groups count = %d, want %d", len(groups), len(wantGroups))
	}
	for i, wg := range wantGroups {
		if groups[i].ID != wg.id || groups[i].Title != wg.title {
			t.Fatalf("group[%d] = (%q, %q), want (%q, %q)", i, groups[i].ID, groups[i].Title, wg.id, wg.title)
		}
	}

	wantCmdGroup := map[string]string{
		"serve":       groupServer,
		"restore":     groupServer,
		"healthcheck": groupServer,
		"encryption":  groupServer,
		"audit":       groupServer,
		"init":        groupAuth,
		"login":       groupAuth,
		"logout":      groupAuth,
		"whoami":      groupAuth,
		"profile":     groupAuth,
		"status":      groupControl,
		"bucket":      groupControl,
		"user":        groupControl,
		"key":         groupControl,
		"token":       groupControl,
		"backup":      groupControl,
		"webhook":     groupControl,
		"s3":          groupS3,
		"completion":  groupUtilities,
		"version":     groupUtilities,
	}

	for _, c := range root.Commands() {
		if c.Hidden || c.Name() == "help" {
			continue
		}
		if c.Name() == "rotate-key" {
			t.Fatal("legacy top-level rotate-key command must be removed")
		}
		want, ok := wantCmdGroup[c.Name()]
		if !ok {
			t.Fatalf("unexpected top-level command %q", c.Name())
		}
		if c.GroupID != want {
			t.Errorf("command %q GroupID = %q, want %q", c.Name(), c.GroupID, want)
		}
	}

	// Verify `s3` keeps strictly its 8 verbs.
	s3Cmd, _, err := root.Find([]string{"s3"})
	if err != nil {
		t.Fatalf("find s3: %v", err)
	}
	var s3Verbs []string
	for _, sub := range s3Cmd.Commands() {
		if !sub.Hidden {
			s3Verbs = append(s3Verbs, sub.Name())
		}
	}
	slices.Sort(s3Verbs)
	wantS3Verbs := []string{"cp", "lock", "ls", "mv", "presign", "rm", "stat", "tag"}
	if !slices.Equal(s3Verbs, wantS3Verbs) {
		t.Fatalf("s3 verbs = %v, want %v", s3Verbs, wantS3Verbs)
	}

	// Verify normalized `completion` Use string.
	compCmd, _, err := root.Find([]string{"completion"})
	if err != nil {
		t.Fatalf("find completion: %v", err)
	}
	if compCmd.Use != "completion <bash|zsh|fish>" {
		t.Fatalf("completion Use = %q, want %q", compCmd.Use, "completion <bash|zsh|fish>")
	}

	// Walk every visible command recursively and assert Short, Long, Example, clean Use, and rm/delete aliases.
	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		if cmd.Hidden || cmd.Name() == "help" {
			return
		}
		path := cmd.CommandPath()
		if strings.TrimSpace(cmd.Short) == "" {
			t.Errorf("%s: missing Short", path)
		}
		if strings.TrimSpace(cmd.Long) == "" {
			t.Errorf("%s: missing Long", path)
		}
		if strings.TrimSpace(cmd.Example) == "" {
			t.Errorf("%s: missing Example", path)
		}
		if strings.Contains(cmd.Use, "--") {
			t.Errorf("%s: Use must not embed flags: %q", path, cmd.Use)
		}
		if cmd.Name() == "delete" && !slices.Contains(cmd.Aliases, "rm") {
			t.Errorf("%s: delete command missing 'rm' alias", path)
		}
		if cmd.Name() == "rm" && !slices.Contains(cmd.Aliases, "delete") {
			t.Errorf("%s: rm command missing 'delete' alias", path)
		}
		for _, sub := range cmd.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

func TestStructuredExitCodesAndJSONErrorEnvelope(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	t.Setenv("SNOWY_TOKEN", env.adminTok)
	env.createBucket("existing-bkt")

	// 1. ExitUsage (2) on unknown command & invalid output format + JSON envelope via -o json and SNOWY_OUTPUT=json.
	stdout, stderr, code := execRootCmd(nil, "does-not-exist", "-o", "json")
	if code != ExitUsage {
		t.Fatalf("unknown cmd exit = %d, want %d (stderr=%q)", code, ExitUsage, stderr)
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout on error, got %q", stdout)
	}
	var envErr struct {
		Error struct {
			Code    string         `json:"code"`
			Status  int            `json:"status"`
			Message string         `json:"message"`
			Errors  map[string]any `json:"errors"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(stderr), &envErr); err != nil {
		t.Fatalf("expected valid JSON error envelope on stderr, got %q: %v", stderr, err)
	}
	if envErr.Error.Code != "invalid_usage" || !strings.Contains(envErr.Error.Message, "does-not-exist") {
		t.Fatalf("unexpected JSON error envelope: %+v", envErr)
	}

	// SNOWY_OUTPUT=json activates JSON error envelope even without -o json.
	t.Setenv("SNOWY_OUTPUT", "json")
	_, stderr, code = execRootCmd(nil, "bucket", "get", "missing-bkt")
	if code != ExitNotFound {
		t.Fatalf("missing bucket exit = %d, want %d (stderr=%q)", code, ExitNotFound, stderr)
	}
	envErr = struct {
		Error struct {
			Code    string         `json:"code"`
			Status  int            `json:"status"`
			Message string         `json:"message"`
			Errors  map[string]any `json:"errors"`
		} `json:"error"`
	}{}
	if err := json.Unmarshal([]byte(stderr), &envErr); err != nil {
		t.Fatalf("SNOWY_OUTPUT=json stderr not valid JSON: %q (%v)", stderr, err)
	}
	if envErr.Error.Code != "not_found" || envErr.Error.Status != http.StatusNotFound {
		t.Fatalf("unexpected 404 JSON error: %+v", envErr)
	}

	// 2. ExitConflict (5) on duplicate bucket creation (409).
	_, stderr, code = execRootCmd(nil, "bucket", "create", "existing-bkt")
	if code != ExitConflict {
		t.Fatalf("duplicate bucket exit = %d, want %d (stderr=%q)", code, ExitConflict, stderr)
	}
	if !strings.Contains(stderr, `"code": "conflict"`) || !strings.Contains(stderr, `"status": 409`) {
		t.Fatalf("unexpected 409 JSON error: %s", stderr)
	}

	// 3. ExitAuth (3) on missing token and invalid token (401).
	t.Setenv("SNOWY_TOKEN", "")
	_, stderr, code = execRootCmd(nil, "bucket", "list")
	if code != ExitAuth {
		t.Fatalf("missing token exit = %d, want %d (stderr=%q)", code, ExitAuth, stderr)
	}
	if !strings.Contains(stderr, `"code": "unauthorized"`) {
		t.Fatalf("unexpected unauthorized JSON error: %s", stderr)
	}

	_, stderr, code = execRootCmd(nil, "bucket", "list", "--token", "not-a-valid-token")
	if code != ExitAuth {
		t.Fatalf("invalid token exit = %d, want %d (stderr=%q)", code, ExitAuth, stderr)
	}
	if !strings.Contains(stderr, `"status": 401`) {
		t.Fatalf("unexpected 401 JSON error: %s", stderr)
	}

	// 4. ExitUsage (2) on 422 validation error includes field errors map.
	t.Setenv("SNOWY_TOKEN", env.adminTok)
	_, stderr, code = execRootCmd(nil, "bucket", "create", "INVALID_UPPERCASE_BUCKET")
	if code != ExitUsage {
		t.Fatalf("422 bucket create exit = %d, want %d (stderr=%q)", code, ExitUsage, stderr)
	}
	if !strings.Contains(stderr, `"status": 422`) {
		t.Fatalf("unexpected 422 JSON error: %s", stderr)
	}

	// 5. ExitError (1) on HTTP 500 server error.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	}))
	defer errSrv.Close()
	_, stderr, code = execRootCmd(nil, "status", "--addr", errSrv.URL, "--token", "tok")
	if code != ExitGeneral {
		t.Fatalf("500 status exit = %d, want %d (stderr=%q)", code, ExitGeneral, stderr)
	}
	if !strings.Contains(stderr, `"status": 500`) {
		t.Fatalf("unexpected 500 JSON error: %s", stderr)
	}
}

func TestUniformOutputAndQuietMode(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	t.Setenv("SNOWY_TOKEN", env.adminTok)
	env.createBucket("out-bkt")

	// 1. version -o json, -o yaml, -q
	out, errOut, code := execRootCmd(nil, "version", "-o", "json")
	if code != 0 {
		t.Fatalf("version -o json exited %d: %s", code, errOut)
	}
	var ver map[string]string
	if err := json.Unmarshal([]byte(out), &ver); err != nil || ver["version"] == "" {
		t.Fatalf("unexpected version json: %q (err=%v)", out, err)
	}
	out, errOut, code = execRootCmd(nil, "version", "-o", "yaml")
	if code != 0 {
		t.Fatalf("version -o yaml exited %d: %s", code, errOut)
	}
	var verYAML map[string]string
	if err := yaml.Unmarshal([]byte(out), &verYAML); err != nil || verYAML["version"] == "" {
		t.Fatalf("unexpected version yaml: %q (err=%v)", out, err)
	}
	out, errOut, code = execRootCmd(nil, "version", "-q")
	if code != 0 || strings.Contains(out, "snowy ") {
		t.Fatalf("version -q = (%d, %q, %q), want bare version string", code, out, errOut)
	}

	// 2. healthcheck -o json, -o yaml, -q
	out, errOut, code = execRootCmd(nil, "healthcheck", "--url", env.baseURL, "-o", "json")
	if code != 0 {
		t.Fatalf("healthcheck -o json exited %d: %s", code, errOut)
	}
	var hc map[string]any
	if err := json.Unmarshal([]byte(out), &hc); err != nil || hc["status"] != "ok" {
		t.Fatalf("unexpected healthcheck json: %q (err=%v)", out, err)
	}
	out, errOut, code = execRootCmd(nil, "healthcheck", "--url", env.baseURL, "-q")
	if code != 0 || out != "" {
		t.Fatalf("healthcheck -q = (%d, %q, %q), want silent stdout", code, out, errOut)
	}

	// 3. audit hash -o json, -q, SNOWY_OUTPUT=json, and --json rejected.
	testMasterKey := strings.Repeat("a", 64)
	out, errOut, code = execRootCmd(nil, "audit", "hash", "alice@example.com", "--master-key", testMasterKey, "-o", "json")
	if code != 0 {
		t.Fatalf("audit hash -o json exited %d: %s", code, errOut)
	}
	var ah map[string]string
	if err := json.Unmarshal([]byte(out), &ah); err != nil || !strings.HasPrefix(ah["hash"], "hmac-sha256:") {
		t.Fatalf("unexpected audit hash json: %q (err=%v)", out, err)
	}
	out, errOut, code = execRootCmd(nil, "audit", "hash", "alice@example.com", "--master-key", testMasterKey, "-q")
	if code != 0 || !strings.HasPrefix(strings.TrimSpace(out), "hmac-sha256:") || strings.Contains(out, "HASH") {
		t.Fatalf("audit hash -q = (%d, %q, %q), want bare hmac-sha256 hash", code, out, errOut)
	}
	_, _, code = execRootCmd(nil, "audit", "hash", "--json", "--master-key", testMasterKey, "alice@example.com")
	if code != ExitUsage {
		t.Fatalf("audit hash --json exit = %d, want %d", code, ExitUsage)
	}

	// 4. s3 cp|mv|rm|presign -o json and -q.
	out, errOut, code = execRootCmd(strings.NewReader("hello"), "s3", "cp", "-", "s3://out-bkt/a.txt", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 cp -o json exited %d: %s", code, errOut)
	}
	var cpRes map[string]any
	if err := json.Unmarshal([]byte(out), &cpRes); err != nil || cpRes["destination"] != "s3://out-bkt/a.txt" {
		t.Fatalf("unexpected s3 cp json: %q (err=%v)", out, err)
	}

	out, errOut, code = execRootCmd(nil, "s3", "mv", "s3://out-bkt/a.txt", "s3://out-bkt/b.txt", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 mv -o json exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, `"destination": "s3://out-bkt/b.txt"`) {
		t.Fatalf("unexpected s3 mv json: %s", out)
	}

	out, errOut, code = execRootCmd(nil, "s3", "presign", "s3://out-bkt/b.txt", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 presign -o json exited %d: %s", code, errOut)
	}
	var preRes map[string]any
	if err := json.Unmarshal([]byte(out), &preRes); err != nil || preRes["method"] != "GET" || preRes["url"] == "" {
		t.Fatalf("unexpected s3 presign json: %q (err=%v)", out, err)
	}

	out, errOut, code = execRootCmd(nil, "s3", "ls", "s3://out-bkt/", "-q")
	if code != 0 || strings.TrimSpace(out) != "b.txt" {
		t.Fatalf("s3 ls -q = (%d, %q, %q), want 'b.txt'", code, out, errOut)
	}

	out, errOut, code = execRootCmd(nil, "s3", "rm", "s3://out-bkt/b.txt", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 rm -o json exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, `"key": "b.txt"`) {
		t.Fatalf("unexpected s3 rm json: %s", out)
	}

	// 5. bucket notification get empty notice goes to stderr, suppressed by -q.
	out, errOut, code = execRootCmd(nil, "bucket", "notification", "get", "out-bkt")
	if code != 0 || out != "" || !strings.Contains(errOut, "No event notification") {
		t.Fatalf("bucket notification get empty = (%d, out=%q, err=%q), want stderr notice", code, out, errOut)
	}
	out, errOut, code = execRootCmd(nil, "bucket", "notification", "get", "out-bkt", "-q")
	if code != 0 || out != "" || errOut != "" {
		t.Fatalf("bucket notification get -q empty = (%d, out=%q, err=%q), want silence", code, out, errOut)
	}

	// 6. bucket list -q outputs bare bucket names only.
	out, errOut, code = execRootCmd(nil, "bucket", "list", "-q")
	if code != 0 || strings.TrimSpace(out) != "out-bkt" {
		t.Fatalf("bucket list -q = (%d, %q, %q), want 'out-bkt'", code, out, errOut)
	}
}

func TestProfileCreateUpdateClearAndLoginTLSNonPersistence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("SNOWY_PROFILE", "")
	t.Setenv("SNOWY_ADDR", "")
	t.Setenv("SNOWY_TOKEN", "")

	// 1. profile create succeeds; duplicate fails with ExitConflict (5).
	_, errOut, code := execRootCmd(nil, "profile", "create", "prod",
		"--addr", "https://s3.prod.example",
		"--token", "tok-1",
		"--access-key", "AK1",
		"--secret-key", "SK1",
		"--session-token", "ST1",
		"--ca-cert", "/tmp/ca.pem",
		"--insecure",
	)
	if code != 0 {
		t.Fatalf("profile create prod exited %d: %s", code, errOut)
	}
	_, _, code = execRootCmd(nil, "profile", "create", "prod", "--addr", "https://dup.example")
	if code != ExitConflict {
		t.Fatalf("duplicate profile create exited %d, want %d", code, ExitConflict)
	}

	// 2. profile update on missing profile fails with ExitNotFound (4).
	_, _, code = execRootCmd(nil, "profile", "update", "missing", "--addr", "http://127.0.0.1:9000")
	if code != ExitNotFound {
		t.Fatalf("profile update missing exited %d, want %d", code, ExitNotFound)
	}

	// 3. profile update with --clear-* removes specified fields cleanly.
	_, errOut, code = execRootCmd(nil, "profile", "update", "prod",
		"--clear-token",
		"--clear-access-key",
		"--clear-secret-key",
		"--clear-session-token",
		"--clear-ca-cert",
		"--insecure=false",
	)
	if code != 0 {
		t.Fatalf("profile update --clear-* exited %d: %s", code, errOut)
	}
	pf, err := LoadProfiles(os.LookupEnv)
	if err != nil {
		t.Fatalf("LoadProfiles: %v", err)
	}
	got := pf.Profiles["prod"]
	if got.Addr != "https://s3.prod.example" || got.Token != "" || got.AccessKeyID != "" || got.SecretAccessKey != "" || got.SessionToken != "" || got.CACert != "" || got.Insecure {
		t.Fatalf("profile after --clear-* = %+v", got)
	}

	// 4. login with one-off --insecure does NOT persist insecure=true unless --save-tls is passed.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/snowy/api/v1/login" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"sess-tok","user":{"id":1,"username":"admin","role":"admin"}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer tlsSrv.Close()

	_, errOut, code = execRootCmd(nil, "login",
		"--addr", tlsSrv.URL,
		"--profile", "tls-oneoff",
		"--username", "admin",
		"--password", "secret",
		"--insecure",
	)
	if code != 0 {
		t.Fatalf("login --insecure exited %d: %s", code, errOut)
	}
	pf, err = LoadProfiles(os.LookupEnv)
	if err != nil {
		t.Fatalf("LoadProfiles after login: %v", err)
	}
	if pf.Profiles["tls-oneoff"].Insecure {
		t.Fatal("login --insecure without --save-tls must NOT persist insecure=true")
	}

	// With --save-tls, insecure=true IS persisted.
	_, errOut, code = execRootCmd(nil, "login",
		"--addr", tlsSrv.URL,
		"--profile", "tls-saved",
		"--username", "admin",
		"--password", "secret",
		"--insecure",
		"--save-tls",
	)
	if code != 0 {
		t.Fatalf("login --insecure --save-tls exited %d: %s", code, errOut)
	}
	pf, err = LoadProfiles(os.LookupEnv)
	if err != nil {
		t.Fatalf("LoadProfiles after --save-tls: %v", err)
	}
	if !pf.Profiles["tls-saved"].Insecure {
		t.Fatal("login --insecure --save-tls should persist insecure=true")
	}
}

func TestNewCRUDCommandsAndSymmetry(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	t.Setenv("SNOWY_TOKEN", env.adminTok)
	env.createBucket("sym-bkt")

	// 1. user create + user update --disabled / --enabled + mutual exclusion.
	_, errOut, code := execRootCmd(nil, "user", "create", "bob", "--password", "StrongPass!123")
	if code != 0 {
		t.Fatalf("user create bob exited %d: %s", code, errOut)
	}
	out, errOut, code := execRootCmd(nil, "user", "update", "bob", "--disabled", "-o", "json")
	if code != 0 || !strings.Contains(out, `"disabled_at":`) {
		t.Fatalf("user update --disabled = (%d, %q, %q)", code, out, errOut)
	}
	out, errOut, code = execRootCmd(nil, "user", "update", "bob", "--enabled", "-o", "json")
	if code != 0 || strings.Contains(out, `"disabled_at": "20`) {
		t.Fatalf("user update --enabled = (%d, %q, %q)", code, out, errOut)
	}
	_, _, code = execRootCmd(nil, "user", "update", "bob", "--enabled", "--disabled")
	if code != ExitUsage {
		t.Fatalf("user update --enabled --disabled exit = %d, want %d", code, ExitUsage)
	}

	// 2. nested bucket grant list|set|delete (with rm alias & -y guard).
	out, errOut, code = execRootCmd(nil, "bucket", "grant", "set", "sym-bkt", "bob", "--permissions", "read,write", "-o", "json")
	if code != 0 || !strings.Contains(out, `"username": "bob"`) {
		t.Fatalf("bucket grant set = (%d, %q, %q)", code, out, errOut)
	}
	out, errOut, code = execRootCmd(nil, "bucket", "grant", "list", "sym-bkt", "-o", "json")
	if code != 0 || !strings.Contains(out, `"username": "bob"`) {
		t.Fatalf("bucket grant list = (%d, %q, %q)", code, out, errOut)
	}
	_, errOut, code = execRootCmd(nil, "bucket", "grant", "delete", "sym-bkt", "bob")
	if code != ExitUsage || !strings.Contains(errOut, "-y") {
		t.Fatalf("bucket grant delete without -y = (%d, %q)", code, errOut)
	}
	_, errOut, code = execRootCmd(nil, "bucket", "grant", "rm", "sym-bkt", "bob", "-y")
	if code != 0 {
		t.Fatalf("bucket grant rm -y exited %d: %s", code, errOut)
	}

	// 3. token create + token get <token> (and 404 -> ExitNotFound).
	out, errOut, code = execRootCmd(nil, "token", "create", "ci-runner", "-o", "json")
	if code != 0 {
		t.Fatalf("token create exited %d: %s", code, errOut)
	}
	var createdTok struct {
		TokenInfo struct {
			TokenID string `json:"token_id"`
			Name    string `json:"name"`
		} `json:"token_info"`
	}
	if err := json.Unmarshal([]byte(out), &createdTok); err != nil || createdTok.TokenInfo.Name != "ci-runner" {
		t.Fatalf("unexpected token create json: %q", out)
	}
	out, errOut, code = execRootCmd(nil, "token", "get", createdTok.TokenInfo.TokenID, "-o", "json")
	if code != 0 || !strings.Contains(out, `"name": "ci-runner"`) {
		t.Fatalf("token get %s = (%d, %q, %q)", createdTok.TokenInfo.TokenID, code, out, errOut)
	}
	_, _, code = execRootCmd(nil, "token", "get", "nonexistent-token")
	if code != ExitNotFound {
		t.Fatalf("token get missing exit = %d, want %d", code, ExitNotFound)
	}

	// 4. bucket scan --no-wait + bucket scan status <bucket> <run-id> (filetree bucket).
	env.createBucketWithType("ft-scan-bkt", "filetree")
	out, errOut, code = execRootCmd(nil, "bucket", "scan", "ft-scan-bkt", "--no-wait", "-o", "json")
	if code != 0 {
		t.Fatalf("bucket scan --no-wait exited %d: %s", code, errOut)
	}
	var scanRun struct {
		RunID string `json:"run_id"`
	}
	if err := json.Unmarshal([]byte(out), &scanRun); err != nil || scanRun.RunID == "" {
		t.Fatalf("unexpected bucket scan --no-wait json: %q", out)
	}
	out, errOut, code = execRootCmd(nil, "bucket", "scan", "status", "ft-scan-bkt", scanRun.RunID, "-o", "json")
	if code != 0 || !strings.Contains(out, scanRun.RunID) {
		t.Fatalf("bucket scan status = (%d, %q, %q)", code, out, errOut)
	}

	// 5. encryption rotate online vs --offline flag mutual exclusion.
	_, errOut, code = execRootCmd(nil, "encryption", "rotate", "--offline", "--addr", env.baseURL)
	if code != ExitUsage || !strings.Contains(errOut, "cannot be used with --offline") {
		t.Fatalf("encryption rotate --offline --addr = (%d, %q)", code, errOut)
	}
	_, errOut, code = execRootCmd(nil, "encryption", "rotate", "--data-dir", t.TempDir())
	if code != ExitUsage || !strings.Contains(errOut, "requires --offline") {
		t.Fatalf("encryption rotate --data-dir without --offline = (%d, %q)", code, errOut)
	}
}

func TestShellCompletionsEnumAndDynamicResources(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	t.Setenv("SNOWY_TOKEN", env.adminTok)
	env.createBucket("comp-bkt")

	// Create a local profile for local completion checks.
	if _, errOut, code := execRootCmd(nil, "profile", "create", "staging", "--addr", env.baseURL); code != 0 {
		t.Fatalf("profile create staging: %s", errOut)
	}
	if _, errOut, code := execRootCmd(nil, "user", "create", "carol", "--password", "StrongPass!123"); code != 0 {
		t.Fatalf("user create carol: %s", errOut)
	}
	if _, errOut, code := execRootCmd(nil, "token", "create", "deploy-tok"); code != 0 {
		t.Fatalf("token create deploy-tok: %s", errOut)
	}

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"output enum", []string{"__complete", "bucket", "list", "--output", ""}, "json"},
		{"profile flag", []string{"__complete", "bucket", "list", "--profile", "sta"}, "staging"},
		{"profile get arg", []string{"__complete", "profile", "get", "sta"}, "staging"},
		{"bucket type enum", []string{"__complete", "bucket", "create", "b", "--type", ""}, "filetree"},
		{"bucket access enum", []string{"__complete", "bucket", "create", "b", "--access", ""}, "download"},
		{"user role enum", []string{"__complete", "user", "create", "u", "--role", ""}, "admin"},
		{"user kind enum", []string{"__complete", "user", "create", "u", "--kind", ""}, "service"},
		{"presign method enum", []string{"__complete", "s3", "presign", "s3://comp-bkt/a", "--method", ""}, "PUT"},
		{"serve log-level enum", []string{"__complete", "serve", "--log-level", ""}, "debug"},
		{"serve log-format enum", []string{"__complete", "serve", "--log-format", ""}, "json"},
		{"serve audit-level enum", []string{"__complete", "serve", "--audit-level", ""}, "all"},
		{"serve audit-mode enum", []string{"__complete", "serve", "--audit-mode", ""}, "strict"},
		{"serve audit-redact-pii enum", []string{"__complete", "serve", "--audit-redact-pii", ""}, "hmac"},
		{"grant permissions enum", []string{"__complete", "bucket", "grant", "set", "comp-bkt", "carol", "--permissions", ""}, "read"},
		{"healthcheck probe enum", []string{"__complete", "healthcheck", "--probe", ""}, "readyz"},
		{"dynamic bucket arg", []string{"__complete", "bucket", "get", "com"}, "comp-bkt"},
		{"dynamic user arg", []string{"__complete", "user", "get", "car"}, "carol"},
		{"dynamic token arg", []string{"__complete", "token", "get", "dep"}, "deploy-tok"},
		{"dynamic grant user arg", []string{"__complete", "bucket", "grant", "set", "comp-bkt", "car"}, "carol"},
		{"lifecycle get xml output enum", []string{"__complete", "bucket", "lifecycle", "get", "comp-bkt", "--output", ""}, "xml"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var outBuf, errBuf bytes.Buffer
			code := ExecuteContext(t.Context(), tc.args, strings.NewReader(""), &outBuf, &errBuf)
			if code != 0 {
				t.Fatalf("__complete %v exited %d: %s", tc.args, code, errBuf.String())
			}
			if !strings.Contains(outBuf.String(), tc.want) {
				t.Fatalf("__complete %v = %q, want substring %q", tc.args, outBuf.String(), tc.want)
			}
		})
	}
}

func TestOpenCodeReviewRegressions(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	t.Setenv("SNOWY_TOKEN", env.adminTok)
	env.createBucket("q-bkt")

	// 1. `key create -q` preserves both access_key_id and one-time secret_access_key as TSV.
	out, errOut, code := execRootCmd(nil, "key", "create", "quiet-key", "-q")
	if code != 0 {
		t.Fatalf("key create -q exited %d: %s", code, errOut)
	}
	parts := strings.Split(strings.TrimSpace(out), "\t")
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "SNOWY") || len(parts[1]) < 16 {
		t.Fatalf("key create -q = %q, want '<access_key_id>\\t<secret_access_key>'", out)
	}

	// 2. Partial online `encryption rotate -o json` failure emits ONE single valid JSON doc on stderr with error.details.
	partialSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/encryption/rotate" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"message":"1 blob could not be decrypted","rewrapped_blobs":2,"rewrapped_credentials":1,"rewrapped_webhooks":0,"skipped_current":3,"failed_blobs":1,"failed_blob_ids":[42]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer partialSrv.Close()

	stdout, stderr, code := execRootCmd(nil, "encryption", "rotate", "--addr", partialSrv.URL, "--token", "tok", "-o", "json")
	if code != ExitUsage {
		t.Fatalf("partial encryption rotate -o json exit = %d, want %d (stderr=%q)", code, ExitUsage, stderr)
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout on partial rotate error, got %q", stdout)
	}
	var rotErr struct {
		Error struct {
			Code    string                 `json:"code"`
			Status  int                    `json:"status"`
			Message string                 `json:"message"`
			Details encryptionRotateResult `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(stderr), &rotErr); err != nil {
		t.Fatalf("partial encryption rotate -o json stderr is not a single valid JSON doc: %v\nstderr:\n%s", err, stderr)
	}
	if rotErr.Error.Status != http.StatusUnprocessableEntity || rotErr.Error.Details.RewrappedBlobs != 2 || rotErr.Error.Details.FailedBlobs != 1 {
		t.Fatalf("unexpected partial rotation error envelope: %+v", rotErr)
	}

	// 3. `scanOutputFlagArg` handles shorthand clusters (-qo json, -qojson, -qo=json) and end-to-end `-qo json` errors.
	for _, tc := range []struct {
		args   []string
		want   string
		wantOK bool
	}{
		{[]string{"bucket", "get", "x", "-o", "json"}, "json", true},
		{[]string{"bucket", "get", "x", "-o=json"}, "json", true},
		{[]string{"bucket", "get", "x", "-ojson"}, "json", true},
		{[]string{"bucket", "get", "x", "-qo", "json"}, "json", true},
		{[]string{"bucket", "get", "x", "-qo=json"}, "json", true},
		{[]string{"bucket", "get", "x", "-qojson"}, "json", true},
		{[]string{"bucket", "lifecycle", "set", "x", "-f", "foo.json"}, "", false},
		{[]string{"bucket", "get", "x", "--", "-o", "json"}, "", false},
	} {
		got, ok := scanOutputFlagArg(tc.args)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("scanOutputFlagArg(%v) = (%q, %v), want (%q, %v)", tc.args, got, ok, tc.want, tc.wantOK)
		}
	}
	_, stderr, code = execRootCmd(nil, "bucket", "get", "missing-bkt", "-qo", "json")
	if code != ExitNotFound {
		t.Fatalf("bucket get missing -qo json exit = %d, want %d", code, ExitNotFound)
	}
	var qErr map[string]any
	if err := json.Unmarshal([]byte(stderr), &qErr); err != nil {
		t.Fatalf("-qo json error stderr not valid JSON: %v\n%s", err, stderr)
	}

	// 4. `-q` suppresses detail tables on `bucket get` and `s3 stat` while preserving exit codes.
	if _, stderr, code := execRootCmd(strings.NewReader("probe"), "s3", "cp", "-", "s3://q-bkt/item.txt"); code != 0 {
		t.Fatalf("seed s3 object: %d %s", code, stderr)
	}
	out, errOut, code = execRootCmd(nil, "bucket", "get", "q-bkt", "-q")
	if code != 0 || out != "" || errOut != "" {
		t.Fatalf("bucket get -q = (%d, out=%q, err=%q), want silent exit 0", code, out, errOut)
	}
	out, errOut, code = execRootCmd(nil, "s3", "stat", "s3://q-bkt/item.txt", "-q")
	if code != 0 || out != "" || errOut != "" {
		t.Fatalf("s3 stat -q = (%d, out=%q, err=%q), want silent exit 0", code, out, errOut)
	}
	_, _, code = execRootCmd(nil, "s3", "stat", "s3://q-bkt/nope.txt", "-q")
	if code != ExitNotFound {
		t.Fatalf("s3 stat -q missing = %d, want %d", code, ExitNotFound)
	}
}
