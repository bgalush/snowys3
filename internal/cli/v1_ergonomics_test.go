package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func assertCommandMetadata(t *testing.T, cmd *cobra.Command) {
	t.Helper()
	if cmd.Hidden || cmd.Name() == "help" {
		return
	}
	path := cmd.CommandPath()
	if strings.TrimSpace(cmd.Short) == "" || strings.TrimSpace(cmd.Long) == "" || strings.TrimSpace(cmd.Example) == "" {
		t.Errorf("%s: missing Short, Long, or Example", path)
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
		assertCommandMetadata(t, sub)
	}
}

func TestRootHelpGroupsAndCommandMetadataHygiene(t *testing.T) {
	t.Parallel()

	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	wantGroups := []struct{ id, title string }{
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
		"serve": groupServer, "restore": groupServer, "healthcheck": groupServer, "encryption": groupServer, "audit": groupServer,
		"init": groupAuth, "login": groupAuth, "logout": groupAuth, "whoami": groupAuth, "profile": groupAuth,
		"status": groupControl, "metrics": groupControl, "openapi": groupControl, "bucket": groupControl, "user": groupControl, "key": groupControl, "token": groupControl, "backup": groupControl, "webhook": groupControl,
		"s3":         groupS3,
		"completion": groupUtilities, "version": groupUtilities,
	}
	for _, c := range root.Commands() {
		if c.Hidden || c.Name() == "help" {
			continue
		}
		if want, ok := wantCmdGroup[c.Name()]; !ok || c.GroupID != want {
			t.Errorf("command %q GroupID = %q, want %q (known=%v)", c.Name(), c.GroupID, want, ok)
		}
	}

	s3Cmd, _, _ := root.Find([]string{"s3"})
	var s3Verbs []string
	for _, sub := range s3Cmd.Commands() {
		if !sub.Hidden {
			s3Verbs = append(s3Verbs, sub.Name())
		}
	}
	slices.Sort(s3Verbs)
	if !slices.Equal(s3Verbs, []string{"cat", "cp", "lock", "ls", "mb", "multipart", "mv", "presign", "rb", "rm", "stat", "sync", "tag"}) {
		t.Fatalf("s3 verbs = %v", s3Verbs)
	}

	if compCmd, _, _ := root.Find([]string{"completion"}); compCmd.Use != "completion <bash|zsh|fish|powershell>" {
		t.Fatalf("completion Use = %q", compCmd.Use)
	}
	assertCommandMetadata(t, root)
	assertExamplesResolve(t, root, root)
}

func assertExamplesResolve(t *testing.T, root, cmd *cobra.Command) {
	t.Helper()
	for line := range strings.SplitSeq(cmd.Example, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "snowy ") {
			continue
		}
		fields := strings.Fields(trimmed)[1:]
		var path []string
		for _, tok := range fields {
			if strings.HasPrefix(tok, "-") || strings.ContainsAny(tok, "<>|$'\"") || strings.HasPrefix(tok, "s3://") {
				break
			}
			path = append(path, tok)
		}
		if len(path) == 0 {
			continue
		}
		target, _, err := root.Find(path)
		if err != nil || target == nil || target == root {
			t.Errorf("command %q has unresolved Example line %q (parsed path=%v, err=%v)", cmd.CommandPath(), trimmed, path, err)
		}
	}
	for _, sub := range cmd.Commands() {
		if !sub.Hidden {
			assertExamplesResolve(t, root, sub)
		}
	}
}

func assertJSONErrorEnvelope(t *testing.T, res cliResult, wantExit int, wantCode string, wantStatus int) {
	t.Helper()
	if res.Code != wantExit || res.Stdout != "" {
		t.Fatalf("res = (code=%d stdout=%q stderr=%q), want exit %d and empty stdout", res.Code, res.Stdout, res.Stderr, wantExit)
	}
	var envErr struct {
		Error struct {
			Code    string         `json:"code"`
			Status  int            `json:"status"`
			Message string         `json:"message"`
			Errors  map[string]any `json:"errors"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(res.Stderr), &envErr); err != nil {
		t.Fatalf("stderr not valid JSON error envelope: %q (%v)", res.Stderr, err)
	}
	if envErr.Error.Code != wantCode || (wantStatus != 0 && envErr.Error.Status != wantStatus) {
		t.Fatalf("error envelope = %+v, want code=%q status=%d", envErr.Error, wantCode, wantStatus)
	}
}

func TestStructuredExitCodesAndJSONErrorEnvelope(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "existing-bkt", "cas")

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	}))
	defer errSrv.Close()

	// Unknown command with explicit -o json.
	assertJSONErrorEnvelope(t, execCLI(nil, "does-not-exist", "-o", "json"), ExitUsage, "invalid_usage", 0)

	// SNOWY_OUTPUT=json activates JSON error envelopes for all remaining cases.
	t.Setenv("SNOWY_OUTPUT", "json")
	assertJSONErrorEnvelope(t, execCLI(nil, "bucket", "get", "missing-bkt"), ExitNotFound, "not_found", http.StatusNotFound)
	assertJSONErrorEnvelope(t, execCLI(nil, "bucket", "create", "existing-bkt"), ExitConflict, "conflict", http.StatusConflict)
	assertJSONErrorEnvelope(t, execCLI(nil, "bucket", "create", "INVALID_UPPERCASE_BUCKET"), ExitUsage, "validation_error", http.StatusUnprocessableEntity)
	assertJSONErrorEnvelope(t, execCLI(nil, "status", "--addr", errSrv.URL, "--token", "tok"), ExitGeneral, "server_error", http.StatusInternalServerError)

	t.Setenv("SNOWY_TOKEN", "")
	assertJSONErrorEnvelope(t, execCLI(nil, "bucket", "list"), ExitAuth, "unauthorized", 0)
	assertJSONErrorEnvelope(t, execCLI(nil, "bucket", "list", "--token", "not-a-valid-token"), ExitAuth, "unauthorized", http.StatusUnauthorized)
}

func TestUniformOutputAndQuietMode(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "out-bkt", "cas")

	testMasterKey := strings.Repeat("a", 64)

	// Verify version & healthcheck YAML/JSON/quiet contracts.
	var verJSON, verYAML map[string]string
	if res := execCLI(nil, "version", "-o", "json"); res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &verJSON) != nil || verJSON["version"] == "" {
		t.Fatalf("version -o json = %+v", res)
	}
	if res := execCLI(nil, "version", "-o", "yaml"); res.Code != 0 || yaml.Unmarshal([]byte(res.Stdout), &verYAML) != nil || verYAML["version"] == "" {
		t.Fatalf("version -o yaml = %+v", res)
	}
	if res := execCLI(nil, "version", "-q"); res.Code != 0 || strings.Contains(res.Stdout, "snowy ") {
		t.Fatalf("version -q = %+v", res)
	}

	for _, tc := range []struct {
		name       string
		stdin      string
		args       []string
		wantCode   int
		wantOut    string
		wantErr    string
		exactEmpty bool
	}{
		{"healthcheck json", "", []string{"healthcheck", "--url", env.BaseURL, "-o", "json"}, 0, `"status": "ok"`, "", false},
		{"healthcheck quiet", "", []string{"healthcheck", "--url", env.BaseURL, "-q"}, 0, "", "", true},
		{"audit hash json", "", []string{"audit", "hash", "alice@example.com", "--master-key", testMasterKey, "-o", "json"}, 0, `"hmac-sha256:`, "", false},
		{"audit hash quiet", "", []string{"audit", "hash", "alice@example.com", "--master-key", testMasterKey, "-q"}, 0, "hmac-sha256:", "", false},
		{"audit hash --json rejected", "", []string{"audit", "hash", "--json", "--master-key", testMasterKey, "alice@example.com"}, ExitUsage, "", "", false},
		{"s3 cp json", "hello", []string{"s3", "cp", "-", "s3://out-bkt/a.txt", "-o", "json"}, 0, `"destination": "s3://out-bkt/a.txt"`, "", false},
		{"s3 mv json", "", []string{"s3", "mv", "s3://out-bkt/a.txt", "s3://out-bkt/b.txt", "-o", "json"}, 0, `"destination": "s3://out-bkt/b.txt"`, "", false},
		{"s3 presign json", "", []string{"s3", "presign", "s3://out-bkt/b.txt", "-o", "json"}, 0, `"method": "GET"`, "", false},
		{"s3 ls quiet", "", []string{"s3", "ls", "s3://out-bkt/", "-q"}, 0, "b.txt", "", false},
		{"s3 rm json", "", []string{"s3", "rm", "s3://out-bkt/b.txt", "-o", "json"}, 0, `"key": "b.txt"`, "", false},
		{"notification get empty stderr", "", []string{"bucket", "notification", "get", "out-bkt"}, 0, "", "No event notification", false},
		{"notification get empty quiet", "", []string{"bucket", "notification", "get", "out-bkt", "-q"}, 0, "", "", true},
		{"bucket list quiet", "", []string{"bucket", "list", "-q"}, 0, "out-bkt", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := execCLI(strings.NewReader(tc.stdin), tc.args...)
			if res.Code != tc.wantCode {
				t.Fatalf("%s exited %d, want %d (stdout=%q stderr=%q)", tc.name, res.Code, tc.wantCode, res.Stdout, res.Stderr)
			}
			if tc.exactEmpty && (res.Stdout != "" || res.Stderr != "") {
				t.Fatalf("%s expected silent output, got stdout=%q stderr=%q", tc.name, res.Stdout, res.Stderr)
			}
			if tc.wantOut != "" && !strings.Contains(res.Stdout, tc.wantOut) {
				t.Fatalf("%s stdout = %q, want %q", tc.name, res.Stdout, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(res.Stderr, tc.wantErr) {
				t.Fatalf("%s stderr = %q, want %q", tc.name, res.Stderr, tc.wantErr)
			}
		})
	}
}

func TestProfileCreateUpdateAndClearFlags(t *testing.T) {
	isolateHome(t)

	if res := execCLI(nil, "profile", "create", "prod",
		"--addr", "https://s3.prod.example", "--token", "tok-1",
		"--access-key", "AK1", "--secret-key", "SK1", "--session-token", "ST1",
		"--ca-cert", "/tmp/ca.pem", "--insecure",
	); res.Code != 0 {
		t.Fatalf("profile create prod: %s", res.Stderr)
	}
	if res := execCLI(nil, "profile", "create", "prod", "--addr", "https://dup.example"); res.Code != ExitConflict {
		t.Fatalf("duplicate profile create = %d, want %d", res.Code, ExitConflict)
	}
	if res := execCLI(nil, "profile", "update", "missing", "--addr", "http://127.0.0.1:9000"); res.Code != ExitNotFound {
		t.Fatalf("profile update missing = %d, want %d", res.Code, ExitNotFound)
	}
	if res := execCLI(nil, "profile", "update", "prod",
		"--clear-token", "--clear-access-key", "--clear-secret-key",
		"--clear-session-token", "--clear-ca-cert", "--insecure=false",
	); res.Code != 0 {
		t.Fatalf("profile update --clear-*: %s", res.Stderr)
	}

	pf, err := LoadProfiles(os.LookupEnv)
	got := pf.Profiles["prod"]
	if err != nil || got.Addr != "https://s3.prod.example" || got.Token != "" || got.AccessKeyID != "" ||
		got.SecretAccessKey != "" || got.SessionToken != "" || got.CACert != "" || got.Insecure {
		t.Fatalf("profile after --clear-* = (%+v, %v)", got, err)
	}
}

func TestNewCRUDCommandsAndSymmetry(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "sym-bkt", "cas")
	env.CreateBucket(t, "ft-scan-bkt", "filetree")

	// 1. user disable/enable & conflict guard.
	if res := execCLI(nil, "user", "create", "bob", "--password", "StrongPass!123"); res.Code != 0 {
		t.Fatalf("user create bob: %s", res.Stderr)
	}
	if res := execCLI(nil, "user", "update", "bob", "--disabled", "-o", "json"); res.Code != 0 || !strings.Contains(res.Stdout, `"disabled_at":`) {
		t.Fatalf("user update --disabled = %+v", res)
	}
	if res := execCLI(nil, "user", "update", "bob", "--enabled", "-o", "json"); res.Code != 0 || strings.Contains(res.Stdout, `"disabled_at": "20`) {
		t.Fatalf("user update --enabled = %+v", res)
	}
	if res := execCLI(nil, "user", "update", "bob", "--enabled", "--disabled"); res.Code != ExitUsage {
		t.Fatalf("user update conflict = %d, want %d", res.Code, ExitUsage)
	}

	// 2. nested bucket grant rm alias & -y guard.
	if res := execCLI(nil, "bucket", "grant", "set", "sym-bkt", "bob", "--permissions", "read,write", "-o", "json"); res.Code != 0 {
		t.Fatalf("bucket grant set: %s", res.Stderr)
	}
	if res := execCLI(nil, "bucket", "grant", "delete", "sym-bkt", "bob"); res.Code != ExitUsage || !strings.Contains(res.Stderr, "-y") {
		t.Fatalf("bucket grant delete -y guard = %+v", res)
	}
	if res := execCLI(nil, "bucket", "grant", "rm", "sym-bkt", "bob", "-y"); res.Code != 0 {
		t.Fatalf("bucket grant rm -y: %s", res.Stderr)
	}

	// 3. token get by ID + 404 -> ExitNotFound.
	res := execCLI(nil, "token", "create", "ci-runner", "-o", "json")
	var createdTok struct {
		TokenInfo struct {
			TokenID string `json:"token_id"`
		} `json:"token_info"`
	}
	if res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &createdTok) != nil || createdTok.TokenInfo.TokenID == "" {
		t.Fatalf("token create = %+v", res)
	}
	if res := execCLI(nil, "token", "get", createdTok.TokenInfo.TokenID, "-o", "json"); res.Code != 0 || !strings.Contains(res.Stdout, `"name": "ci-runner"`) {
		t.Fatalf("token get = %+v", res)
	}
	if res := execCLI(nil, "token", "get", "nonexistent-token"); res.Code != ExitNotFound {
		t.Fatalf("token get missing = %d, want %d", res.Code, ExitNotFound)
	}

	// 4. bucket scan run --no-wait + bucket scan status.
	res = execCLI(nil, "bucket", "scan", "run", "ft-scan-bkt", "--no-wait", "-o", "json")
	var scanRun struct {
		RunID string `json:"run_id"`
	}
	if res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &scanRun) != nil || scanRun.RunID == "" {
		t.Fatalf("bucket scan run --no-wait = %+v", res)
	}
	if res := execCLI(nil, "bucket", "scan", "status", "ft-scan-bkt", scanRun.RunID, "-o", "json"); res.Code != 0 || !strings.Contains(res.Stdout, scanRun.RunID) {
		t.Fatalf("bucket scan status = %+v", res)
	}
}

func TestShellCompletionsEnumAndDynamicResources(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "comp-bkt", "cas")

	_ = execCLI(nil, "profile", "create", "staging", "--addr", env.BaseURL)
	_ = execCLI(nil, "user", "create", "carol", "--password", "StrongPass!123")
	_ = execCLI(nil, "token", "create", "deploy-tok")

	for _, tc := range []struct {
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := execCLIWithCtx(t.Context(), nil, tc.args...)
			if res.Code != 0 || !strings.Contains(res.Stdout, tc.want) {
				t.Fatalf("__complete %v = %+v, want %q", tc.args, res, tc.want)
			}
		})
	}
}

func TestOpenCodeReviewRegressions(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "q-bkt", "cas")

	// 1. `key create -q` preserves both access_key_id and secret_access_key as TSV.
	res := execCLI(nil, "key", "create", "quiet-key", "-q")
	parts := strings.Split(strings.TrimSpace(res.Stdout), "\t")
	if res.Code != 0 || len(parts) != 2 || !strings.HasPrefix(parts[0], "SNOWY") || len(parts[1]) < 16 {
		t.Fatalf("key create -q = %+v", res)
	}

	// 2. Partial online `encryption rotate -o json` failure emits single JSON error doc on stderr with details.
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

	res = execCLI(nil, "encryption", "rotate", "--addr", partialSrv.URL, "--token", "tok", "-o", "json")
	var rotErr struct {
		Error struct {
			Status  int                    `json:"status"`
			Details encryptionRotateResult `json:"details"`
		} `json:"error"`
	}
	if res.Code != ExitUsage || res.Stdout != "" || json.Unmarshal([]byte(res.Stderr), &rotErr) != nil ||
		rotErr.Error.Status != http.StatusUnprocessableEntity || rotErr.Error.Details.RewrappedBlobs != 2 || rotErr.Error.Details.FailedBlobs != 1 {
		t.Fatalf("partial rotation error = (%+v, parsed=%+v)", res, rotErr)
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
		if got, ok := scanOutputFlagArg(tc.args); got != tc.want || ok != tc.wantOK {
			t.Errorf("scanOutputFlagArg(%v) = (%q, %v), want (%q, %v)", tc.args, got, ok, tc.want, tc.wantOK)
		}
	}
	assertJSONErrorEnvelope(t, execCLI(nil, "bucket", "get", "missing-bkt", "-qo", "json"), ExitNotFound, "not_found", http.StatusNotFound)

	// 4. `-q` prints primary ID/URI on `bucket get` and `s3 stat` while preserving exit codes.
	_ = execCLI(strings.NewReader("probe"), "s3", "cp", "-", "s3://q-bkt/item.txt")
	if res := execCLI(nil, "bucket", "get", "q-bkt", "-q"); res.Code != 0 || strings.TrimSpace(res.Stdout) != "q-bkt" || res.Stderr != "" {
		t.Fatalf("bucket get -q = %+v", res)
	}
	if res := execCLI(nil, "s3", "stat", "s3://q-bkt/item.txt", "-q"); res.Code != 0 || strings.TrimSpace(res.Stdout) != "s3://q-bkt/item.txt" || res.Stderr != "" {
		t.Fatalf("s3 stat -q = %+v", res)
	}
	if res := execCLI(nil, "s3", "stat", "s3://q-bkt/nope.txt", "-q"); res.Code != ExitNotFound {
		t.Fatalf("s3 stat -q missing = %d, want %d", res.Code, ExitNotFound)
	}
}

func TestBucketGetAndListCallerAccessDisplay(t *testing.T) {
	isolateHome(t)

	owner := "alice"
	sharedBucket := apiBucket{
		Name:            "shared",
		StorageType:     "cas",
		Owner:           &owner,
		AnonymousAccess: "private",
		CORSRules:       nil,
		CallerAccess: apiBucketCallerAccess{
			Role:          "collaborator",
			Permissions:   []string{"read", "list"},
			ViewConfig:    false,
			ManageConfig:  false,
			ManageGrants:  false,
			ManageVectors: false,
			RaiseQuota:    false,
			TransferOwner: false,
			Scan:          false,
			Delete:        false,
		},
		CreatedAt: "2026-12-01T00:00:00Z",
		UpdatedAt: "2026-12-02T00:00:00Z",
	}
	privateBucket := apiBucket{
		Name:            "private-bkt",
		StorageType:     "cas",
		Owner:           &owner,
		AnonymousAccess: "private",
		CallerAccess: apiBucketCallerAccess{
			Role:          "auditor",
			Permissions:   []string{},
			ViewConfig:    true,
			ManageConfig:  false,
			ManageGrants:  false,
			ManageVectors: false,
			RaiseQuota:    false,
			TransferOwner: false,
			Scan:          false,
			Delete:        false,
		},
		CreatedAt: "2026-12-01T00:00:00Z",
		UpdatedAt: "2026-12-02T00:00:00Z",
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets/shared":
			_ = json.NewEncoder(w).Encode(sharedBucket)
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets/private-bkt":
			_ = json.NewEncoder(w).Encode(privateBucket)
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []apiBucket{sharedBucket, privateBucket},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "test-tok")

	assertKV := func(t *testing.T, stdout, key, want string) {
		t.Helper()
		for line := range strings.SplitSeq(stdout, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == key && fields[1] == want {
				return
			}
		}
		t.Fatalf("table missing %s=%s:\n%s", key, want, stdout)
	}

	// 1. Collaborator bucket get table displays YOUR_ROLE and comma-joined YOUR_PERMISSIONS.
	res := execCLI(nil, "bucket", "get", "shared")
	if res.Code != ExitOK {
		t.Fatalf("bucket get shared failed (%d): %s", res.Code, res.Stderr)
	}
	assertKV(t, res.Stdout, "YOUR_ROLE", "collaborator")
	assertKV(t, res.Stdout, "YOUR_PERMISSIONS", "read,list")

	// 2. Ungranted auditor bucket get table displays YOUR_ROLE=auditor and YOUR_PERMISSIONS=-.
	res = execCLI(nil, "bucket", "get", "private-bkt")
	if res.Code != ExitOK {
		t.Fatalf("bucket get private-bkt failed (%d): %s", res.Code, res.Stderr)
	}
	assertKV(t, res.Stdout, "YOUR_ROLE", "auditor")
	assertKV(t, res.Stdout, "YOUR_PERMISSIONS", "-")

	// 3. bucket get -q still prints only the bucket name.
	if qRes := execCLI(nil, "bucket", "get", "shared", "-q"); qRes.Code != ExitOK || qRes.Stdout != "shared\n" {
		t.Fatalf("bucket get -q = %+v", qRes)
	}

	// 4. bucket get -o json and -o yaml preserve caller_access with non-null permissions array.
	jsonRes := execCLI(nil, "bucket", "get", "shared", "-o", "json")
	if jsonRes.Code != ExitOK {
		t.Fatalf("bucket get shared -o json failed (%d): %s", jsonRes.Code, jsonRes.Stderr)
	}
	var gotShared apiBucket
	if err := json.Unmarshal([]byte(jsonRes.Stdout), &gotShared); err != nil {
		t.Fatalf("decode bucket get json: %v", err)
	}
	if gotShared.CallerAccess.Role != "collaborator" || !slices.Equal(gotShared.CallerAccess.Permissions, []string{"read", "list"}) {
		t.Fatalf("bucket get shared caller_access = %+v", gotShared.CallerAccess)
	}

	audJSONRes := execCLI(nil, "bucket", "get", "private-bkt", "-o", "json")
	if audJSONRes.Code != ExitOK || !strings.Contains(audJSONRes.Stdout, `"permissions": []`) {
		t.Fatalf("bucket get private-bkt -o json must serialize empty permissions as []: %+v", audJSONRes)
	}

	yamlRes := execCLI(nil, "bucket", "get", "shared", "-o", "yaml")
	if yamlRes.Code != ExitOK {
		t.Fatalf("bucket get shared -o yaml failed (%d): %s", yamlRes.Code, yamlRes.Stderr)
	}
	var gotSharedYAML apiBucket
	if err := yaml.Unmarshal([]byte(yamlRes.Stdout), &gotSharedYAML); err != nil {
		t.Fatalf("decode bucket get yaml: %v", err)
	}
	if gotSharedYAML.CallerAccess.Role != "collaborator" || !slices.Equal(gotSharedYAML.CallerAccess.Permissions, []string{"read", "list"}) {
		t.Fatalf("bucket get shared yaml caller_access = %+v", gotSharedYAML.CallerAccess)
	}

	// 5. bucket list -o json and -o yaml preserve caller_access on every item.
	listJSON := execCLI(nil, "bucket", "list", "-o", "json")
	if listJSON.Code != ExitOK {
		t.Fatalf("bucket list -o json failed (%d): %s", listJSON.Code, listJSON.Stderr)
	}
	var listItems []apiBucket
	if err := json.Unmarshal([]byte(listJSON.Stdout), &listItems); err != nil || len(listItems) != 2 {
		t.Fatalf("decode bucket list json = (%v, %+v)", err, listItems)
	}
	if listItems[0].CallerAccess.Role != "collaborator" || !slices.Equal(listItems[0].CallerAccess.Permissions, []string{"read", "list"}) ||
		listItems[1].CallerAccess.Role != "auditor" || listItems[1].CallerAccess.Permissions == nil || len(listItems[1].CallerAccess.Permissions) != 0 ||
		!listItems[1].CallerAccess.ViewConfig {
		t.Fatalf("bucket list caller_access mismatch: %+v", listItems)
	}

	listYAML := execCLI(nil, "bucket", "list", "-o", "yaml")
	if listYAML.Code != ExitOK {
		t.Fatalf("bucket list -o yaml failed (%d): %s", listYAML.Code, listYAML.Stderr)
	}
	var listYAMLItems []apiBucket
	if err := yaml.Unmarshal([]byte(listYAML.Stdout), &listYAMLItems); err != nil || len(listYAMLItems) != 2 ||
		listYAMLItems[0].CallerAccess.Role != "collaborator" || listYAMLItems[1].CallerAccess.Role != "auditor" {
		t.Fatalf("bucket list yaml mismatch = (%v, %+v)", err, listYAMLItems)
	}
}
