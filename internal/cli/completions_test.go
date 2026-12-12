package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/storage"
)

func parseCompleteOutput(t *testing.T, stdout string) (candidates []string, directive string) {
	t.Helper()
	lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
	if len(lines) == 0 {
		t.Fatalf("empty __complete output")
	}
	directive = lines[len(lines)-1]
	if !strings.HasPrefix(directive, ":") {
		t.Fatalf("expected directive line starting with ':', got %q (full output: %q)", directive, stdout)
	}
	for _, line := range lines[:len(lines)-1] {
		if line != "" {
			candidates = append(candidates, line)
		}
	}
	return candidates, directive
}

func TestFormatCompletionSanitization(t *testing.T) {
	t.Parallel()

	if got := formatCompletion("alpha", "cas, 3 objects"); got != "alpha\tcas, 3 objects" {
		t.Fatalf("formatCompletion with desc = %q", got)
	}
	if got := formatCompletion("alpha", ""); got != "alpha" {
		t.Fatalf("formatCompletion without desc = %q", got)
	}
	if got := formatCompletion("alpha", "\x1b[31mred\x1b[0m\tline2\r\n"); got != "alpha\tred line2" {
		t.Fatalf("formatCompletion desc sanitize = %q", got)
	}
	for _, bad := range []string{"a\tb", "a\nb", "a\rb", "vec\x1b[31mkey", "del\x7fkey", "c1\u009bkey", "\t\n\r"} {
		if got := formatCompletion(bad, "desc"); got != "" {
			t.Fatalf("formatCompletion(%q) = %q, want empty", bad, got)
		}
	}
	// Verify filterSortedCompletions drops ESC/control-bearing keys (e.g. vector/object keys)
	// and sanitizes ANSI escapes in descriptions.
	cands, _ := filterSortedCompletions([]completionEntry{
		{value: "safe-key", desc: "\x1b[31mdanger\x1b[0m"},
		{value: "evil\x1b]52;c;abc\x07key", desc: "ignored"},
		{value: "tab\tkey", desc: "ignored"},
	}, "")
	if !slices.Equal(cands, []string{"safe-key\tdanger"}) {
		t.Fatalf("filterSortedCompletions = %v, want [safe-key\\tdanger]", cands)
	}
}

func TestMutuallyExclusiveCobraFlagExitCode(t *testing.T) {
	isolateHome(t)
	res := execCLI(nil, "user", "update", "alice", "--enabled", "--disabled")
	if res.Code != ExitUsage {
		t.Fatalf("user update --enabled --disabled exit = %d, want %d; stderr=%q", res.Code, ExitUsage, res.Stderr)
	}
	if !strings.Contains(res.Stderr, "if any flags in the group") {
		t.Fatalf("stderr = %q, want Cobra mutually-exclusive group error", res.Stderr)
	}
}

func TestEnumCompletionsMatchParsers(t *testing.T) {
	t.Parallel()

	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	serveCmd := findSubcommand(t, root, "serve")

	// 1. --audit-redact-pii must emit exact none, hmac, omit (never invalid "mask").
	redactFn, ok := serveCmd.GetFlagCompletionFunc("audit-redact-pii")
	if !ok {
		t.Fatal("missing completion func for serve --audit-redact-pii")
	}
	gotRedact, dir := redactFn(serveCmd, nil, "")
	if dir != cobra.ShellCompDirectiveNoFileComp || !slices.Equal(gotRedact, []string{"none", "hmac", "omit"}) {
		t.Fatalf("audit-redact-pii completions = (%v, %v), want [none hmac omit]", gotRedact, dir)
	}
	for _, v := range gotRedact {
		if _, err := audit.ParseRedactPII(v); err != nil {
			t.Errorf("audit.ParseRedactPII(%q) rejected completion: %v", v, err)
		}
	}
	if filtered, _ := redactFn(serveCmd, nil, "o"); !slices.Equal(filtered, []string{"omit"}) {
		t.Fatalf("audit-redact-pii prefix 'o' = %v, want [omit]", filtered)
	}

	// 2. Audit level, audit mode, log level, log format, bucket type.
	assertFlagParserContract(t, serveCmd, "audit-level", func(v string) error {
		_, err := audit.ParseLevel(v)
		return err
	})
	assertFlagParserContract(t, serveCmd, "audit-mode", func(v string) error {
		_, err := audit.ParseMode(v)
		return err
	})
	assertFlagParserContract(t, serveCmd, "log-level", func(v string) error {
		_, _, err := bootstrap.ParseLogLevel(v)
		return err
	})
	assertFlagParserContract(t, serveCmd, "log-format", func(v string) error {
		_, err := bootstrap.ParseLogFormat(v, false)
		return err
	})
	assertFlagParserContract(t, serveCmd, "default-bucket-type", func(v string) error {
		if !storage.StorageType(v).Valid() {
			return usageErrorf("invalid bucket type %q", v)
		}
		return nil
	})

	// 3. Checksum algorithms enum completer & parser contract.
	csAll, csDir := completeChecksumAlgorithms(nil, nil, "")
	if csDir != cobra.ShellCompDirectiveNoFileComp || len(csAll) != 5 {
		t.Fatalf("completeChecksumAlgorithms = (%v, %v), want 5 items", csAll, csDir)
	}
	for _, alg := range csAll {
		if _, err := parseS3ChecksumAlgorithm(alg); err != nil {
			t.Errorf("parseS3ChecksumAlgorithm(%q) rejected completion: %v", alg, err)
		}
	}
	if csSHA, _ := completeChecksumAlgorithms(nil, nil, "sha"); !slices.Equal(csSHA, []string{"SHA1", "SHA256"}) {
		t.Fatalf("completeChecksumAlgorithms prefix 'sha' = %v", csSHA)
	}

	// 4. Notification events CSV enum completer (all 14 s3:* patterns).
	evAll, evDir := completeNotificationEvents(nil, nil, "")
	if evDir != (cobra.ShellCompDirectiveNoSpace|cobra.ShellCompDirectiveNoFileComp) || len(evAll) != 14 {
		t.Fatalf("completeNotificationEvents = (len=%d, dir=%v), want 14 patterns with NoSpace|NoFileComp", len(evAll), evDir)
	}
	for _, ev := range evAll {
		if !storage.IsSupportedNotificationEvent(ev) {
			t.Errorf("storage.IsSupportedNotificationEvent(%q) = false", ev)
		}
	}
	evCSV, _ := completeNotificationEvents(nil, nil, "s3:ObjectCreated:*,s3:ObjectCreated:")
	if slices.Contains(evCSV, "s3:ObjectCreated:*,s3:ObjectCreated:*") {
		t.Fatalf("CSV completion duplicated already-used event: %v", evCSV)
	}
	if !slices.Contains(evCSV, "s3:ObjectCreated:*,s3:ObjectCreated:Put") {
		t.Fatalf("CSV completion missing Put event: %v", evCSV)
	}

	// 5. Healthcheck probe & output formats.
	hcCmd := findSubcommand(t, root, "healthcheck")
	assertFlagParserContract(t, hcCmd, "probe", func(v string) error {
		fs := pflag.NewFlagSet("hc", pflag.ContinueOnError)
		flags := &healthcheckFlagValues{probe: v, timeout: DefaultHealthcheckTimeout}
		flags.bind(fs)
		_, err := ResolveHealthcheckConfig(fs, flags, mapEnvLookup(nil))
		return err
	})
	outVals, _ := completeOutputFormats(nil, nil, "")
	for _, v := range outVals {
		if _, err := ParseOutputFormat(v); err != nil {
			t.Errorf("ParseOutputFormat(%q) rejected completion: %v", v, err)
		}
	}
}

func assertFlagParserContract(t *testing.T, cmd *cobra.Command, flagName string, validate func(string) error) {
	t.Helper()
	fn, ok := cmd.GetFlagCompletionFunc(flagName)
	if !ok {
		t.Fatalf("%s missing completion func for --%s", cmd.CommandPath(), flagName)
	}
	vals, dir := fn(cmd, nil, "")
	if dir != cobra.ShellCompDirectiveNoFileComp || len(vals) == 0 {
		t.Fatalf("--%s completions = (%v, %v), want non-empty with NoFileComp", flagName, vals, dir)
	}
	for _, v := range vals {
		if err := validate(v); err != nil {
			t.Errorf("--%s completion %q failed parser validation: %v", flagName, v, err)
		}
	}
}

func newCompletionTestCmd(addr, token string) *cobra.Command {
	cmd := &cobra.Command{Use: "test"}
	bindClientFlags(cmd, false)
	_ = cmd.Flags().Set("addr", addr)
	_ = cmd.Flags().Set("token", token)
	return cmd
}

type mockCompletionCPState struct {
	bucketReqs       atomic.Int32
	tokenQuery       string
	vectorItemsQuery string
}

func startMockControlPlaneCompletionServer(t *testing.T) (*httptest.Server, *mockCompletionCPState) {
	t.Helper()
	state := &mockCompletionCPState{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/snowy/api/v1/buckets":
			state.bucketReqs.Add(1)
			if r.URL.Query().Get("limit") != "100" {
				t.Errorf("buckets limit = %q, want 100", r.URL.Query().Get("limit"))
			}
			adminAccess := apiBucketCallerAccess{
				Role:          "admin",
				Permissions:   []string{"read", "write", "delete", "list", "manage"},
				ViewConfig:    true,
				ManageConfig:  true,
				ManageGrants:  true,
				ManageVectors: true,
				RaiseQuota:    true,
				TransferOwner: true,
				Scan:          true,
				Delete:        true,
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []apiBucket{
					{Name: "cas-bkt", StorageType: "cas", ObjectCount: 12, CallerAccess: adminAccess},
					{Name: "ft-bkt", StorageType: "filetree", ObjectCount: 3, CallerAccess: adminAccess},
					{Name: "mem-bkt", StorageType: "memory", ObjectCount: 0, CallerAccess: adminAccess},
				},
				"next_cursor": "should-not-follow",
			})
		case "/snowy/api/v1/users":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []apiUser{
					{Username: "alice", Role: "admin", Kind: "human"},
					{Username: "ci-bot", Role: "member", Kind: "service"},
				},
			})
		case "/snowy/api/v1/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []apiS3Credential{
					{AccessKeyID: "SNOWYKEY1", Name: "cli-key"},
				},
			})
		case "/snowy/api/v1/auth/tokens":
			state.tokenQuery = r.URL.RawQuery
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []apiToken{
					{TokenID: "tok_123", Name: "deploy"},
				},
			})
		case "/snowy/api/v1/webhooks":
			whURL := "https://hooks.example/s3"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []apiWebhook{
					{Name: "indexer", URL: &whURL, Enabled: true},
					{Name: "redacted-on", Enabled: true},
					{Name: "redacted-off", Enabled: false},
				},
			})
		case "/snowy/api/v1/backups":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []apiBackupInfo{
					{Name: "snap-1.sqlite", Size: 2048, CreatedAt: "2026-12-01T10:00:00Z"},
				},
			})
		case "/snowy/api/v1/buckets/cas-bkt/grants":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []apiBucketGrant{
					{Bucket: "cas-bkt", Username: "alice", Permissions: []string{"read", "list"}},
				},
			})
		case "/snowy/api/v1/buckets/cas-bkt/vectors/indexes":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []apiVectorIndex{
					{Name: "default", Dimension: 768, DistanceMetric: "cosine"},
					{Name: "images", Dimension: 1536, DistanceMetric: "euclidean"},
				},
			})
		case "/snowy/api/v1/buckets/cas-bkt/vectors/indexes/images/items":
			state.vectorItemsQuery = r.URL.RawQuery
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []apiVectorItem{
					{Key: "doc-1", ObjectKey: "docs/a.pdf"},
					{Key: "doc-2", UpdatedAt: "2026-12-01T10:00:00Z"},
					{Key: "doc-3"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, state
}

func TestControlPlaneCompletionsDescriptionsPagingAndFilters(t *testing.T) {
	isolateHome(t)

	if res := execCLI(nil, "profile", "create", "prod", "--addr", "https://prod.example", "--use"); res.Code != 0 {
		t.Fatalf("create prod profile: %s", res.Stderr)
	}
	if res := execCLI(nil, "profile", "create", "staging", "--addr", "https://staging.example"); res.Code != 0 {
		t.Fatalf("create staging profile: %s", res.Stderr)
	}
	profs, profDir := completeProfileNames(&cobra.Command{Use: "profile"}, nil, "")
	wantProfs := []string{
		"prod\thttps://prod.example (active)",
		"staging\thttps://staging.example",
	}
	if profDir != cobra.ShellCompDirectiveNoFileComp || !slices.Equal(profs, wantProfs) {
		t.Fatalf("profile completions = (%v, %v), want %v", profs, profDir, wantProfs)
	}

	srv, state := startMockControlPlaneCompletionServer(t)
	cmd := newCompletionTestCmd(srv.URL, "test-tok")

	assertBasicControlPlaneCompletions(t, cmd, state)
	assertScopedControlPlaneCompletions(t, srv.URL, cmd, state)
}

func assertBasicControlPlaneCompletions(t *testing.T, cmd *cobra.Command, state *mockCompletionCPState) {
	t.Helper()

	buckets, _ := completeBuckets(cmd, nil, "")
	if state.bucketReqs.Load() != 1 {
		t.Fatalf("expected 1 bounded page request for buckets, got %d", state.bucketReqs.Load())
	}
	wantBuckets := []string{
		"cas-bkt\tcas, 12 objects",
		"ft-bkt\tfiletree, 3 objects",
		"mem-bkt\tmemory, 0 objects",
	}
	if !slices.Equal(buckets, wantBuckets) {
		t.Fatalf("completeBuckets = %v, want %v", buckets, wantBuckets)
	}
	if ft, _ := completeFiletreeBuckets(cmd, nil, ""); !slices.Equal(ft, []string{"ft-bkt\tfiletree, 3 objects"}) {
		t.Fatalf("completeFiletreeBuckets = %v", ft)
	}
	if got, _ := completeUsers(cmd, nil, ""); !slices.Equal(got, []string{"alice\tadmin, human", "ci-bot\tmember, service"}) {
		t.Fatalf("completeUsers = %v", got)
	}
	if got, _ := completeKeys(cmd, nil, ""); !slices.Equal(got, []string{"SNOWYKEY1\tcli-key"}) {
		t.Fatalf("completeKeys = %v", got)
	}
	if got, _ := completeWebhooks(cmd, nil, ""); !slices.Equal(got, []string{
		"indexer\thttps://hooks.example/s3",
		"redacted-off\tdisabled",
		"redacted-on\tenabled",
	}) {
		t.Fatalf("completeWebhooks = %v", got)
	}
	if got, _ := completeBackups(cmd, nil, ""); !slices.Equal(got, []string{"snap-1.sqlite\t2.0 KiB, 2026-12-01T10:00:00Z"}) {
		t.Fatalf("completeBackups = %v", got)
	}
}

func assertScopedControlPlaneCompletions(t *testing.T, baseURL string, cmd *cobra.Command, state *mockCompletionCPState) {
	t.Helper()

	tokCmd := newCompletionTestCmd(baseURL, "test-tok")
	tokCmd.Flags().String("user", "", "")
	_ = tokCmd.Flags().Set("user", "alice")
	gotToks, _ := completeTokens(tokCmd, nil, "")
	if !strings.Contains(state.tokenQuery, "user=alice") || !strings.Contains(state.tokenQuery, "limit=100") {
		t.Fatalf("tokens query = %q, want user=alice and limit=100", state.tokenQuery)
	}
	if !slices.Equal(gotToks, []string{"deploy\ttok_123", "tok_123\tdeploy"}) {
		t.Fatalf("completeTokens = %v", gotToks)
	}

	if grantUsers, _ := completeBucketGrantUsers(cmd, []string{"cas-bkt"}, ""); !slices.Equal(grantUsers, []string{"alice\tread,list"}) {
		t.Fatalf("completeBucketGrantUsers = %v", grantUsers)
	}

	vecCmd := newCompletionTestCmd(baseURL, "test-tok")
	vecCmd.Flags().String("index", "default", "")
	if vecIdxs, _ := completeBucketThenVectorIndex(vecCmd, []string{"cas-bkt"}, ""); !slices.Equal(vecIdxs, []string{"default\t768d cosine", "images\t1536d euclidean"}) {
		t.Fatalf("completeBucketThenVectorIndex = %v", vecIdxs)
	}
	_ = vecCmd.Flags().Set("index", "images")
	if skipped, dir := completeBucketThenVectorIndex(vecCmd, []string{"cas-bkt"}, ""); len(skipped) != 0 || dir != cobra.ShellCompDirectiveNoFileComp {
		t.Fatalf("expected skipped arg 1 when --index is set, got (%v, %v)", skipped, dir)
	}

	vecCmd.Flags().StringArray("key", nil, "")
	_ = vecCmd.Flags().Set("key", "doc-2")
	gotVecKeys, _ := completeVectorKeys(vecCmd, []string{"cas-bkt", "doc-1"}, "doc-")
	if !strings.Contains(state.vectorItemsQuery, "prefix=doc-") || !strings.Contains(state.vectorItemsQuery, "limit=100") {
		t.Fatalf("vector items query = %q", state.vectorItemsQuery)
	}
	if !slices.Equal(gotVecKeys, []string{"doc-3"}) {
		t.Fatalf("completeVectorKeys dedup = %v, want [doc-3]", gotVecKeys)
	}
	if emptyFlag, dir := completeVectorKeyFlag(vecCmd, nil, "doc-"); len(emptyFlag) != 0 || dir != cobra.ShellCompDirectiveNoFileComp {
		t.Fatalf("completeVectorKeyFlag without bucket = (%v, %v)", emptyFlag, dir)
	}
	if gotFlagKeys, _ := completeVectorKeyFlag(vecCmd, []string{"cas-bkt", "doc-1"}, "doc-"); !slices.Equal(gotFlagKeys, []string{"doc-3"}) {
		t.Fatalf("completeVectorKeyFlag = %v, want [doc-3]", gotFlagKeys)
	}

	grantsRoot, gDir := completeKeyGrants(cmd, nil, "")
	if gDir != (cobra.ShellCompDirectiveNoSpace|cobra.ShellCompDirectiveNoFileComp) ||
		!slices.Contains(grantsRoot, "inherit\tInherit principal permissions") ||
		!slices.Contains(grantsRoot, "cas-bkt:\tcas, 12 objects") {
		t.Fatalf("completeKeyGrants root = (%v, %v)", grantsRoot, gDir)
	}
	grantActs, gaDir := completeKeyGrants(cmd, nil, "cas-bkt:read,")
	if gaDir != (cobra.ShellCompDirectiveNoSpace|cobra.ShellCompDirectiveNoFileComp) ||
		slices.Contains(grantActs, "cas-bkt:read,read") ||
		!slices.Contains(grantActs, "cas-bkt:read,write") {
		t.Fatalf("completeKeyGrants actions = (%v, %v)", grantActs, gaDir)
	}
}

func startMockKeyGrantFilterServer(t *testing.T) *httptest.Server {
	t.Helper()
	bucketsByAuth := map[string][]apiBucket{
		"Bearer tok-collab": {
			{Name: "shared", StorageType: "cas", ObjectCount: 5, CallerAccess: apiBucketCallerAccess{Role: "collaborator", Permissions: []string{"read", "list"}}},
			{Name: "drop", StorageType: "cas", ObjectCount: 1, CallerAccess: apiBucketCallerAccess{Role: "collaborator", Permissions: []string{"write"}}},
			{Name: "no-access", StorageType: "cas", ObjectCount: 0, CallerAccess: apiBucketCallerAccess{Role: "auditor", Permissions: []string{}}},
		},
		"Bearer tok-auditor": {
			{Name: "private-bkt", StorageType: "cas", ObjectCount: 9, CallerAccess: apiBucketCallerAccess{Role: "auditor", Permissions: []string{}, ViewConfig: true}},
		},
		"Bearer tok-admin": {
			{Name: "shared", StorageType: "cas", ObjectCount: 5, CallerAccess: apiBucketCallerAccess{Role: "admin", Permissions: []string{"read", "write", "delete", "list", "manage"}}},
			{Name: "private-bkt", StorageType: "cas", ObjectCount: 9, CallerAccess: apiBucketCallerAccess{Role: "auditor", Permissions: []string{}}},
		},
		"Bearer tok-admin-empty":  {},
		"Bearer tok-member-empty": {},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		auth := r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/snowy/api/v1/buckets":
			items, ok := bucketsByAuth[auth]
			if !ok {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
		case "/snowy/api/v1/whoami":
			user := apiUser{ID: 1, Username: "collab", Kind: "human", Role: "member"}
			switch auth {
			case "Bearer tok-auditor":
				user = apiUser{ID: 2, Username: "auditor", Kind: "human", Role: "auditor"}
			case "Bearer tok-admin", "Bearer tok-admin-empty":
				user = apiUser{ID: 3, Username: "admin", Kind: "human", Role: "admin"}
			case "Bearer tok-member-empty":
				user = apiUser{ID: 4, Username: "member", Kind: "human", Role: "member"}
			case "Bearer tok-collab":
			default:
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(apiWhoamiResponse{
				User: user,
				Auth: apiWhoamiAuth{Type: "bearer"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func assertNoCandidateWithPrefix(t *testing.T, cands []string, prefix string) {
	t.Helper()
	for _, c := range cands {
		if strings.HasPrefix(c, prefix) {
			t.Fatalf("candidates must omit prefix %q: %v", prefix, cands)
		}
	}
}

func TestCompleteKeyGrantsCallerAccessFiltering(t *testing.T) {
	isolateHome(t)
	srv := startMockKeyGrantFilterServer(t)

	runComplete := func(t *testing.T, token, verb, keyName string, extraFlags []string, grantsPrefix string) ([]string, string) {
		t.Helper()
		full := []string{"__complete", "key", verb, keyName, "--addr", srv.URL, "--token", token}
		full = append(full, extraFlags...)
		full = append(full, "--grants", grantsPrefix)
		res := execCLI(nil, full...)
		if res.Code != ExitOK {
			t.Fatalf("__complete %v failed (%d): %s", full[1:], res.Code, res.Stderr)
		}
		return parseCompleteOutput(t, res.Stdout)
	}

	// 1. Collaborator: omits empty-permission buckets and filters <bucket>:, <bucket>/<prefix>:, multi-entry, and *:
	cands, dir := runComplete(t, "tok-collab", "create", "my-key", nil, "")
	if dir != ":6" ||
		!slices.Contains(cands, "inherit\tInherit principal permissions") ||
		!slices.Contains(cands, "shared:\tcas, 5 objects") ||
		!slices.Contains(cands, "drop:\tcas, 1 objects") {
		t.Fatalf("collab root = (%v, %q)", cands, dir)
	}
	assertNoCandidateWithPrefix(t, cands, "no-access:")

	for _, verb := range []string{"create", "update"} {
		perms, pDir := runComplete(t, "tok-collab", verb, "my-key", nil, "shared:")
		if pDir != ":6" || !slices.Equal(perms, []string{"shared:read", "shared:list"}) {
			t.Fatalf("collab key %s shared: = (%v, %q), want [shared:read shared:list]", verb, perms, pDir)
		}
	}
	for _, tc := range []struct {
		name   string
		token  string
		prefix string
		want   []string
	}{
		{"collab csv continuation", "tok-collab", "shared:read,", []string{"shared:read,list"}},
		{"collab key prefix", "tok-collab", "shared/reports/:", []string{"shared/reports/:read", "shared/reports/:list"}},
		{"collab multi-entry", "tok-collab", "shared:read;drop:", []string{"shared:read;drop:write"}},
		{"collab wildcard union", "tok-collab", "*:", []string{"*:read", "*:write", "*:list"}},
		{"collab empty-perm bucket", "tok-collab", "no-access:", nil},
		{"auditor private bucket", "tok-auditor", "private-bkt:", nil},
		{"auditor wildcard", "tok-auditor", "*:", nil},
		{"admin zero-bucket wildcard", "tok-admin-empty", "*:", []string{"*:read", "*:write", "*:delete", "*:list", "*:manage"}},
		{"member zero-bucket wildcard", "tok-member-empty", "*:", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := runComplete(t, tc.token, "create", "my-key", nil, tc.prefix)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("%s (%q) = %v, want %v", tc.name, tc.prefix, got, tc.want)
			}
		})
	}

	// 2. Ungranted auditor omits private-bkt: bucket candidate.
	audRoot, _ := runComplete(t, "tok-auditor", "create", "audit-key", nil, "")
	if !slices.Contains(audRoot, "inherit\tInherit principal permissions") {
		t.Fatalf("auditor root missing inherit: %v", audRoot)
	}
	assertNoCandidateWithPrefix(t, audRoot, "private-bkt:")

	// 3. Admin targeting --user bob stays unrestricted on both key create and key update.
	wantAllPrivate := []string{"private-bkt:read", "private-bkt:write", "private-bkt:delete", "private-bkt:list", "private-bkt:manage"}
	userBob := []string{"--user", "bob"}
	admRoot, _ := runComplete(t, "tok-admin", "create", "bob-key", userBob, "")
	if !slices.Contains(admRoot, "shared:\tcas, 5 objects") || !slices.Contains(admRoot, "private-bkt:\tcas, 9 objects") {
		t.Fatalf("admin --user bob root candidates must stay unrestricted: %v", admRoot)
	}
	for _, verb := range []string{"create", "update"} {
		admPerms, _ := runComplete(t, "tok-admin", verb, "bob-key", userBob, "private-bkt:")
		if !slices.Equal(admPerms, wantAllPrivate) {
			t.Fatalf("admin --user bob key %s private-bkt: = %v, want %v", verb, admPerms, wantAllPrivate)
		}
	}
	admWild, _ := runComplete(t, "tok-admin", "create", "bob-key", userBob, "*:")
	if !slices.Equal(admWild, []string{"*:read", "*:write", "*:delete", "*:list", "*:manage"}) {
		t.Fatalf("admin --user bob *: = %v", admWild)
	}

	// 4. Member passing --user=<self> stays filtered; non-admin passing --user=<other> is denied;
	// and restricted action completion fails closed on auth/fetch errors (never falls back to all 5).
	selfRoot, _ := runComplete(t, "tok-collab", "create", "self-key", []string{"--user", "collab"}, "")
	assertNoCandidateWithPrefix(t, selfRoot, "no-access:")
	selfPerms, _ := runComplete(t, "tok-collab", "create", "self-key", []string{"--user", "collab"}, "shared:")
	if !slices.Equal(selfPerms, []string{"shared:read", "shared:list"}) {
		t.Fatalf("collab --user collab shared: = %v, want [shared:read shared:list]", selfPerms)
	}

	otherRoot, _ := runComplete(t, "tok-collab", "create", "other-key", userBob, "")
	if len(otherRoot) != 0 {
		t.Fatalf("non-admin --user bob root = %v, want empty (denied)", otherRoot)
	}
	otherPerms, _ := runComplete(t, "tok-collab", "create", "other-key", userBob, "shared:")
	if len(otherPerms) != 0 {
		t.Fatalf("non-admin --user bob shared: = %v, want empty (denied)", otherPerms)
	}

	failClosedPerms, _ := runComplete(t, "tok-invalid", "create", "my-key", nil, "shared:")
	if len(failClosedPerms) != 0 {
		t.Fatalf("restricted action completion on 401 = %v, want empty (fail closed)", failClosedPerms)
	}
	unauthRes := execCLI(nil, "__complete", "key", "create", "my-key", "--grants", "shared:")
	if unauthRes.Code != ExitOK {
		t.Fatalf("unauthenticated __complete failed (%d): %s", unauthRes.Code, unauthRes.Stderr)
	}
	if unauthPerms, _ := parseCompleteOutput(t, unauthRes.Stdout); len(unauthPerms) != 0 {
		t.Fatalf("unauthenticated restricted action completion = %v, want empty (fail closed)", unauthPerms)
	}
}

func TestS3CompletionsNoSpaceSanitizationDedupOrLocalVersionsAndTags(t *testing.T) {
	isolateHome(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		q := r.URL.Query()
		switch {
		case r.URL.Path == "/" && q.Get("list-type") == "":
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Buckets>
    <Bucket><Name>alpha</Name></Bucket>
    <Bucket><Name>beta</Name></Bucket>
  </Buckets>
</ListAllMyBucketsResult>`)
		case r.URL.Path == "/alpha" && q.Get("list-type") == "2" && q.Get("prefix") == "":
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>alpha</Name>
  <CommonPrefixes><Prefix>dir/</Prefix></CommonPrefixes>
  <Contents><Key>dir/</Key><Size>0</Size></Contents>
  <Contents><Key>root.txt</Key><Size>2048</Size></Contents>
  <Contents><Key>bad&#x9;tab.txt</Key><Size>10</Size></Contents>
  <Contents><Key>bad&#xA;newline.txt</Key><Size>10</Size></Contents>
</ListBucketResult>`)
		case r.URL.Path == "/alpha" && q.Get("list-type") == "2" && q.Get("prefix") == "dir/":
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>alpha</Name>
  <Contents><Key>dir/</Key><Size>0</Size></Contents>
  <Contents><Key>dir/nested.txt</Key><Size>512</Size></Contents>
</ListBucketResult>`)
		case r.URL.Path == "/alpha" && q.Has("versions"):
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>alpha</Name>
  <Version><Key>root.txt</Key><VersionId>v2</VersionId><IsLatest>true</IsLatest><Size>2048</Size></Version>
  <Version><Key>root.txt</Key><VersionId>v1</VersionId><IsLatest>false</IsLatest><Size>1024</Size></Version>
  <Version><Key>root.txt.other</Key><VersionId>v-other</VersionId><IsLatest>true</IsLatest><Size>1</Size></Version>
  <DeleteMarker><Key>root.txt</Key><VersionId>dm1</VersionId><IsLatest>false</IsLatest></DeleteMarker>
</ListVersionsResult>`)
		case r.URL.Path == "/alpha/root.txt" && q.Has("tagging"):
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <TagSet>
    <Tag><Key>env</Key><Value>prod</Value></Tag>
    <Tag><Key>team</Key><Value>infra</Value></Tag>
  </TagSet>
</Tagging>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_ACCESS_KEY_ID", "SNOWYTESTKEY")
	t.Setenv("SNOWY_SECRET_ACCESS_KEY", "supersecretkeyvalue")

	s3Cmd := newS3Cmd()
	lsCmd, _, err := s3Cmd.Find([]string{"ls"})
	if err != nil {
		t.Fatalf("find s3 ls: %v", err)
	}
	cpCmd, _, err := s3Cmd.Find([]string{"cp"})
	if err != nil {
		t.Fatalf("find s3 cp: %v", err)
	}

	// Prefix + leaf mix: folder marker deduped, control-char keys filtered, size desc on leaf, NoSpace set.
	mixed, mixedDir := lsCmd.ValidArgsFunction(lsCmd, nil, "s3://alpha/")
	wantMixed := []string{"s3://alpha/dir/", "s3://alpha/root.txt\t2.0 KiB"}
	if !slices.Equal(mixed, wantMixed) {
		t.Fatalf("mixed S3 completions = %v, want %v", mixed, wantMixed)
	}
	if mixedDir != (cobra.ShellCompDirectiveNoSpace | cobra.ShellCompDirectiveNoFileComp) {
		t.Fatalf("mixed S3 directive = %v, want NoSpace|NoFileComp", mixedDir)
	}

	// Leaf-only completions: NO NoSpace, current prefix folder marker skipped.
	leaves, leafDir := lsCmd.ValidArgsFunction(lsCmd, nil, "s3://alpha/dir/")
	if !slices.Equal(leaves, []string{"s3://alpha/dir/nested.txt\t512 B"}) {
		t.Fatalf("leaf S3 completions = %v", leaves)
	}
	if leafDir != cobra.ShellCompDirectiveNoFileComp {
		t.Fatalf("leaf S3 directive = %v, want NoFileComp (without NoSpace)", leafDir)
	}

	// completeS3OrLocal: local arg 0 enforces s3:// for arg 1; s3/s3:/s3/ suggest s3://; single 's' keeps local file comp.
	if comps, dir := cpCmd.ValidArgsFunction(cpCmd, []string{"./local.txt"}, ""); !slices.Equal(comps, []string{"s3://"}) || dir != (cobra.ShellCompDirectiveNoSpace|cobra.ShellCompDirectiveNoFileComp) {
		t.Fatalf("cp arg 1 after local = (%v, %v), want [s3://] with NoSpace|NoFileComp", comps, dir)
	}
	for _, partial := range []string{"s3", "s3:", "s3/"} {
		if comps, dir := cpCmd.ValidArgsFunction(cpCmd, nil, partial); !slices.Equal(comps, []string{"s3://"}) || dir != (cobra.ShellCompDirectiveNoSpace|cobra.ShellCompDirectiveNoFileComp) {
			t.Fatalf("cp arg 0 partial %q = (%v, %v), want [s3://] with NoSpace|NoFileComp", partial, comps, dir)
		}
	}
	if comps, dir := cpCmd.ValidArgsFunction(cpCmd, nil, "s"); len(comps) != 0 || dir != cobra.ShellCompDirectiveDefault {
		t.Fatalf("cp arg 0 single 's' = (%v, %v), want Default for local files", comps, dir)
	}

	// completeS3VersionIDs and completeS3TagKeys.
	rt := &s3Runtime{flags: &s3FlagValues{}}
	vCmd := &cobra.Command{Use: "stat"}
	rt.flags.bind(vCmd.Flags())
	vids, vDir := rt.completeS3VersionIDs(vCmd, []string{"s3://alpha/root.txt"}, "")
	wantVIDs := []string{"v2\tlatest, 2.0 KiB", "v1\t1.0 KiB", "dm1\tdelete-marker"}
	if vDir != cobra.ShellCompDirectiveNoFileComp || !slices.Equal(vids, wantVIDs) {
		t.Fatalf("completeS3VersionIDs = (%v, %v), want %v", vids, vDir, wantVIDs)
	}

	tagKeys, tDir := rt.completeS3TagKeys(vCmd, []string{"s3://alpha/root.txt", "env=staging"}, "")
	if tDir != (cobra.ShellCompDirectiveNoSpace|cobra.ShellCompDirectiveNoFileComp) || !slices.Equal(tagKeys, []string{"team=\tinfra"}) {
		t.Fatalf("completeS3TagKeys = (%v, %v), want [team=\tinfra] with NoSpace|NoFileComp", tagKeys, tDir)
	}
}

func countRenderedFlagLines(flagsOutput, flagName string) int {
	prefix := "--" + flagName
	count := 0
	for line := range strings.SplitSeq(flagsOutput, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, prefix+" ") || strings.HasPrefix(trimmed, prefix+"[") || strings.HasPrefix(trimmed, prefix+"\t") || trimmed == prefix {
			count++
		}
	}
	return count
}

func assertServeFlagSectionPartition(t *testing.T, serveCmd *cobra.Command) {
	t.Helper()
	sectionCounts := make(map[string]int)
	for _, sec := range serveFlagSections {
		for _, name := range sec.Flags {
			if serveCmd.Flags().Lookup(name) == nil {
				t.Errorf("serveFlagSections references unknown flag --%s in section %q", name, sec.Title)
			}
			sectionCounts[name]++
			if sectionCounts[name] > 1 {
				t.Errorf("serve flag --%s listed in multiple sections", name)
			}
		}
	}
	serveCmd.Flags().VisitAll(func(f *pflag.Flag) {
		if !f.Hidden && f.Name != "help" && sectionCounts[f.Name] != 1 {
			t.Errorf("serve flag --%s appears in %d sections, want 1", f.Name, sectionCounts[f.Name])
		}
	})
}

func TestServeGroupedHelpContainsEveryFlagOnce(t *testing.T) {
	t.Parallel()

	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	serveCmd := findSubcommand(t, root, "serve")
	assertServeFlagSectionPartition(t, serveCmd)

	res := execCLI(nil, "serve", "--help")
	if res.Code != 0 {
		t.Fatalf("serve --help exited %d: %s", res.Code, res.Stderr)
	}
	for _, title := range []string{
		"Core & Storage Flags:",
		"Auth & Secrets Flags:",
		"Capacity & Maintenance Flags:",
		"HTTP, TLS & Proxy Flags:",
		"Logging, OTel & Audit Flags:",
	} {
		if !strings.Contains(res.Stdout, title) {
			t.Errorf("serve --help missing section header %q", title)
		}
	}
	_, flagsOutput, ok := strings.Cut(res.Stdout, "Core & Storage Flags:")
	if !ok {
		t.Fatalf("serve --help missing Core & Storage Flags section:\n%s", res.Stdout)
	}
	serveCmd.Flags().VisitAll(func(f *pflag.Flag) {
		if !f.Hidden && f.Name != "help" {
			if count := countRenderedFlagLines(flagsOutput, f.Name); count != 1 {
				t.Errorf("serve --help rendered --%s %d times in flag sections, want 1", f.Name, count)
			}
		}
	})
}

func TestCompletionCommandShellsAndSyntaxChecks(t *testing.T) {
	t.Parallel()

	// Verify __complete completion arg 0 (subcommands + shells) and arg 1+.
	c0 := execCLI(nil, "__complete", "completion", "")
	cands, dir := parseCompleteOutput(t, c0.Stdout)
	wantC0 := []string{
		"install\tInstall completions into your shell configuration",
		"uninstall\tRemove installed completions from shell configuration",
		"bash",
		"zsh",
		"fish",
		"powershell",
	}
	if c0.Code != 0 || dir != ":4" || !slices.Equal(cands, wantC0) {
		t.Fatalf("__complete completion '' = (%v, %q, code=%d), want %v", cands, dir, c0.Code, wantC0)
	}
	c1 := execCLI(nil, "__complete", "completion", "bash", "")
	cands1, dir1 := parseCompleteOutput(t, c1.Stdout)
	if c1.Code != 0 || dir1 != ":4" || len(cands1) != 0 {
		t.Fatalf("__complete completion bash '' = (%v, %q, code=%d)", cands1, dir1, c1.Code)
	}

	// Verify powershell + --no-descriptions across all 4 shells.
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		withDesc := execCLI(nil, "completion", shell)
		if withDesc.Code != 0 || len(strings.TrimSpace(withDesc.Stdout)) == 0 {
			t.Fatalf("completion %s failed: code=%d stderr=%q", shell, withDesc.Code, withDesc.Stderr)
		}
		noDesc := execCLI(nil, "completion", shell, "--no-descriptions")
		if noDesc.Code != 0 || len(strings.TrimSpace(noDesc.Stdout)) == 0 {
			t.Fatalf("completion %s --no-descriptions failed: code=%d stderr=%q", shell, noDesc.Code, noDesc.Stderr)
		}
		if withDesc.Stdout == noDesc.Stdout {
			t.Errorf("completion %s --no-descriptions produced identical output to default", shell)
		}
	}

	// Run shell syntax checks when shells exist on PATH.
	syntaxChecks := []struct {
		shell string
		bin   string
		args  []string
	}{
		{"bash", "bash", []string{"-n"}},
		{"zsh", "zsh", []string{"-n"}},
		{"fish", "fish", []string{"-n"}},
	}
	for _, sc := range syntaxChecks {
		binPath, err := exec.LookPath(sc.bin)
		if err != nil {
			continue
		}
		res := execCLI(nil, "completion", sc.shell)
		if res.Code != 0 {
			t.Fatalf("completion %s failed: %s", sc.shell, res.Stderr)
		}
		cmd := exec.CommandContext(t.Context(), binPath, sc.args...) //nolint:gosec // G204: fixed shell binary syntax check in test
		cmd.Stdin = strings.NewReader(res.Stdout)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Errorf("%s -n rejected generated completion script: %v (%s)", sc.shell, err, stderr.String())
		}
	}
}

func TestCompletionDirectivesAndHelpPadding(t *testing.T) {
	t.Parallel()

	// All 14 --*-dir flags emit :16 (ShellCompDirectiveFilterDirs).
	dirCases := [][]string{
		{"__complete", "serve", "--data-dir", ""},
		{"__complete", "serve", "--db-dir", ""},
		{"__complete", "serve", "--cas-dir", ""},
		{"__complete", "serve", "--buckets-dir", ""},
		{"__complete", "serve", "--backup-dir", ""},
		{"__complete", "serve", "--vectors-dir", ""},
		{"__complete", "restore", "--data-dir", ""},
		{"__complete", "restore", "--db-dir", ""},
		{"__complete", "restore", "--cas-dir", ""},
		{"__complete", "restore", "--buckets-dir", ""},
		{"__complete", "restore", "--backup-dir", ""},
		{"__complete", "restore", "--vectors-dir", ""},
		{"__complete", "encryption", "rotate", "--data-dir", ""},
		{"__complete", "encryption", "rotate", "--db-dir", ""},
	}
	for _, args := range dirCases {
		res := execCLI(nil, args...)
		_, dir := parseCompleteOutput(t, res.Stdout)
		if res.Code != 0 || dir != ":16" {
			t.Errorf("%v = (code=%d, dir=%q), want :16", args, res.Code, dir)
		}
	}

	// Extension-filtered files emit :8 (ShellCompDirectiveFilterFileExt).
	extCases := []struct {
		args     []string
		wantExts []string
	}{
		{[]string{"__complete", "serve", "--tls-cert", ""}, []string{"pem", "crt", "cer"}},
		{[]string{"__complete", "serve", "--tls-key", ""}, []string{"pem", "key"}},
		{[]string{"__complete", "healthcheck", "--ca-cert", ""}, []string{"pem", "crt", "cer"}},
		{[]string{"__complete", "encryption", "rotate", "--ca-cert", ""}, []string{"pem", "crt", "cer"}},
		{[]string{"__complete", "restore", ""}, []string{"sqlite", "db"}},
	}
	for _, tc := range extCases {
		res := execCLI(nil, tc.args...)
		cands, dir := parseCompleteOutput(t, res.Stdout)
		if res.Code != 0 || dir != ":8" || !slices.Equal(cands, tc.wantExts) {
			t.Errorf("%v = (%v, %q, code=%d), want (%v, :8)", tc.args, cands, dir, res.Code, tc.wantExts)
		}
	}

	// NoArgs commands, restore arg 1+, and non-path flags emit :4 (ShellCompDirectiveNoFileComp).
	noFileCases := [][]string{
		{"__complete", "version", ""},
		{"__complete", "serve", ""},
		{"__complete", "healthcheck", ""},
		{"__complete", "encryption", "rotate", ""},
		{"__complete", "audit", "hash", ""},
		{"__complete", "restore", "snap.sqlite", ""},
		{"__complete", "serve", "--listen", ""},
		{"__complete", "serve", "--master-key", ""},
		{"__complete", "healthcheck", "--url", ""},
		{"__complete", "encryption", "rotate", "--token", ""},
		{"__complete", "audit", "hash", "--master-key", ""},
	}
	for _, args := range noFileCases {
		res := execCLI(nil, args...)
		cands, dir := parseCompleteOutput(t, res.Stdout)
		if res.Code != 0 || dir != ":4" || len(cands) != 0 {
			t.Errorf("%v = (%v, %q, code=%d), want ([], :4)", args, cands, dir, res.Code)
		}
	}

	// Verify >=2 spaces between command names and Short descriptions in root --help (e.g. healthcheck).
	helpRes := execCLI(nil, "--help")
	if helpRes.Code != 0 {
		t.Fatalf("root --help failed: %s", helpRes.Stderr)
	}
	if !strings.Contains(helpRes.Stdout, "  healthcheck  ") {
		t.Fatalf("root --help missing >=2 spaces after healthcheck:\n%s", helpRes.Stdout)
	}

	// Verify Short <= 60 chars on owned commands.
	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	for _, path := range [][]string{
		{"serve"}, {"restore"}, {"healthcheck"}, {"version"}, {"completion"},
		{"completion", "install"}, {"completion", "uninstall"},
		{"audit"}, {"audit", "hash"}, {"encryption"}, {"encryption", "rotate"},
	} {
		cmd, _, err := root.Find(path)
		if err != nil {
			t.Fatalf("find %v: %v", path, err)
		}
		if len(cmd.Short) > 60 {
			t.Errorf("%s Short length = %d (> 60): %q", cmd.CommandPath(), len(cmd.Short), cmd.Short)
		}
	}
}

func TestIsCobraUsageErrorFlagConstraints(t *testing.T) {
	t.Parallel()

	cases := []string{
		`required flag(s) "dimension" not set`,
		`if any flags in the group [owner clear-owner] are set none of the others can be; [clear-owner owner] were all set`,
		`if any flags in the group [tls-cert tls-key] are set they must all be set; missing [tls-key]`,
		`at least one of the flags in the group [file vector] is required`,
	}
	for _, msg := range cases {
		if !isCobraUsageError(msg) {
			t.Errorf("isCobraUsageError(%q) = false, want true", msg)
		}
		ce := classifyError(usageStringErr(msg))
		if ce.ExitCode != ExitUsage {
			t.Errorf("classifyError(%q).ExitCode = %d, want %d", msg, ce.ExitCode, ExitUsage)
		}
	}
}

type usageStringErr string

func (e usageStringErr) Error() string { return string(e) }
