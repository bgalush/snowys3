package cli

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/tests"
)

func TestKeyListScopingAndColumns(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t)

	t.Setenv("SNOWY_ADDR", env.BaseURL)
	t.Setenv("SNOWY_TOKEN", env.AdminToken)

	// Create a member user and keys for both admin and alice.
	tests.DoServerJSON(t, env.Server.Handler, http.MethodPost, "/snowy/api/v1/users", env.AdminToken, nil, map[string]any{
		"username": "alice",
		"kind":     "human",
		"role":     "member",
		"password": "alice-password-123",
	}).AssertStatus(t, http.StatusCreated)
	aliceToken := tests.LoginAdmin(t, env.Server, "alice", "alice-password-123")

	res := execCLI(nil, "key", "create", "admin-key", "-q")
	if res.Code != 0 {
		t.Fatalf("admin key create failed: code=%d stderr=%s", res.Code, res.Stderr)
	}
	adminKeyID := strings.Split(strings.TrimSpace(res.Stdout), "\t")[0]

	res = execCLI(nil, "key", "create", "alice-key", "--user", "alice", "-q")
	if res.Code != 0 {
		t.Fatalf("alice key create failed: code=%d stderr=%s", res.Code, res.Stderr)
	}
	aliceKeyID := strings.Split(strings.TrimSpace(res.Stdout), "\t")[0]

	// Default `key list` for admin shows only admin's own keys, with LAST_USED and without USER column.
	res = execCLI(nil, "key", "list")
	if res.Code != 0 {
		t.Fatalf("key list failed: code=%d stderr=%s", res.Code, res.Stderr)
	}
	headerLine := strings.Split(strings.TrimSpace(res.Stdout), "\n")[0]
	if !strings.Contains(headerLine, "LAST_USED") || strings.Contains(headerLine, "USER") {
		t.Fatalf("unexpected single-user key list header: %q", headerLine)
	}
	if !strings.Contains(res.Stdout, adminKeyID) || strings.Contains(res.Stdout, aliceKeyID) {
		t.Fatalf("default key list should contain only admin key, got:\n%s", res.Stdout)
	}

	// `key list --all` shows both users' keys and includes USER + LAST_USED columns.
	res = execCLI(nil, "key", "list", "--all")
	if res.Code != 0 {
		t.Fatalf("key list --all failed: code=%d stderr=%s", res.Code, res.Stderr)
	}
	headerLine = strings.Split(strings.TrimSpace(res.Stdout), "\n")[0]
	if !strings.Contains(headerLine, "USER") || !strings.Contains(headerLine, "LAST_USED") {
		t.Fatalf("expected USER and LAST_USED headers in key list --all, got: %q", headerLine)
	}
	if !strings.Contains(res.Stdout, adminKeyID) || !strings.Contains(res.Stdout, aliceKeyID) {
		t.Fatalf("key list --all missing expected keys:\n%s", res.Stdout)
	}
	if !strings.Contains(res.Stdout, "admin") || !strings.Contains(res.Stdout, "alice") {
		t.Fatalf("key list --all missing owner usernames:\n%s", res.Stdout)
	}

	// Combining --all and --user fails with usage error (exit 2).
	res = execCLI(nil, "key", "list", "--all", "--user", "alice")
	if res.Code != ExitUsage {
		t.Fatalf("key list --all --user code = %d, want %d (stderr=%s)", res.Code, ExitUsage, res.Stderr)
	}

	// Member calling `key list --all` fails with auth/forbidden exit code (3).
	res = execCLI(nil, "key", "list", "--all", "--token", aliceToken)
	if res.Code != ExitAuth {
		t.Fatalf("member key list --all code = %d, want %d (stderr=%s)", res.Code, ExitAuth, res.Stderr)
	}
}

func TestKeyGetUpdateDeleteNameLookupClearFlagsQuietAndJSON(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t)

	t.Setenv("SNOWY_ADDR", env.BaseURL)
	t.Setenv("SNOWY_TOKEN", env.AdminToken)

	tests.DoServerJSON(t, env.Server.Handler, http.MethodPost, "/snowy/api/v1/users", env.AdminToken, nil, map[string]any{
		"username": "alice",
		"kind":     "human",
		"role":     "member",
		"password": "alice-password-123",
	}).AssertStatus(t, http.StatusCreated)

	res := execCLI(nil, "key", "create", "ci-key", "--user", "alice", "--expires", "30d", "--default-bucket-type", "filetree", "-q")
	if res.Code != 0 {
		t.Fatalf("key create failed: code=%d stderr=%s", res.Code, res.Stderr)
	}
	parts := strings.Split(strings.TrimSpace(res.Stdout), "\t")
	if len(parts) != 2 {
		t.Fatalf("expected access_key_id\\tsecret_access_key, got %q", res.Stdout)
	}
	keyID := parts[0]

	// `key get` by name + --user displays UPDATED and USER; `-q` prints primary access_key_id.
	res = execCLI(nil, "key", "get", "ci-key", "--user", "alice")
	if res.Code != 0 {
		t.Fatalf("key get by name failed: code=%d stderr=%s", res.Code, res.Stderr)
	}
	for _, want := range []string{"ACCESS_KEY", keyID, "USER", "alice", "UPDATED"} {
		if !strings.Contains(res.Stdout, want) {
			t.Fatalf("key get output missing %q:\n%s", want, res.Stdout)
		}
	}

	res = execCLI(nil, "key", "get", "ci-key", "--user", "alice", "-q")
	if res.Code != 0 || strings.TrimSpace(res.Stdout) != keyID {
		t.Fatalf("key get -q = (code=%d, stdout=%q, stderr=%s), want %q", res.Code, res.Stdout, res.Stderr, keyID)
	}

	// Conflicting or empty optional flags fail with ExitUsage (2).
	for _, args := range [][]string{
		{"key", "update", "ci-key", "--user", "alice", "--expires", "10d", "--clear-expires"},
		{"key", "update", "ci-key", "--user", "alice", "--default-bucket-type", "cas", "--clear-default-bucket-type"},
		{"key", "update", "ci-key", "--user", "alice", "--expires", ""},
		{"key", "update", "ci-key", "--user", "alice", "--default-bucket-type", ""},
	} {
		r := execCLI(nil, args...)
		if r.Code != ExitUsage {
			t.Fatalf("args %v: code=%d, want %d (stderr=%s)", args, r.Code, ExitUsage, r.Stderr)
		}
	}

	// `key update` with --clear-expires and --clear-default-bucket-type clears both fields; -q is silent.
	res = execCLI(nil, "key", "update", "ci-key", "--user", "alice", "--clear-expires", "--clear-default-bucket-type", "-q")
	if res.Code != 0 || res.Stdout != "" {
		t.Fatalf("key update -q = (code=%d, stdout=%q, stderr=%s), want silent success", res.Code, res.Stdout, res.Stderr)
	}

	res = execCLI(nil, "key", "get", "ci-key", "--user", "alice", "-o", "json")
	if res.Code != 0 {
		t.Fatalf("key get json after clear failed: code=%d stderr=%s", res.Code, res.Stderr)
	}
	var cred apiS3Credential
	if err := json.Unmarshal([]byte(res.Stdout), &cred); err != nil {
		t.Fatalf("unmarshal key json: %v", err)
	}
	if cred.ExpiresAt != nil || cred.DefaultBucketType != nil {
		t.Fatalf("expected cleared expires_at and default_bucket_type, got expires=%v bucket_type=%v", cred.ExpiresAt, cred.DefaultBucketType)
	}

	// `key delete` by name + --user emits uniform {"deleted": true, "access_key_id": ...} JSON envelope.
	res = execCLI(nil, "key", "delete", "ci-key", "--user", "alice", "-y", "-o", "json")
	if res.Code != 0 {
		t.Fatalf("key delete json failed: code=%d stderr=%s", res.Code, res.Stderr)
	}
	var delEnv map[string]any
	if err := json.Unmarshal([]byte(res.Stdout), &delEnv); err != nil {
		t.Fatalf("unmarshal key delete json: %v", err)
	}
	if delEnv["deleted"] != true || delEnv["access_key_id"] != "ci-key" {
		t.Fatalf("unexpected key delete envelope: %#v", delEnv)
	}
}

func TestTokenClearFlagsQuietAndDeleteJSONEnvelope(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t)

	t.Setenv("SNOWY_ADDR", env.BaseURL)
	t.Setenv("SNOWY_TOKEN", env.AdminToken)

	res := execCLI(nil, "token", "create", "ci-tok", "--expires", "30d", "-o", "json")
	if res.Code != 0 {
		t.Fatalf("token create failed: code=%d stderr=%s", res.Code, res.Stderr)
	}
	var created apiCreateTokenResponse
	if err := json.Unmarshal([]byte(res.Stdout), &created); err != nil {
		t.Fatalf("unmarshal token create: %v", err)
	}

	// `token get -q` prints primary token_id.
	res = execCLI(nil, "token", "get", "ci-tok", "-q")
	if res.Code != 0 || strings.TrimSpace(res.Stdout) != created.TokenInfo.TokenID {
		t.Fatalf("token get -q = (code=%d, stdout=%q, stderr=%s), want %q", res.Code, res.Stdout, res.Stderr, created.TokenInfo.TokenID)
	}

	// Conflicting or empty --expires fails with ExitUsage (2).
	for _, args := range [][]string{
		{"token", "update", "ci-tok", "--expires", "10d", "--clear-expires"},
		{"token", "update", "ci-tok", "--expires", ""},
	} {
		r := execCLI(nil, args...)
		if r.Code != ExitUsage {
			t.Fatalf("args %v: code=%d, want %d (stderr=%s)", args, r.Code, ExitUsage, r.Stderr)
		}
	}

	// `token update --clear-expires -q` clears expiry silently.
	res = execCLI(nil, "token", "update", "ci-tok", "--clear-expires", "-q")
	if res.Code != 0 || res.Stdout != "" {
		t.Fatalf("token update -q = (code=%d, stdout=%q, stderr=%s), want silent success", res.Code, res.Stdout, res.Stderr)
	}

	res = execCLI(nil, "token", "get", "ci-tok", "-o", "json")
	if res.Code != 0 {
		t.Fatalf("token get json after clear failed: code=%d stderr=%s", res.Code, res.Stderr)
	}
	var tok apiToken
	if err := json.Unmarshal([]byte(res.Stdout), &tok); err != nil {
		t.Fatalf("unmarshal token json: %v", err)
	}
	if tok.ExpiresAt != nil {
		t.Fatalf("expected cleared expires_at, got %v", *tok.ExpiresAt)
	}

	// `token delete` emits uniform {"deleted": true, "token_id": ...} JSON envelope.
	res = execCLI(nil, "token", "delete", "ci-tok", "-y", "-o", "json")
	if res.Code != 0 {
		t.Fatalf("token delete json failed: code=%d stderr=%s", res.Code, res.Stderr)
	}
	var delEnv map[string]any
	if err := json.Unmarshal([]byte(res.Stdout), &delEnv); err != nil {
		t.Fatalf("unmarshal token delete json: %v", err)
	}
	if delEnv["deleted"] != true || delEnv["token_id"] != "ci-tok" {
		t.Fatalf("unexpected token delete envelope: %#v", delEnv)
	}
}
