package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func TestResolveS3ClientConfigAccessAndSecretKeyFlags(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	lookup := mapEnvLookup(map[string]string{
		"HOME":                    home,
		"XDG_CONFIG_HOME":         filepath.Join(home, ".config"),
		"SNOWY_ACCESS_KEY_ID":     "ENV_KEY",
		"SNOWY_SECRET_ACCESS_KEY": "ENV_SECRET",
	})
	if err := SaveProfiles(lookup, ProfilesFile{
		ActiveProfile: "default",
		Profiles: map[string]Profile{
			"default": {Addr: "http://127.0.0.1:9000", AccessKeyID: "PROF_KEY", SecretAccessKey: "PROF_SECRET"},
		},
	}); err != nil {
		t.Fatalf("SaveProfiles: %v", err)
	}

	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	var flags s3FlagValues
	flags.bind(fs)
	if err := fs.Parse([]string{"--access-key=FLAG_KEY", "--secret-key=FLAG_SECRET", "--session-token=FLAG_SESSION"}); err != nil {
		t.Fatalf("fs.Parse: %v", err)
	}
	cfg, err := ResolveS3ClientConfig(fs, &flags, lookup)
	if err != nil || cfg.Addr != "http://127.0.0.1:9000" || cfg.AccessKeyID != "FLAG_KEY" || cfg.SecretAccessKey != "FLAG_SECRET" || cfg.SessionToken != "FLAG_SESSION" {
		t.Fatalf("ResolveS3ClientConfig creds = (%+v, %v)", cfg, err)
	}
}

func TestParseTagPairsValidation(t *testing.T) {
	t.Parallel()

	tags, err := parseTagPairs([]string{"z=last", "a=first", "eq=x=y"})
	if err != nil || len(tags) != 3 || tags[0].Key != "a" || tags[1].Key != "eq" || tags[1].Value != "x=y" || tags[2].Key != "z" {
		t.Fatalf("parseTagPairs valid = (%+v, %v)", tags, err)
	}
	if got := encodeTaggingHeader(tags); got != "a=first&eq=x%3Dy&z=last" {
		t.Fatalf("encodeTaggingHeader = %q", got)
	}
	for _, bad := range [][]string{{"missing-equals"}, {"=empty-key"}, {"dup=1", "dup=2"}} {
		if _, err := parseTagPairs(bad); err == nil {
			t.Errorf("parseTagPairs(%v) unexpectedly succeeded", bad)
		}
	}
}

func TestS3VersioningSpecificVersionCopyTagRmAndMultipartTags(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "ver-s3", "cas")
	env.CreateBucket(t, "dest-s3", "cas")

	if res := execCLI(nil, "bucket", "versioning", "enable", "ver-s3"); res.Code != 0 {
		t.Fatalf("enable versioning: %s", res.Stderr)
	}

	// 1. Upload v1, v2, a sibling key, and a >5 MiB multipart stdin object with --tags.
	if _, stderr, err := execS3Cmd(strings.NewReader("version-one"), "cp", "--tags", "env=dev,owner=alice", "-", "s3://ver-s3/doc.txt"); err != nil {
		t.Fatalf("cp v1: %v (%s)", err, stderr)
	}
	statJSON, _, err := execS3Cmd(nil, "stat", "s3://ver-s3/doc.txt", "-o", "json")
	var statV1 s3StatResult
	if err != nil || json.Unmarshal([]byte(statJSON), &statV1) != nil || statV1.VersionID == "" {
		t.Fatalf("stat v1 = (%q, %v)", statJSON, err)
	}
	if _, _, err := execS3Cmd(strings.NewReader("version-two"), "cp", "--tags", "env=staging", "-", "s3://ver-s3/doc.txt"); err != nil {
		t.Fatalf("cp v2: %v", err)
	}
	if _, _, err := execS3Cmd(strings.NewReader("sibling"), "cp", "-", "s3://ver-s3/doc.txt.bak"); err != nil {
		t.Fatalf("cp sibling: %v", err)
	}

	mpuBody := bytes.Repeat([]byte("m"), 5*1024*1024+16)
	if _, stderr, err := execS3Cmd(bytes.NewReader(mpuBody), "cp", "--tags", "upload=mpu", "-", "s3://ver-s3/mpu.bin"); err != nil {
		t.Fatalf("cp multipart with tags: %v (%s)", err, stderr)
	}
	if tagOut, _, err := execS3Cmd(nil, "tag", "get", "s3://ver-s3/mpu.bin", "-o", "json"); err != nil || !strings.Contains(tagOut, `"value": "mpu"`) {
		t.Fatalf("multipart tags = (%q, %v)", tagOut, err)
	}

	// 2. --version-id copy (S3->S3 with tag replace) & targeted --version-id tag mutation leave v2 untouched.
	if _, _, err := execS3Cmd(nil, "cp", "--version-id", statV1.VersionID, "--tags", "copied=yes", "s3://ver-s3/doc.txt", "s3://dest-s3/from-v1.txt"); err != nil {
		t.Fatalf("cp --version-id S3->S3: %v", err)
	}
	if body, _, err := execS3Cmd(nil, "cp", "s3://dest-s3/from-v1.txt", "-"); err != nil || body != "version-one" {
		t.Fatalf("copied v1 body = (%q, %v)", body, err)
	}
	if tags, _, err := execS3Cmd(nil, "tag", "get", "s3://dest-s3/from-v1.txt", "-o", "json"); err != nil || !strings.Contains(tags, `"copied"`) || strings.Contains(tags, `"owner"`) {
		t.Fatalf("replaced tags = (%q, %v)", tags, err)
	}

	if _, _, err := execS3Cmd(nil, "tag", "set", "--version-id", statV1.VersionID, "s3://ver-s3/doc.txt", "env=prod"); err != nil {
		t.Fatalf("tag set v1: %v", err)
	}
	if v2Tags, _, err := execS3Cmd(nil, "tag", "get", "s3://ver-s3/doc.txt", "-o", "json"); err != nil || !strings.Contains(v2Tags, `"staging"`) {
		t.Fatalf("v2 tags altered: (%q, %v)", v2Tags, err)
	}

	// 3. Exact-key --all-versions purge does NOT delete sibling prefix doc.txt.bak.
	if _, _, err := execS3Cmd(nil, "rm", "--all-versions", "-y", "s3://ver-s3/doc.txt"); err != nil {
		t.Fatalf("rm --all-versions doc.txt: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://ver-s3/doc.txt.bak"); err != nil {
		t.Fatalf("sibling key doc.txt.bak unexpectedly deleted: %v", err)
	}

	// 4. Local flag guards for mutually exclusive version/tag flags.
	tmpDir := t.TempDir()
	for _, badArgs := range [][]string{
		{"ls", "--versions"},
		{"cp", "--version-id", "v1", "--recursive", "s3://dest-s3/a", tmpDir},
		{"cp", "--tags", "k=v", "s3://dest-s3/from-v1.txt", tmpDir},
		{"rm", "--version-id", "v1", "--all-versions", "s3://dest-s3/from-v1.txt"},
		{"rm", "--version-id", "v1", "--recursive", "s3://dest-s3/"},
	} {
		if _, _, err := execS3Cmd(nil, badArgs...); err == nil {
			t.Errorf("s3 %v unexpectedly succeeded", badArgs)
		}
	}
}

type fakeVerEntry struct {
	Key       string
	VersionID string
	IsMarker  bool
}

type fakeVersionedS3Server struct {
	mu             sync.Mutex
	listCalls      int
	seenKeyMarkers []string
	seenVIDMarkers []string
	entries        []fakeVerEntry
	stalledDelete  bool
}

func (f *fakeVersionedS3Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	q := r.URL.Query()
	switch {
	case r.Method == http.MethodGet && q.Has("versions"):
		f.handleListVersions(w, q)
	case r.Method == http.MethodPost && q.Has("delete"):
		f.handleDeleteObjects(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeVersionedS3Server) handleListVersions(w http.ResponseWriter, q interface{ Get(string) string }) {
	f.listCalls++
	f.seenKeyMarkers = append(f.seenKeyMarkers, q.Get("key-marker"))
	f.seenVIDMarkers = append(f.seenVIDMarkers, q.Get("version-id-marker"))

	const pageLimit = 2
	page := f.entries
	truncated := len(page) > pageLimit
	var nextKey, nextVID string
	if truncated {
		page = page[:pageLimit]
		nextKey, nextVID = page[len(page)-1].Key, page[len(page)-1].VersionID
	}

	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>bkt</Name>`)
	fmt.Fprintf(&sb, "<IsTruncated>%t</IsTruncated>", truncated)
	if truncated {
		fmt.Fprintf(&sb, "<NextKeyMarker>%s</NextKeyMarker><NextVersionIdMarker>%s</NextVersionIdMarker>", nextKey, nextVID)
	}
	for _, e := range page {
		if e.IsMarker {
			fmt.Fprintf(&sb, "<DeleteMarker><Key>%s</Key><VersionId>%s</VersionId><IsLatest>false</IsLatest><LastModified>2026-12-07T00:00:00Z</LastModified></DeleteMarker>", e.Key, e.VersionID)
		} else {
			fmt.Fprintf(&sb, "<Version><Key>%s</Key><VersionId>%s</VersionId><IsLatest>false</IsLatest><LastModified>2026-12-07T00:00:00Z</LastModified><ETag>\"abc\"</ETag><Size>3</Size></Version>", e.Key, e.VersionID)
		}
	}
	sb.WriteString(`</ListVersionsResult>`)
	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(sb.String()))
}

func (f *fakeVersionedS3Server) handleDeleteObjects(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Objects []struct {
			Key       string `xml:"Key"`
			VersionID string `xml:"VersionId"`
		} `xml:"Object"`
	}
	if err := xml.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?><DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	if !f.stalledDelete {
		for _, obj := range req.Objects {
			if f.removeEntry(obj.Key, obj.VersionID) {
				fmt.Fprintf(&sb, "<Deleted><Key>%s</Key><VersionId>%s</VersionId></Deleted>", obj.Key, obj.VersionID)
			}
		}
	}
	sb.WriteString(`</DeleteResult>`)
	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(sb.String()))
}

func (f *fakeVersionedS3Server) removeEntry(key, vid string) bool {
	for i, e := range f.entries {
		if e.Key == key && e.VersionID == vid {
			f.entries = append(f.entries[:i], f.entries[i+1:]...)
			return true
		}
	}
	return false
}

func TestRunS3RmAllVersionsRelistsFromStartAcrossPages(t *testing.T) {
	t.Parallel()

	fake := &fakeVersionedS3Server{
		entries: []fakeVerEntry{
			{Key: "big.txt", VersionID: "v3"},
			{Key: "big.txt", VersionID: "v2", IsMarker: true},
			{Key: "big.txt", VersionID: "v1"},
			{Key: "big.txt.keep", VersionID: "k1"},
		},
	}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	client, hc, err := newS3Client(context.Background(), S3ClientConfig{
		Addr: srv.URL, AccessKeyID: "test-ak", SecretAccessKey: "test-sk",
	})
	if err != nil {
		t.Fatalf("newS3Client: %v", err)
	}
	defer hc.CloseIdleConnections()

	var out bytes.Buffer
	rmCmd := &cobra.Command{}
	rmCmd.SetContext(context.Background())
	rmCmd.SetOut(&out)
	if err := runS3RmAllVersions(rmCmd, client, S3URI{Bucket: "bkt", Key: "big.txt"}, false, false, OutputTable, false); err != nil {
		t.Fatalf("runS3RmAllVersions: %v", err)
	}

	fake.mu.Lock()
	calls, rem, km, vm := fake.listCalls, append([]fakeVerEntry(nil), fake.entries...), append([]string(nil), fake.seenKeyMarkers...), append([]string(nil), fake.seenVIDMarkers...)
	fake.mu.Unlock()

	if calls != 2 || len(rem) != 1 || rem[0].Key != "big.txt.keep" {
		t.Fatalf("calls=%d rem=%+v, want calls=2 rem=[big.txt.keep]", calls, rem)
	}
	for i := range km {
		if km[i] != "" || vm[i] != "" {
			t.Fatalf("call %d passed stale markers (%q, %q)", i, km[i], vm[i])
		}
	}
	for _, want := range []string{"(version v3)", "(version v2)", "(version v1)"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output missing %q:\n%s", want, out.String())
		}
	}

	// Progress guard fails cleanly instead of looping forever if DeleteObjects deletes nothing.
	fake.mu.Lock()
	fake.stalledDelete = true
	fake.mu.Unlock()
	if err := runS3RmAllVersions(rmCmd, client, S3URI{Bucket: "bkt", Key: "big.txt.keep"}, false, false, OutputTable, false); err == nil || !strings.Contains(err.Error(), "progress") {
		t.Fatalf("stalled delete err = %v, want progress-guard error", err)
	}
}

func TestS3TagRmLockComplianceAndBypassGovernanceGuardrails(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)

	if res := execCLI(nil, "bucket", "create", "guard-worm", "--type", "cas", "--object-lock"); res.Code != 0 {
		t.Fatalf("bucket create --object-lock: %s", res.Stderr)
	}
	if res := execCLI(strings.NewReader("payload"), "s3", "cp", "--tags", "env=prod", "-", "s3://guard-worm/doc.txt"); res.Code != 0 {
		t.Fatalf("s3 cp: %s", res.Stderr)
	}
	var st s3StatResult
	statRes := execCLI(nil, "s3", "stat", "s3://guard-worm/doc.txt", "-o", "json")
	if statRes.Code != 0 || json.Unmarshal([]byte(statRes.Stdout), &st) != nil || st.VersionID == "" {
		t.Fatalf("s3 stat = (%+v, parsed=%+v)", statRes, st)
	}

	assertS3TagRmContract(t, "s3://guard-worm/doc.txt")
	assertS3LockQuietAndComplianceGuard(t, "s3://guard-worm/doc.txt", st.VersionID)
	assertS3RmVersionBypassGovernanceGuard(t, "s3://guard-worm/doc.txt", st.VersionID)
}

func assertS3TagRmContract(t *testing.T, uri string) {
	t.Helper()

	// Non-TTY without -y exits 2.
	noYes := execCLI(nil, "s3", "tag", "rm", uri)
	if noYes.Code != ExitUsage || !strings.Contains(noYes.Stderr, "-y") {
		t.Fatalf("s3 tag rm without -y = %+v, want exit 2 with -y", noYes)
	}

	// With -y emits Title Case + period.
	rmRes := execCLI(nil, "s3", "tag", "rm", uri, "-y")
	if rmRes.Code != 0 || rmRes.Stdout != "Deleted tags on "+uri+".\n" {
		t.Fatalf("s3 tag rm -y = %+v", rmRes)
	}

	// Re-tag and remove with -o json to verify uniform boolean deleted envelope.
	if res := execCLI(nil, "s3", "tag", "set", uri, "k=v"); res.Code != 0 {
		t.Fatalf("s3 tag set: %s", res.Stderr)
	}
	jsonRes := execCLI(nil, "s3", "tag", "rm", uri, "-y", "-o", "json")
	var payload struct {
		Deleted bool   `json:"deleted"`
		Bucket  string `json:"bucket"`
		Key     string `json:"key"`
	}
	if jsonRes.Code != 0 || json.Unmarshal([]byte(jsonRes.Stdout), &payload) != nil || !payload.Deleted || payload.Bucket != "guard-worm" || payload.Key != "doc.txt" {
		t.Fatalf("s3 tag rm -y -o json = (%+v, parsed=%+v)", jsonRes, payload)
	}

	// -q suppresses output.
	quietRes := execCLI(nil, "s3", "tag", "rm", uri, "-y", "-q")
	if quietRes.Code != 0 || quietRes.Stdout != "" || quietRes.Stderr != "" {
		t.Fatalf("s3 tag rm -y -q = %+v, want silent", quietRes)
	}
}

func assertS3LockQuietAndComplianceGuard(t *testing.T, uri, versionID string) {
	t.Helper()

	// Unlocked `s3 lock get -q` prints "-" (not KV table).
	if res := execCLI(nil, "s3", "lock", "get", uri, "-q"); res.Code != 0 || res.Stdout != "-\n" {
		t.Fatalf("s3 lock get -q unlocked = %+v, want '-\\n'", res)
	}

	future := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second).Format(time.RFC3339)

	// COMPLIANCE without -y exits 2 without mutating.
	noYes := execCLI(nil, "s3", "lock", "set-retention", uri, "--mode", "COMPLIANCE", "--retain-until", future)
	if noYes.Code != ExitUsage || !strings.Contains(noYes.Stderr, "-y") {
		t.Fatalf("s3 lock set-retention COMPLIANCE without -y = %+v, want exit 2 with -y", noYes)
	}

	// GOVERNANCE does not require -y, updates `s3 lock get -q`, and --clear emits Title Case + period.
	if res := execCLI(nil, "s3", "lock", "set-retention", uri, "--mode", "GOVERNANCE", "--retain-until", future); res.Code != 0 {
		t.Fatalf("s3 lock set-retention GOVERNANCE: %s", res.Stderr)
	}
	if res := execCLI(nil, "s3", "lock", "get", uri, "-q"); res.Code != 0 || res.Stdout != "GOVERNANCE\n" {
		t.Fatalf("s3 lock get -q GOVERNANCE = %+v", res)
	}
	if res := execCLI(nil, "s3", "lock", "set-legal-hold", uri, "--status", "ON"); res.Code != 0 {
		t.Fatalf("s3 lock set-legal-hold ON: %s", res.Stderr)
	}
	if res := execCLI(nil, "s3", "lock", "get", uri, "-q"); res.Code != 0 || res.Stdout != "GOVERNANCE\tON\n" {
		t.Fatalf("s3 lock get -q GOVERNANCE+ON = %+v", res)
	}
	clearRes := execCLI(nil, "s3", "lock", "set-retention", uri, "--version-id", versionID, "--clear", "--bypass-governance")
	if clearRes.Code != 0 || clearRes.Stdout != fmt.Sprintf("Cleared retention on %s (version %s).\n", uri, versionID) {
		t.Fatalf("s3 lock set-retention --clear = %+v", clearRes)
	}
	if res := execCLI(nil, "s3", "lock", "get", uri, "-q"); res.Code != 0 || res.Stdout != "ON\n" {
		t.Fatalf("s3 lock get -q ON only = %+v", res)
	}
	if res := execCLI(nil, "s3", "lock", "set-legal-hold", uri, "--status", "OFF"); res.Code != 0 {
		t.Fatalf("s3 lock set-legal-hold OFF: %s", res.Stderr)
	}

	// Re-apply GOVERNANCE for the bypass-governance rm check below.
	if res := execCLI(nil, "s3", "lock", "set-retention", uri, "--version-id", versionID, "--mode", "GOVERNANCE", "--retain-until", future); res.Code != 0 {
		t.Fatalf("re-apply GOVERNANCE: %s", res.Stderr)
	}
}

func assertS3RmVersionBypassGovernanceGuard(t *testing.T, uri, versionID string) {
	t.Helper()

	// Non-TTY `s3 rm --version-id --bypass-governance` without -y exits 2.
	noYes := execCLI(nil, "s3", "rm", "--version-id", versionID, "--bypass-governance", uri)
	if noYes.Code != ExitUsage || !strings.Contains(noYes.Stderr, "-y") {
		t.Fatalf("s3 rm --version-id --bypass-governance without -y = %+v, want exit 2 with -y", noYes)
	}

	// With -y succeeds and prints Title Case + period.
	rmRes := execCLI(nil, "s3", "rm", "--version-id", versionID, "--bypass-governance", "-y", uri)
	want := fmt.Sprintf("Deleted %s (version %s).\n", uri, versionID)
	if rmRes.Code != 0 || rmRes.Stdout != want {
		t.Fatalf("s3 rm --version-id --bypass-governance -y = %+v, want stdout=%q", rmRes, want)
	}

	// Empty `--all-versions` writes notice to stderr and emits uniform JSON with `"deleted": true, "items": []`.
	emptyRes := execCLI(nil, "s3", "rm", "--all-versions", "-y", "s3://guard-worm/no-such-key.txt")
	if emptyRes.Code != 0 || emptyRes.Stdout != "" || !strings.Contains(emptyRes.Stderr, "No matching objects found.") {
		t.Fatalf("s3 rm --all-versions empty = %+v", emptyRes)
	}
	jsonRes := execCLI(nil, "s3", "rm", "--all-versions", "-y", "s3://guard-worm/no-such-key.txt", "-o", "json")
	var batch s3RmBatchResult
	if jsonRes.Code != 0 || json.Unmarshal([]byte(jsonRes.Stdout), &batch) != nil || !batch.Deleted || batch.Count != 0 || batch.Items == nil {
		t.Fatalf("s3 rm --all-versions empty json = (%+v, parsed=%+v)", jsonRes, batch)
	}
}
