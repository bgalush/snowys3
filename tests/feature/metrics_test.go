package feature_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	metricshandler "github.com/bgalush/snowys3/handlers/metrics"
	imetrics "github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

var forbiddenMetricLabels = []string{
	"key", "object", "object_key", "user", "user_id", "username",
	"token", "token_id", "access_key", "ip", "client_ip", "remote_addr", "path", "uri",
}

func TestMetricsEndpointRBACAndMetricsPublic(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "metrics-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "metrics-auditor" })
	member := client.Create(factories.User, func(u *models.User) { u.Username = "metrics-member" })
	disabledAuditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "disabled-auditor" })

	adminToken := mintAPITokenForTest(t, client, &admin, admin.Username, "admin-scrape", nil)
	auditorToken := mintAPITokenForTest(t, client, &admin, auditor.Username, "auditor-scrape", nil)
	memberToken := mintAPITokenForTest(t, client, &admin, member.Username, "member-scrape", nil)
	disabledToken := mintAPITokenForTest(t, client, &admin, disabledAuditor.Username, "disabled-scrape", nil)

	exp := client.Now().Add(time.Hour).UTC()
	expiredToken := mintAPITokenForTest(t, client, &admin, auditor.Username, "expired-scrape", &exp)

	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/users/"+disabledAuditor.Username, map[string]any{"disabled": true}).AssertOK()
	client.Travel(2 * time.Hour)

	reg := imetrics.NewRegistry()
	reg.RecordHTTPRequest(imetrics.PlaneControl, http.MethodGet, http.StatusOK, 12*time.Millisecond)
	reg.RecordS3Operation(imetrics.S3OpListBuckets, imetrics.S3StatusOK)

	protected := metricshandler.Handler(false, reg)
	public := metricshandler.Handler(true, reg)

	// Table-driven RBAC, auth, method, and --metrics-public checks.
	for _, tc := range []struct {
		name      string
		handler   http.Handler
		method    string
		host      string
		auth      string
		wantCode  int
		wantEmpty bool
		wantMsg   string
		wantHdr   [2]string
	}{
		{"unauth GET", protected, http.MethodGet, "prometheus.internal:9000", "", http.StatusUnauthorized, false, "Unauthenticated.", [2]string{"WWW-Authenticate", "Bearer"}},
		{"unauth HEAD", protected, http.MethodHead, "prometheus.internal:9000", "", http.StatusUnauthorized, true, "", [2]string{}},
		{"basic auth", protected, http.MethodGet, "127.0.0.1:9000", "Basic dXNlcjpwYXNz", http.StatusUnauthorized, false, "", [2]string{}},
		{"empty bearer", protected, http.MethodGet, "127.0.0.1:9000", "Bearer ", http.StatusUnauthorized, false, "", [2]string{}},
		{"malformed bearer", protected, http.MethodGet, "127.0.0.1:9000", "Bearer not-a-snowy-token", http.StatusUnauthorized, false, "", [2]string{}},
		{"unknown token", protected, http.MethodGet, "127.0.0.1:9000", "Bearer snowy_tok_UnknownTokenID12345678_wrongsecretvalue", http.StatusUnauthorized, false, "", [2]string{}},
		{"expired token", protected, http.MethodGet, "127.0.0.1:9000", "Bearer " + expiredToken, http.StatusUnauthorized, false, "", [2]string{}},
		{"disabled user token", protected, http.MethodGet, "127.0.0.1:9000", "Bearer " + disabledToken, http.StatusUnauthorized, false, "", [2]string{}},
		{"member GET", protected, http.MethodGet, "127.0.0.1:9000", "Bearer " + memberToken, http.StatusForbidden, false, "This action is unauthorized.", [2]string{}},
		{"member HEAD", protected, http.MethodHead, "127.0.0.1:9000", "Bearer " + memberToken, http.StatusForbidden, true, "", [2]string{}},
		{"POST method not allowed", protected, http.MethodPost, "127.0.0.1:9000", "Bearer " + adminToken, http.StatusMethodNotAllowed, false, "", [2]string{"Allow", "GET, HEAD"}},
		{"auditor HEAD", protected, http.MethodHead, "127.0.0.1:9000", "Bearer " + auditorToken, http.StatusOK, true, "", [2]string{}},
		{"admin GET", protected, http.MethodGet, "127.0.0.1:9000", "Bearer " + adminToken, http.StatusOK, false, "", [2]string{}},
		{"public unauth GET", public, http.MethodGet, "kubelet.node.local:9000", "", http.StatusOK, false, "", [2]string{}},
		{"public member GET", public, http.MethodGet, "127.0.0.1:9000", "Bearer " + memberToken, http.StatusOK, false, "", [2]string{}},
	} {
		rec := doMetricsRequest(client, tc.handler, tc.method, tc.host, tc.auth)
		assertMetricsCaseResponse(t, tc.name, rec, tc.wantCode, tc.wantEmpty, tc.wantMsg, tc.wantHdr)
	}

	// Auditor GET returns valid Prometheus exposition with bounded labels and zero secret leakage.
	audRec := doMetricsRequest(client, protected, http.MethodGet, "prometheus.monitoring.svc:9000", "Bearer "+auditorToken)
	if audRec.Code != http.StatusOK || audRec.Header().Get("Content-Type") != imetrics.ContentType {
		t.Fatalf("auditor GET /snowy/metrics = (%d, %q), want (200, %q)", audRec.Code, audRec.Header().Get("Content-Type"), imetrics.ContentType)
	}
	body := audRec.Body.String()
	testutil.AssertValidPrometheus(t, body, forbiddenMetricLabels...)
	assertBodyContains(t, body,
		"go_goroutines ",
		"go_memstats_alloc_bytes ",
		"go_gc_duration_seconds_count ",
		`snowy_http_requests_total{method="GET",plane="control",status_class="2xx"} 1`,
		`snowy_http_request_duration_seconds_count{method="GET",plane="control"} 1`,
		`snowy_s3_operations_total{operation="ListBuckets",status="ok"} 1`,
		`snowy_auth_outcomes_total{mechanism="bearer",outcome="unauthenticated"} `,
		`snowy_auth_outcomes_total{mechanism="bearer",outcome="invalid"} `,
		`snowy_auth_outcomes_total{mechanism="bearer",outcome="forbidden"} `,
		`snowy_auth_outcomes_total{mechanism="bearer",outcome="success"} `,
		"snowy_integrity_corrupted_objects 0",
		"snowy_integrity_corrupted_blobs 0",
		"snowy_scrubber_last_run_timestamp_seconds 0",
	)
	assertNoSecretsLeaked(t, body, admin.Username, auditor.Username, member.Username, adminToken, auditorToken, memberToken)
}

func assertMetricsCaseResponse(t *testing.T, name string, rec *httptest.ResponseRecorder, wantCode int, wantEmpty bool, wantMsg string, wantHdr [2]string) {
	t.Helper()
	if rec.Code != wantCode {
		t.Fatalf("%s: status = %d, want %d (body=%s)", name, rec.Code, wantCode, rec.Body.String())
	}
	if wantEmpty && rec.Body.Len() != 0 {
		t.Fatalf("%s: expected empty body, got len=%d", name, rec.Body.Len())
	}
	if wantMsg != "" {
		assertJSONErrorMessage(t, rec.Body.Bytes(), wantMsg)
	}
	if wantHdr[0] != "" && rec.Header().Get(wantHdr[0]) != wantHdr[1] {
		t.Errorf("%s: header %s = %q, want %q", name, wantHdr[0], rec.Header().Get(wantHdr[0]), wantHdr[1])
	}
}

func TestMetricsBucketGaugesDeletedPruningAndIntegrity(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	ctx := client.Context()
	svc := services.From(ctx)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "storage-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "storage-auditor" })
	auditorToken := mintAPITokenForTest(t, client, &admin, auditor.Username, "auditor-storage-scrape", nil)

	for _, tc := range []struct {
		name string
		kind storage.StorageType
		key  string
		body string
	}{
		{"alpha-cas", storage.StorageCAS, "private/secret-cas-key.txt", "hello-cas-world"},
		{"beta-ft", storage.StorageFiletree, "nested/secret-ft-key.csv", "col1,col2\n1,2\n"},
		{"gamma-mem", storage.StorageMemory, "ephemeral/mem-key.bin", "0123456789"},
	} {
		if _, err := svc.Store.CreateBucket(ctx, storage.CreateBucketInput{
			Name: tc.name, StorageType: tc.kind, OwnerID: &admin.ID,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", tc.name, err)
		}
		if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
			Bucket: tc.name, Key: tc.key, ContentLength: int64(len(tc.body)), Body: strings.NewReader(tc.body), ContentType: "text/plain",
		}); err != nil {
			t.Fatalf("PutObject(%s/%s): %v", tc.name, tc.key, err)
		}
	}

	reg := imetrics.NewRegistry()
	handler := metricshandler.Handler(false, reg)
	scrape := func() string {
		t.Helper()
		rec := doMetricsRequest(client, handler, http.MethodGet, "127.0.0.1:9000", "Bearer "+auditorToken)
		if rec.Code != http.StatusOK {
			t.Fatalf("scrape = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}

	out1 := scrape()
	testutil.AssertValidPrometheus(t, out1, forbiddenMetricLabels...)
	assertBodyContains(t, out1,
		`snowy_bucket_logical_bytes{bucket="alpha-cas",storage_type="cas"} 15`,
		`snowy_bucket_objects{bucket="alpha-cas",storage_type="cas"} 1`,
		`snowy_bucket_logical_bytes{bucket="beta-ft",storage_type="filetree"} 14`,
		`snowy_bucket_objects{bucket="beta-ft",storage_type="filetree"} 1`,
		`snowy_bucket_logical_bytes{bucket="gamma-mem",storage_type="memory"} 10`,
		`snowy_bucket_objects{bucket="gamma-mem",storage_type="memory"} 1`,
		"snowy_integrity_corrupted_objects 0",
		"snowy_integrity_corrupted_blobs 0",
		"snowy_scrubber_last_run_timestamp_seconds 0",
	)
	assertNoSecretsLeaked(t, out1, "secret-cas-key.txt", "secret-ft-key.csv", "mem-key.bin")

	// Delete gamma-mem and verify PruneBucket + live scrape remove its series completely.
	if _, err := svc.Store.DeleteObject(ctx, storage.DeleteObjectInput{Bucket: "gamma-mem", Key: "ephemeral/mem-key.bin"}); err != nil {
		t.Fatalf("DeleteObject gamma-mem: %v", err)
	}
	if err := svc.Store.DeleteBucket(ctx, "gamma-mem"); err != nil {
		t.Fatalf("DeleteBucket gamma-mem: %v", err)
	}
	reg.PruneBucket("gamma-mem")

	out2 := scrape()
	assertNoSecretsLeaked(t, out2, "gamma-mem")
	assertBodyContains(t, out2, `bucket="alpha-cas"`, `bucket="beta-ft"`)

	// Flag CAS blob + filetree object corrupted and record scrubber run timestamp.
	scrubAt := time.Date(2026, 12, 6, 16, 45, 0, 0, time.UTC)
	if _, err := db.Exec(ctx, "UPDATE blobs SET corrupted_at = ?, last_verified_at = ?", scrubAt, scrubAt); err != nil {
		t.Fatalf("flag blobs corrupted: %v", err)
	}
	if _, err := db.Exec(ctx, "UPDATE objects SET corrupted_at = ? WHERE key = ?", scrubAt, "nested/secret-ft-key.csv"); err != nil {
		t.Fatalf("flag filetree object corrupted: %v", err)
	}
	reg.SetScrubberLastRun(scrubAt)

	out3 := scrape()
	testutil.AssertValidPrometheus(t, out3, forbiddenMetricLabels...)
	assertBodyContains(t, out3,
		"snowy_integrity_corrupted_blobs 1",
		"snowy_integrity_corrupted_objects 2",
		"snowy_scrubber_last_run_timestamp_seconds "+strconv.FormatFloat(float64(scrubAt.Unix()), 'g', -1, 64),
	)
}

func mintAPITokenForTest(
	t *testing.T,
	client *laraveltest.Client,
	actor *models.User,
	targetUsername string,
	name string,
	expiresAt *time.Time,
) string {
	t.Helper()
	payload := map[string]any{"name": name, "user": targetUsername}
	if expiresAt != nil {
		payload["expires_at"] = expiresAt.UTC().Format(time.RFC3339)
	}
	return client.ActingAs(actor).PostJSON("/snowy/api/v1/auth/tokens", payload).
		AssertCreated().JSON[actions.CreateTokenResult]().Token
}

func doMetricsRequest(
	client *laraveltest.Client,
	handler http.Handler,
	method string,
	host string,
	authHeader string,
) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://"+host+"/snowy/metrics", nil)
	req.Host = host
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req.WithContext(client.Context()))
	return rec
}

func assertJSONErrorMessage(t *testing.T, body []byte, want string) {
	t.Helper()
	var env struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("unmarshal error envelope: %v (body=%s)", err, string(body))
	}
	if env.Message != want {
		t.Errorf("error message = %q, want %q", env.Message, want)
	}
}
