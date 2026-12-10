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
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func TestMetricsEndpointRBACAndMetricsPublic(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()

	admin := client.Create(factories.Admin, func(u *models.User) {
		u.Username = "metrics-admin"
	})
	auditor := client.Create(factories.Auditor, func(u *models.User) {
		u.Username = "metrics-auditor"
	})
	member := client.Create(factories.User, func(u *models.User) {
		u.Username = "metrics-member"
	})
	disabledAuditor := client.Create(factories.Auditor, func(u *models.User) {
		u.Username = "disabled-auditor"
	})

	adminToken := mintAPITokenForTest(t, client, &admin, admin.Username, "admin-scrape", nil)
	auditorToken := mintAPITokenForTest(t, client, &admin, auditor.Username, "auditor-scrape", nil)
	memberToken := mintAPITokenForTest(t, client, &admin, member.Username, "member-scrape", nil)
	disabledToken := mintAPITokenForTest(t, client, &admin, disabledAuditor.Username, "disabled-scrape", nil)

	exp := client.Now().Add(time.Hour).UTC()
	expiredToken := mintAPITokenForTest(t, client, &admin, auditor.Username, "expired-scrape", &exp)

	// Disable disabledAuditor and advance past expiredToken expiry.
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/users/"+disabledAuditor.Username, map[string]any{
		"disabled": true,
	}).AssertOK()
	client.Travel(2 * time.Hour)

	reg := imetrics.NewRegistry()
	reg.RecordHTTPRequest(imetrics.PlaneControl, http.MethodGet, http.StatusOK, 12*time.Millisecond)
	reg.RecordS3Operation(imetrics.S3OpListBuckets, imetrics.S3StatusOK)

	protected := metricshandler.Handler(false, reg)

	// Unauthenticated GET and HEAD return 401 with WWW-Authenticate: Bearer.
	rec := doMetricsRequest(client, protected, http.MethodGet, "prometheus.internal:9000", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /snowy/metrics = %d, want 401 (body=%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer" {
		t.Errorf("WWW-Authenticate = %q, want Bearer", got)
	}
	assertJSONErrorMessage(t, rec.Body.Bytes(), "Unauthenticated.")

	recHead := doMetricsRequest(client, protected, http.MethodHead, "prometheus.internal:9000", "")
	if recHead.Code != http.StatusUnauthorized || recHead.Body.Len() != 0 {
		t.Fatalf("unauthenticated HEAD /snowy/metrics = (%d, len=%d), want (401, 0)", recHead.Code, recHead.Body.Len())
	}

	// Non-Bearer, malformed, unknown, expired, and disabled-user tokens all return 401.
	for _, authHeader := range []string{
		"Basic dXNlcjpwYXNz",
		"Bearer ",
		"Bearer not-a-snowy-token",
		"Bearer snowy_tok_UnknownTokenID12345678_wrongsecretvalue",
		"Bearer " + expiredToken,
		"Bearer " + disabledToken,
	} {
		badRec := doMetricsRequest(client, protected, http.MethodGet, "127.0.0.1:9000", authHeader)
		if badRec.Code != http.StatusUnauthorized {
			t.Errorf("GET /snowy/metrics with %q = %d, want 401", authHeader, badRec.Code)
		}
	}

	// Member token returns 403 Forbidden (both GET and HEAD).
	memberRec := doMetricsRequest(client, protected, http.MethodGet, "127.0.0.1:9000", "Bearer "+memberToken)
	if memberRec.Code != http.StatusForbidden {
		t.Fatalf("member GET /snowy/metrics = %d, want 403 (body=%s)", memberRec.Code, memberRec.Body.String())
	}
	assertJSONErrorMessage(t, memberRec.Body.Bytes(), "This action is unauthorized.")

	memberHead := doMetricsRequest(client, protected, http.MethodHead, "127.0.0.1:9000", "Bearer "+memberToken)
	if memberHead.Code != http.StatusForbidden || memberHead.Body.Len() != 0 {
		t.Fatalf("member HEAD /snowy/metrics = (%d, len=%d), want (403, 0)", memberHead.Code, memberHead.Body.Len())
	}

	// Unsupported HTTP method returns 405 with Allow header.
	postRec := doMetricsRequest(client, protected, http.MethodPost, "127.0.0.1:9000", "Bearer "+adminToken)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /snowy/metrics = %d, want 405", postRec.Code)
	}
	if allow := postRec.Header().Get("Allow"); allow != "GET, HEAD" {
		t.Errorf("Allow header = %q, want GET, HEAD", allow)
	}

	// Auditor token returns 200 OK Prometheus exposition (including with non-loopback Host).
	audRec := doMetricsRequest(client, protected, http.MethodGet, "prometheus.monitoring.svc:9000", "Bearer "+auditorToken)
	if audRec.Code != http.StatusOK {
		t.Fatalf("auditor GET /snowy/metrics = %d, want 200 (body=%s)", audRec.Code, audRec.Body.String())
	}
	if ct := audRec.Header().Get("Content-Type"); ct != imetrics.ContentType {
		t.Errorf("Content-Type = %q, want %q", ct, imetrics.ContentType)
	}
	body := audRec.Body.String()
	for _, want := range []string{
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
	} {
		if !strings.Contains(body, want) {
			t.Errorf("auditor metrics output missing %q", want)
		}
	}

	// Auditor HEAD returns 200 OK with empty body.
	audHead := doMetricsRequest(client, protected, http.MethodHead, "127.0.0.1:9000", "Bearer "+auditorToken)
	if audHead.Code != http.StatusOK || audHead.Body.Len() != 0 {
		t.Fatalf("auditor HEAD /snowy/metrics = (%d, len=%d), want (200, 0)", audHead.Code, audHead.Body.Len())
	}

	// Admin token returns 200 OK.
	adminRec := doMetricsRequest(client, protected, http.MethodGet, "127.0.0.1:9000", "Bearer "+adminToken)
	if adminRec.Code != http.StatusOK {
		t.Fatalf("admin GET /snowy/metrics = %d, want 200", adminRec.Code)
	}

	// With --metrics-public=true, unauthenticated and member requests both receive 200 OK.
	public := metricshandler.Handler(true, reg)
	pubUnauth := doMetricsRequest(client, public, http.MethodGet, "kubelet.node.local:9000", "")
	if pubUnauth.Code != http.StatusOK || !strings.Contains(pubUnauth.Body.String(), "go_goroutines ") {
		t.Fatalf("public unauthenticated GET /snowy/metrics = %d, want 200 with Prometheus payload", pubUnauth.Code)
	}
	pubMember := doMetricsRequest(client, public, http.MethodGet, "127.0.0.1:9000", "Bearer "+memberToken)
	if pubMember.Code != http.StatusOK {
		t.Fatalf("public member GET /snowy/metrics = %d, want 200", pubMember.Code)
	}

	// Ensure no usernames or raw bearer tokens leak into metrics output.
	for _, secret := range []string{admin.Username, auditor.Username, member.Username, adminToken, auditorToken, memberToken} {
		if strings.Contains(body, secret) {
			t.Errorf("sensitive value %q leaked in /snowy/metrics output", secret)
		}
	}
}

func TestMetricsBucketGaugesDeletedPruningAndIntegrity(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	ctx := client.Context()
	svc := services.From(ctx)

	admin := client.Create(factories.Admin, func(u *models.User) {
		u.Username = "storage-admin"
	})
	auditor := client.Create(factories.Auditor, func(u *models.User) {
		u.Username = "storage-auditor"
	})
	auditorToken := mintAPITokenForTest(t, client, &admin, auditor.Username, "auditor-storage-scrape", nil)

	// Create buckets across all three backends and upload objects.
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
			Name:        tc.name,
			StorageType: tc.kind,
			OwnerID:     &admin.ID,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", tc.name, err)
		}
		if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
			Bucket:        tc.name,
			Key:           tc.key,
			ContentLength: int64(len(tc.body)),
			Body:          strings.NewReader(tc.body),
			ContentType:   "text/plain",
		}); err != nil {
			t.Fatalf("PutObject(%s/%s): %v", tc.name, tc.key, err)
		}
	}

	reg := imetrics.NewRegistry()
	handler := metricshandler.Handler(false, reg)

	rec1 := doMetricsRequest(client, handler, http.MethodGet, "127.0.0.1:9000", "Bearer "+auditorToken)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first scrape = %d, want 200 (body=%s)", rec1.Code, rec1.Body.String())
	}
	out1 := rec1.Body.String()
	for _, want := range []string{
		`snowy_bucket_logical_bytes{bucket="alpha-cas",storage_type="cas"} 15`,
		`snowy_bucket_objects{bucket="alpha-cas",storage_type="cas"} 1`,
		`snowy_bucket_logical_bytes{bucket="beta-ft",storage_type="filetree"} 14`,
		`snowy_bucket_objects{bucket="beta-ft",storage_type="filetree"} 1`,
		`snowy_bucket_logical_bytes{bucket="gamma-mem",storage_type="memory"} 10`,
		`snowy_bucket_objects{bucket="gamma-mem",storage_type="memory"} 1`,
		"snowy_integrity_corrupted_objects 0",
		"snowy_integrity_corrupted_blobs 0",
		"snowy_scrubber_last_run_timestamp_seconds 0",
	} {
		if !strings.Contains(out1, want) {
			t.Errorf("scrape 1 missing %q\n%s", want, out1)
		}
	}
	// Object keys must never appear as metric labels or anywhere in exposition output.
	for _, key := range []string{"secret-cas-key.txt", "secret-ft-key.csv", "mem-key.bin"} {
		if strings.Contains(out1, key) {
			t.Errorf("object key %q leaked into /snowy/metrics output", key)
		}
	}

	// Delete gamma-mem and verify both PruneBucket and live scrape remove its series completely.
	if _, err := svc.Store.DeleteObject(ctx, storage.DeleteObjectInput{Bucket: "gamma-mem", Key: "ephemeral/mem-key.bin"}); err != nil {
		t.Fatalf("DeleteObject gamma-mem: %v", err)
	}
	if err := svc.Store.DeleteBucket(ctx, "gamma-mem"); err != nil {
		t.Fatalf("DeleteBucket gamma-mem: %v", err)
	}
	reg.PruneBucket("gamma-mem")

	rec2 := doMetricsRequest(client, handler, http.MethodGet, "127.0.0.1:9000", "Bearer "+auditorToken)
	if rec2.Code != http.StatusOK {
		t.Fatalf("second scrape = %d, want 200", rec2.Code)
	}
	out2 := rec2.Body.String()
	if strings.Contains(out2, "gamma-mem") {
		t.Errorf("deleted bucket gamma-mem series was not pruned:\n%s", out2)
	}
	if !strings.Contains(out2, `bucket="alpha-cas"`) || !strings.Contains(out2, `bucket="beta-ft"`) {
		t.Errorf("remaining buckets missing after gamma-mem delete")
	}

	// Flag the CAS blob corrupted and the filetree object corrupted, and record a scrubber run timestamp.
	scrubAt := time.Date(2026, 12, 6, 16, 45, 0, 0, time.UTC)
	if _, err := db.Exec(ctx, "UPDATE blobs SET corrupted_at = ?, last_verified_at = ?", scrubAt, scrubAt); err != nil {
		t.Fatalf("flag blobs corrupted: %v", err)
	}
	if _, err := db.Exec(ctx, "UPDATE objects SET corrupted_at = ? WHERE key = ?", scrubAt, "nested/secret-ft-key.csv"); err != nil {
		t.Fatalf("flag filetree object corrupted: %v", err)
	}
	reg.SetScrubberLastRun(scrubAt)

	rec3 := doMetricsRequest(client, handler, http.MethodGet, "127.0.0.1:9000", "Bearer "+auditorToken)
	if rec3.Code != http.StatusOK {
		t.Fatalf("third scrape = %d, want 200", rec3.Code)
	}
	out3 := rec3.Body.String()
	for _, want := range []string{
		"snowy_integrity_corrupted_blobs 1",
		"snowy_integrity_corrupted_objects 2",
		"snowy_scrubber_last_run_timestamp_seconds " + strconv.FormatFloat(float64(scrubAt.Unix()), 'g', -1, 64),
	} {
		if !strings.Contains(out3, want) {
			t.Errorf("scrape 3 missing %q\n%s", want, out3)
		}
	}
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
	payload := map[string]any{
		"name": name,
		"user": targetUsername,
	}
	if expiresAt != nil {
		payload["expires_at"] = expiresAt.UTC().Format(time.RFC3339)
	}
	res := client.ActingAs(actor).PostJSON("/snowy/api/v1/auth/tokens", payload).
		AssertCreated().
		JSON[actions.CreateTokenResult]()
	return res.Token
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
