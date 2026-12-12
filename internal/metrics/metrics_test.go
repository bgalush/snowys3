package metrics_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/internal/vectors"
)

var _ vectors.MetricsObserver = (*metrics.Registry)(nil)

var forbiddenPromLabels = []string{
	"key", "object_key", "user", "user_id", "username",
	"token", "token_id", "ip", "client_ip", "remote_addr", "path", "uri",
}

func renderPrometheus(t *testing.T, reg *metrics.Registry) string {
	t.Helper()
	var buf bytes.Buffer
	if err := reg.WritePrometheus(&buf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	return buf.String()
}

func assertContainsAll(t *testing.T, text string, needles ...string) {
	t.Helper()
	for _, n := range needles {
		if !strings.Contains(text, n) {
			t.Errorf("prometheus output missing %q\nfull output:\n%s", n, text)
		}
	}
}

func assertContainsNone(t *testing.T, text string, forbidden ...string) {
	t.Helper()
	for _, n := range forbidden {
		if strings.Contains(text, n) {
			t.Errorf("forbidden/unbounded value %q leaked into metrics output", n)
		}
	}
}

func countSampleLines(text, metricName string) int {
	count := 0
	for line := range strings.SplitSeq(text, "\n") {
		if strings.HasPrefix(line, metricName+"{") || strings.HasPrefix(line, metricName+" ") {
			count++
		}
	}
	return count
}

type countingBucketLister struct {
	mu      sync.Mutex
	calls   int
	buckets []storage.Bucket
	err     error
}

func (c *countingBucketLister) ListBuckets(_ context.Context) ([]storage.Bucket, error) {
	c.mu.Lock()
	c.calls++
	buckets := append([]storage.Bucket(nil), c.buckets...)
	err := c.err
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return buckets, nil
}

func (c *countingBucketLister) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func seedAllMetricFamilies(reg *metrics.Registry, runAt time.Time) {
	reg.RecordHTTPRequest(metrics.PlaneControl, http.MethodGet, http.StatusOK, 15*time.Millisecond)
	reg.RecordHTTPRequest(metrics.PlaneControl, http.MethodGet, http.StatusOK, 200*time.Millisecond)
	reg.RecordHTTPRequest(metrics.PlaneS3, http.MethodPut, http.StatusForbidden, 3*time.Second)
	reg.RecordS3Operation(metrics.S3OpPutObject, metrics.S3StatusOK)
	reg.RecordS3Operation(metrics.S3OpGetBucketNotification, metrics.S3StatusOK)
	reg.RecordAuthOutcome(metrics.AuthMechanismBearer, metrics.AuthOutcomeSuccess)
	reg.SetBucketStats("keep-bkt", storage.StorageCAS, 4096, 3)
	reg.SetBucketStats("drop-bkt", storage.StorageFiletree, 2048, 5)
	reg.SetIntegrityCounts(2, 1)
	reg.SetScrubberLastRun(runAt)
	reg.RecordLifecycleRun(metrics.LifecycleOutcomeSuccess)
	reg.RecordLifecycleBucketResult("keep-bkt", 3, 2, 1)
	reg.RecordLifecycleBucketResult("drop-bkt", 5, 4, 2)
	reg.RecordAuditEvent(metrics.AuditCategoryControl, metrics.AuditOutcomeSuccess)
	reg.RecordAuditDropped()
	reg.RecordAuditSinkError(metrics.AuditSinkFile)
	reg.RecordWebhookDelivery(metrics.WebhookDeliverySucceeded)
	reg.RecordWebhookDropped()
	reg.SetWebhookQueueDepth(7)
	reg.RecordVectorQuery(vectors.MetricCosine)
	reg.RecordVectorMutation(vectors.MutationPut)
	reg.IncVectorCleanupDropped()
}

func seedUnboundedAttackInputs(reg *metrics.Registry) {
	for i := range 250 {
		secretKey := fmt.Sprintf("bucket/secret/path/object-%d.bin", i)
		userID := fmt.Sprintf("user-%d", i)
		clientIP := fmt.Sprintf("198.51.100.%d", i%255)
		rawToken := fmt.Sprintf("snowy_tok_id%d_secret%d", i, i)

		reg.RecordHTTPRequest(metrics.Plane(userID), fmt.Sprintf("CUSTOM_%d", i), 900+i, time.Duration(i)*time.Millisecond)
		reg.RecordHTTPRequest(metrics.PlaneControl, "get", 200, -5*time.Second)
		reg.RecordS3Operation(secretKey, clientIP)
		reg.RecordAuthOutcome(rawToken, userID)
		reg.SetBucketStats(secretKey, storage.StorageCAS, 100, 1)
		reg.SetBucketStats(clientIP, storage.StorageCAS, 100, 1)
		reg.SetBucketStats("snowy", storage.StorageCAS, 100, 1)
		reg.SetBucketStats("Invalid_Bucket", storage.StorageCAS, 100, 1)
	}
	reg.RecordLifecycleBucketResult("Invalid_Bucket", 9, 9, 9)
	reg.RecordAuditEvent("untrusted-category", "untrusted-outcome")
	reg.RecordAuditSinkError("https://secret-collector.example.com/ingest?token=abc")
	reg.RecordWebhookDelivery("https://untrusted-target.example.com/secret")
	reg.RecordVectorQuery("unbounded-bucket/index-name")
	reg.RecordVectorMutation("secret-operation/key")
}

func TestRegistryStrictCardinalityAndExposition(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	runAt := time.Date(2026, 12, 6, 15, 30, 0, 0, time.UTC)

	seedAllMetricFamilies(reg, runAt)
	seedUnboundedAttackInputs(reg)

	out := renderPrometheus(t, reg)
	testutil.AssertValidPrometheus(t, out, forbiddenPromLabels...)

	assertContainsAll(t, out,
		"# TYPE go_info gauge",
		"# TYPE go_goroutines gauge",
		`snowy_http_requests_total{method="GET",plane="control",status_class="2xx"} 252`,
		`snowy_http_requests_total{method="OTHER",plane="other",status_class="unknown"} 250`,
		`snowy_http_request_duration_seconds_bucket{method="GET",plane="control",le="0.025"} 251`,
		`snowy_s3_operations_total{operation="PutObject",status="ok"} 1`,
		`snowy_s3_operations_total{operation="GetBucketNotificationConfiguration",status="ok"} 1`,
		`snowy_s3_operations_total{operation="Unknown",status="other"} 250`,
		`snowy_auth_outcomes_total{mechanism="bearer",outcome="success"} 1`,
		`snowy_auth_outcomes_total{mechanism="other",outcome="other"} 250`,
		`snowy_bucket_logical_bytes{bucket="keep-bkt",storage_type="cas"} 4096`,
		`snowy_lifecycle_runs_total{outcome="success"} 1`,
		`snowy_lifecycle_expired_objects_total{bucket="keep-bkt"} 3`,
		`snowy_audit_events_total{category="other",outcome="other"} 1`,
		`snowy_audit_sink_errors_total{sink="other"} 1`,
		`snowy_webhook_deliveries_total{status="other"} 1`,
		`snowy_webhook_queue_depth 7`,
		`snowy_vector_queries_total{metric="other"} 1`,
		`snowy_vector_mutations_total{operation="other"} 1`,
		`snowy_vector_cleanup_dropped_total 1`,
		"snowy_scrubber_last_run_timestamp_seconds "+strconv.FormatFloat(float64(runAt.Unix()), 'g', -1, 64),
	)
	assertContainsNone(t, out,
		"secret/path", "user-0", "198.51.100.", "snowy_tok_", "CUSTOM_",
		"Invalid_Bucket", `bucket="snowy"`, "untrusted-category",
		"secret-collector.example.com", "untrusted-target.example.com",
		"unbounded-bucket", "secret-operation",
	)
	if got := countSampleLines(out, "snowy_http_requests_total"); got != 3 {
		t.Errorf("snowy_http_requests_total series count = %d, want 3", got)
	}
	if got := countSampleLines(out, "snowy_bucket_logical_bytes"); got != 2 {
		t.Errorf("snowy_bucket_logical_bytes series count = %d, want 2", got)
	}

	// PruneBucket removes both bucket & lifecycle series for drop-bkt while preserving keep-bkt.
	reg.PruneBucket("drop-bkt")
	afterPrune := renderPrometheus(t, reg)
	testutil.AssertValidPrometheus(t, afterPrune, forbiddenPromLabels...)
	assertContainsNone(t, afterPrune, "drop-bkt")
	assertContainsAll(t, afterPrune,
		`snowy_bucket_logical_bytes{bucket="keep-bkt",storage_type="cas"} 4096`,
		`snowy_lifecycle_expired_objects_total{bucket="keep-bkt"} 3`,
	)

	// RefreshBuckets clamps negative values, replaces removed buckets, and preserves state on error.
	lister := &countingBucketLister{
		buckets: []storage.Bucket{
			{Name: "fresh-mem", StorageType: storage.StorageMemory, LogicalBytes: 999, ObjectCount: 4},
			{Name: "negative-clamped", StorageType: storage.StorageCAS, LogicalBytes: -10, ObjectCount: -3},
		},
	}
	if err := reg.RefreshBuckets(context.Background(), lister); err != nil {
		t.Fatalf("RefreshBuckets: %v", err)
	}
	afterSync := renderPrometheus(t, reg)
	testutil.AssertValidPrometheus(t, afterSync, forbiddenPromLabels...)
	assertContainsNone(t, afterSync, `snowy_bucket_logical_bytes{bucket="keep-bkt"`)
	assertContainsAll(t, afterSync,
		`snowy_bucket_logical_bytes{bucket="fresh-mem",storage_type="memory"} 999`,
		`snowy_bucket_logical_bytes{bucket="negative-clamped",storage_type="cas"} 0`,
		`snowy_bucket_objects{bucket="negative-clamped",storage_type="cas"} 0`,
	)

	lister.err = errors.New("db unavailable")
	if err := reg.RefreshBuckets(context.Background(), lister); err == nil {
		t.Fatal("expected RefreshBuckets error")
	}
	assertContainsAll(t, renderPrometheus(t, reg), `bucket="fresh-mem"`)
}

func TestRegistryCachedRefreshTTLAndInvalidation(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	reg.SetClock(func() time.Time { return now })
	reg.SetRefreshTTL(5 * time.Second)

	assertBucketCacheTTL(t, reg, &now)
	assertVectorCacheTTL(t, reg, &now)
}

func assertBucketCacheTTL(t *testing.T, reg *metrics.Registry, now *time.Time) {
	t.Helper()
	lister := &countingBucketLister{
		buckets: []storage.Bucket{{Name: "cached-bkt", StorageType: storage.StorageCAS, LogicalBytes: 128, ObjectCount: 2}},
	}
	if err := reg.RefreshBucketsCached(context.Background(), lister); err != nil {
		t.Fatalf("first RefreshBucketsCached: %v", err)
	}
	*now = now.Add(2 * time.Second)
	lister.buckets[0].LogicalBytes = 256
	if err := reg.RefreshBucketsCached(context.Background(), lister); err != nil {
		t.Fatalf("within-TTL RefreshBucketsCached: %v", err)
	}
	if lister.count() != 1 {
		t.Fatalf("lister calls within TTL = %d, want 1", lister.count())
	}
	assertContainsAll(t, renderPrometheus(t, reg), `snowy_bucket_logical_bytes{bucket="cached-bkt",storage_type="cas"} 128`)

	reg.InvalidateCache()
	if err := reg.RefreshBucketsCached(context.Background(), lister); err != nil {
		t.Fatalf("RefreshBucketsCached after invalidate: %v", err)
	}
	if lister.count() != 2 {
		t.Fatalf("lister calls after invalidate = %d, want 2", lister.count())
	}
	assertContainsAll(t, renderPrometheus(t, reg), `snowy_bucket_logical_bytes{bucket="cached-bkt",storage_type="cas"} 256`)

	*now = now.Add(6 * time.Second)
	lister.buckets[0].LogicalBytes = 512
	if err := reg.RefreshBucketsCached(context.Background(), lister); err != nil {
		t.Fatalf("RefreshBucketsCached after TTL expiry: %v", err)
	}
	if lister.count() != 3 {
		t.Fatalf("lister calls after TTL expiry = %d, want 3", lister.count())
	}
	assertContainsAll(t, renderPrometheus(t, reg), `snowy_bucket_logical_bytes{bucket="cached-bkt",storage_type="cas"} 512`)
}

func assertVectorCacheTTL(t *testing.T, reg *metrics.Registry, now *time.Time) {
	t.Helper()
	var calls int
	var curIndexes, curItems int64 = 2, 42
	statsFn := func(_ context.Context) (int64, int64, error) {
		calls++
		return curIndexes, curItems, nil
	}

	if err := reg.RefreshVectorsCached(context.Background(), statsFn); err != nil {
		t.Fatalf("first RefreshVectorsCached: %v", err)
	}
	*now = now.Add(2 * time.Second)
	curIndexes, curItems = 3, 99
	if err := reg.RefreshVectorsCached(context.Background(), statsFn); err != nil {
		t.Fatalf("within-TTL RefreshVectorsCached: %v", err)
	}
	if calls != 1 {
		t.Fatalf("statsCalls within TTL = %d, want 1", calls)
	}
	assertContainsAll(t, renderPrometheus(t, reg), "snowy_vector_indexes_total 2\n", "snowy_vector_items_total 42\n")

	// Mutation invalidates cached vector stats immediately.
	reg.RecordVectorMutation(vectors.MutationPut)
	if err := reg.RefreshVectorsCached(context.Background(), statsFn); err != nil {
		t.Fatalf("RefreshVectorsCached after mutation: %v", err)
	}
	if calls != 2 {
		t.Fatalf("statsCalls after mutation = %d, want 2", calls)
	}
	assertContainsAll(t, renderPrometheus(t, reg), "snowy_vector_indexes_total 3\n", "snowy_vector_items_total 99\n")

	*now = now.Add(6 * time.Second)
	curIndexes, curItems = 1, 7
	if err := reg.RefreshVectorsCached(context.Background(), statsFn); err != nil {
		t.Fatalf("RefreshVectorsCached after TTL: %v", err)
	}
	if calls != 3 {
		t.Fatalf("statsCalls after TTL = %d, want 3", calls)
	}
	assertContainsAll(t, renderPrometheus(t, reg), "snowy_vector_indexes_total 1\n", "snowy_vector_items_total 7\n")
}

func TestRegistryInstrumentHTTPAndStatusHelpers(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()

	flushed := false
	h := reg.InstrumentHTTP(metrics.PlaneProbe, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		w.WriteHeader(http.StatusInternalServerError) // ignored duplicate
		_, _ = w.Write([]byte("created"))
		if err := http.NewResponseController(w).Flush(); err == nil {
			flushed = true
		}
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://127.0.0.1/snowy/healthz", nil))
	if !flushed || rec.Code != http.StatusCreated {
		t.Fatalf("flushed=%v code=%d, want true/201", flushed, rec.Code)
	}

	// Implicit 200 when WriteHeader omitted.
	reg.RecordHTTP(metrics.PlaneControl, httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://127.0.0.1/snowy", nil), func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	assertContainsAll(t, renderPrometheus(t, reg),
		`snowy_http_requests_total{method="POST",plane="probe",status_class="2xx"} 1`,
		`snowy_http_requests_total{method="GET",plane="control",status_class="2xx"} 1`,
	)

	for code, want := range map[int]string{101: "1xx", 302: "3xx", 503: "5xx", 0: "unknown"} {
		if got := metrics.StatusClass(code); got != want {
			t.Errorf("StatusClass(%d) = %q, want %q", code, got, want)
		}
	}
	for code, want := range map[int]string{
		http.StatusOK:                  metrics.S3StatusOK,
		http.StatusBadRequest:          metrics.S3StatusBadRequest,
		http.StatusForbidden:           metrics.S3StatusDenied,
		http.StatusNotFound:            metrics.S3StatusNotFound,
		http.StatusConflict:            metrics.S3StatusConflict,
		http.StatusPreconditionFailed:  metrics.S3StatusPreconditionFailed,
		http.StatusNotImplemented:      metrics.S3StatusNotImplemented,
		http.StatusTooManyRequests:     metrics.S3StatusClientError,
		http.StatusInternalServerError: metrics.S3StatusServerError,
		99:                             metrics.S3StatusOther,
	} {
		if got := metrics.S3StatusFromCode(code); got != want {
			t.Errorf("S3StatusFromCode(%d) = %q, want %q", code, got, want)
		}
	}
}

func TestRegistryScrubberTimestampAndNilSafety(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	if reg.ScrubberLastRun() != nil {
		t.Fatal("expected nil initial ScrubberLastRun")
	}

	ts := time.Date(2026, 12, 6, 12, 0, 0, 0, time.FixedZone("EST", -5*3600))
	reg.SetScrubberLastRun(ts)
	got := reg.ScrubberLastRun()
	if got == nil || !got.Equal(ts.UTC()) || got.Location() != time.UTC {
		t.Fatalf("ScrubberLastRun = %v, want %v UTC", got, ts.UTC())
	}
	*got = time.Time{} // mutating returned copy must not alter state
	if cur := reg.ScrubberLastRun(); cur == nil || !cur.Equal(ts.UTC()) {
		t.Fatal("mutating returned ScrubberLastRun altered registry state")
	}

	reg.SetScrubberLastRun(time.Time{})
	if reg.ScrubberLastRun() != nil {
		t.Fatal("expected nil ScrubberLastRun after zero reset")
	}
	assertContainsAll(t, renderPrometheus(t, reg), "snowy_scrubber_last_run_timestamp_seconds 0\n")

	var nilReg *metrics.Registry
	nilReg.RecordHTTPRequest(metrics.PlaneS3, http.MethodGet, http.StatusOK, time.Millisecond)
	nilReg.RecordS3Operation(metrics.S3OpGetObject, metrics.S3StatusOK)
	nilReg.RecordAuthOutcome(metrics.AuthMechanismBearer, metrics.AuthOutcomeSuccess)
	nilReg.SetBucketStats("valid-bucket", storage.StorageCAS, 10, 1)
	nilReg.PruneBucket("valid-bucket")
	nilReg.SyncBuckets(nil)
	nilReg.SetIntegrityCounts(1, 1)
	nilReg.SetScrubberLastRun(ts)
	if nilReg.ScrubberLastRun() != nil {
		t.Fatal("expected nil ScrubberLastRun on nil registry")
	}
	if err := nilReg.RefreshBuckets(context.Background(), &countingBucketLister{}); err != nil {
		t.Fatalf("nil RefreshBuckets: %v", err)
	}
	testutil.AssertValidPrometheus(t, renderPrometheus(t, nilReg), forbiddenPromLabels...)
}

func TestRecordHTTPRecords5xxOnAbortHandlerPanicAndUnverifiableBlobsGauge(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	reg.SetScrubberUnverifiableBlobs(4)

	var panicked any
	func() {
		defer func() { panicked = recover() }()
		reg.RecordHTTP(metrics.PlaneS3, httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/bkt/obj", nil), func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("partial"))
			panic(http.ErrAbortHandler)
		})
	}()
	if panicErr, ok := panicked.(error); !ok || !errors.Is(panicErr, http.ErrAbortHandler) {
		t.Fatalf("recovered panic = %v, want http.ErrAbortHandler", panicked)
	}

	out := renderPrometheus(t, reg)
	assertContainsAll(t, out,
		`snowy_http_requests_total{method="GET",plane="s3",status_class="5xx"} 1`,
		"snowy_integrity_unverifiable_blobs 4",
	)
	assertContainsNone(t, out, `snowy_http_requests_total{method="GET",plane="s3",status_class="2xx"}`)
}

func TestRegistryConcurrencyRace(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	var wg sync.WaitGroup

	for g := range 8 {
		wg.Go(func() {
			bucket := fmt.Sprintf("bucket-%d", g)
			for i := range 50 {
				reg.RecordHTTPRequest(metrics.PlaneS3, http.MethodGet, http.StatusOK, time.Duration(i)*time.Millisecond)
				reg.RecordS3Operation(metrics.S3OpGetObject, metrics.S3StatusOK)
				reg.RecordAuthOutcome(metrics.AuthMechanismBearer, metrics.AuthOutcomeSuccess)
				reg.SetBucketStats(bucket, storage.StorageCAS, int64(i*100), int64(i))
				if i%10 == 0 {
					reg.PruneBucket(bucket)
				}
				reg.SetIntegrityCounts(int64(i%3), int64(i%2))
				reg.SetScrubberLastRun(time.Unix(1796570000+int64(i), 0).UTC())
			}
		})
	}
	for range 4 {
		wg.Go(func() {
			for range 25 {
				var buf bytes.Buffer
				if err := reg.WritePrometheus(&buf); err != nil {
					t.Errorf("WritePrometheus: %v", err)
				}
			}
		})
	}

	wg.Wait()
	testutil.AssertValidPrometheus(t, renderPrometheus(t, reg), forbiddenPromLabels...)
}

func TestCatalogMatchesRegisteredMetrics(t *testing.T) {
	t.Parallel()

	reg := metrics.NewRegistry()
	seedAllMetricFamilies(reg, time.Date(2026, 12, 6, 15, 30, 0, 0, time.UTC))
	reg.SetScrubberUnverifiableBlobs(1)
	reg.SetVectorStats(2, 10)

	out := renderPrometheus(t, reg)
	exportedTypes, exportedHelp, exportedLabels := parseSnowyPrometheusFamilies(out)

	catalog := metrics.Catalog()
	if len(catalog) == 0 {
		t.Fatal("metrics.Catalog() returned empty slice")
	}

	seen := make(map[string]bool, len(catalog))
	for _, entry := range catalog {
		if seen[entry.Name] {
			t.Errorf("duplicate metric %q in metrics.Catalog()", entry.Name)
		}
		seen[entry.Name] = true

		gotType, ok := exportedTypes[entry.Name]
		if !ok {
			t.Errorf("catalog metric %q is not exported by NewRegistry()", entry.Name)
			continue
		}
		if wantType := strings.ToLower(string(entry.Type)); gotType != wantType {
			t.Errorf("metric %q type = %q, catalog has %q", entry.Name, gotType, entry.Type)
		}
		if gotHelp := exportedHelp[entry.Name]; gotHelp != entry.Description {
			t.Errorf("metric %q HELP = %q, catalog Description = %q", entry.Name, gotHelp, entry.Description)
		}
		wantLabels := slices.Clone(entry.Labels)
		slices.Sort(wantLabels)
		gotLabels := exportedLabels[entry.Name]
		if !slices.Equal(gotLabels, wantLabels) {
			t.Errorf("metric %q labels = %v, catalog has %v", entry.Name, gotLabels, wantLabels)
		}
	}

	for name := range exportedTypes {
		if !seen[name] {
			t.Errorf("registered metric %q is missing from metrics.Catalog()", name)
		}
	}
}

func parseSnowyPrometheusFamilies(text string) (types, help map[string]string, labels map[string][]string) {
	types = make(map[string]string)
	help = make(map[string]string)
	labelSets := make(map[string]map[string]bool)

	for line := range strings.SplitSeq(text, "\n") {
		switch {
		case strings.HasPrefix(line, "# TYPE snowy_"):
			fields := strings.Fields(line)
			if len(fields) >= 4 {
				types[fields[2]] = fields[3]
			}
		case strings.HasPrefix(line, "# HELP snowy_"):
			rest := strings.TrimPrefix(line, "# HELP ")
			if name, desc, ok := strings.Cut(rest, " "); ok {
				help[name] = desc
			}
		case strings.HasPrefix(line, "snowy_"):
			recordSampleLabels(line, labelSets)
		}
	}

	labels = make(map[string][]string, len(types))
	for name := range types {
		var keys []string
		for k := range labelSets[name] {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		labels[name] = keys
	}
	return types, help, labels
}

func recordSampleLabels(line string, labelSets map[string]map[string]bool) {
	braceIdx := strings.IndexByte(line, '{')
	endIdx := strings.IndexByte(line, '}')
	if braceIdx < 0 || endIdx <= braceIdx {
		return
	}
	sampleName := line[:braceIdx]
	familyName := sampleName
	isHistogramBucket := false
	for _, suffix := range []string{"_bucket", "_sum", "_count"} {
		if trimmed, ok := strings.CutSuffix(sampleName, suffix); ok {
			familyName = trimmed
			isHistogramBucket = suffix == "_bucket"
			break
		}
	}
	if labelSets[familyName] == nil {
		labelSets[familyName] = make(map[string]bool)
	}
	for pair := range strings.SplitSeq(line[braceIdx+1:endIdx], ",") {
		k, _, ok := strings.Cut(pair, "=")
		if !ok || k == "" || (isHistogramBucket && k == "le") {
			continue
		}
		labelSets[familyName][k] = true
	}
}
