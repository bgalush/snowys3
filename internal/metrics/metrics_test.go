package metrics_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/vectors"
)

var _ vectors.MetricsObserver = (*metrics.Registry)(nil)

var (
	promMetricNameRe = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	promLabelNameRe  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

var forbiddenLabelNames = map[string]bool{
	"key":         true,
	"object_key":  true,
	"user":        true,
	"user_id":     true,
	"username":    true,
	"token":       true,
	"token_id":    true,
	"ip":          true,
	"client_ip":   true,
	"remote_addr": true,
	"path":        true,
	"uri":         true,
}

func TestRegistryPrometheusExpositionAndValidation(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()

	reg.RecordHTTPRequest(metrics.PlaneControl, http.MethodGet, http.StatusOK, 15*time.Millisecond)
	reg.RecordHTTPRequest(metrics.PlaneControl, http.MethodGet, http.StatusOK, 200*time.Millisecond)
	reg.RecordHTTPRequest(metrics.PlaneS3, http.MethodPut, http.StatusForbidden, 3*time.Second)
	reg.RecordS3Operation(metrics.S3OpPutObject, metrics.S3StatusOK)
	reg.RecordS3Operation(metrics.S3OpGetObject, metrics.S3StatusNotFound)
	reg.RecordAuthOutcome(metrics.AuthMechanismBearer, metrics.AuthOutcomeSuccess)
	reg.RecordAuthOutcome(metrics.AuthMechanismSigV4Header, metrics.AuthOutcomeForbidden)
	reg.SetBucketStats("alpha-cas", storage.StorageCAS, 4096, 3)
	reg.SetBucketStats("beta-mem", storage.StorageMemory, 1024, 1)
	reg.SetIntegrityCounts(2, 1)
	runAt := time.Date(2026, 12, 6, 15, 30, 0, 0, time.UTC)
	reg.SetScrubberLastRun(runAt)

	out := renderPrometheus(t, reg)
	validatePrometheusText(t, out)

	expectedSubstrings := []string{
		"# TYPE go_info gauge",
		"# TYPE go_goroutines gauge",
		"# TYPE go_threads gauge",
		"# TYPE go_memstats_alloc_bytes gauge",
		"# TYPE go_memstats_alloc_bytes_total counter",
		"# TYPE go_gc_duration_seconds summary",
		`snowy_http_requests_total{method="GET",plane="control",status_class="2xx"} 2`,
		`snowy_http_requests_total{method="PUT",plane="s3",status_class="4xx"} 1`,
		`snowy_http_request_duration_seconds_bucket{method="GET",plane="control",le="0.01"} 0`,
		`snowy_http_request_duration_seconds_bucket{method="GET",plane="control",le="0.025"} 1`,
		`snowy_http_request_duration_seconds_bucket{method="GET",plane="control",le="0.25"} 2`,
		`snowy_http_request_duration_seconds_bucket{method="GET",plane="control",le="+Inf"} 2`,
		`snowy_http_request_duration_seconds_count{method="GET",plane="control"} 2`,
		`snowy_http_request_duration_seconds_sum{method="GET",plane="control"} 0.215`,
		`snowy_s3_operations_total{operation="PutObject",status="ok"} 1`,
		`snowy_s3_operations_total{operation="GetObject",status="not_found"} 1`,
		`snowy_bucket_logical_bytes{bucket="alpha-cas",storage_type="cas"} 4096`,
		`snowy_bucket_objects{bucket="alpha-cas",storage_type="cas"} 3`,
		`snowy_bucket_logical_bytes{bucket="beta-mem",storage_type="memory"} 1024`,
		`snowy_bucket_objects{bucket="beta-mem",storage_type="memory"} 1`,
		`snowy_auth_outcomes_total{mechanism="bearer",outcome="success"} 1`,
		`snowy_auth_outcomes_total{mechanism="sigv4_header",outcome="forbidden"} 1`,
		"snowy_integrity_corrupted_objects 2",
		"snowy_integrity_corrupted_blobs 1",
		"snowy_scrubber_last_run_timestamp_seconds " + strconv.FormatFloat(float64(runAt.Unix()), 'g', -1, 64),
	}
	for _, want := range expectedSubstrings {
		if !strings.Contains(out, want) {
			t.Errorf("prometheus output missing %q\nfull output:\n%s", want, out)
		}
	}
}

func TestRegistryStrictCardinalityBounds(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()

	const iterations = 250
	for i := range iterations {
		secretKey := fmt.Sprintf("bucket/secret/path/object-%d.bin", i)
		userID := fmt.Sprintf("user-%d", i)
		clientIP := fmt.Sprintf("198.51.100.%d", i%255)
		rawToken := fmt.Sprintf("snowy_tok_id%d_secret%d", i, i)

		reg.RecordHTTPRequest(metrics.Plane(userID), fmt.Sprintf("CUSTOM_%d", i), 900+i, time.Duration(i)*time.Millisecond)
		reg.RecordHTTPRequest(metrics.PlaneControl, "get", 200, -5*time.Second)
		reg.RecordS3Operation(secretKey, clientIP)
		reg.RecordAuthOutcome(rawToken, userID)

		// Invalid bucket names (object keys with '/', IPv4 addresses, uppercase, reserved 'snowy') must be ignored.
		reg.SetBucketStats(secretKey, storage.StorageCAS, 100, 1)
		reg.SetBucketStats(clientIP, storage.StorageCAS, 100, 1)
		reg.SetBucketStats("snowy", storage.StorageCAS, 100, 1)
		reg.SetBucketStats("Invalid_Bucket", storage.StorageCAS, 100, 1)
	}

	out := renderPrometheus(t, reg)
	validatePrometheusText(t, out)

	// Every attacker-controlled string must collapse into bounded fallbacks and never leak into output.
	leakedNeedles := []string{
		"secret/path",
		"user-0",
		"user-100",
		"198.51.100.",
		"snowy_tok_",
		"CUSTOM_",
		"Invalid_Bucket",
		`bucket="snowy"`,
	}
	for _, needle := range leakedNeedles {
		if strings.Contains(out, needle) {
			t.Errorf("high-cardinality or forbidden value %q leaked into metrics output", needle)
		}
	}

	if !strings.Contains(out, `snowy_http_requests_total{method="OTHER",plane="other",status_class="unknown"} 250`) {
		t.Errorf("expected unbounded HTTP labels to collapse to OTHER/other/unknown; got:\n%s", out)
	}
	if !strings.Contains(out, `snowy_s3_operations_total{operation="Unknown",status="other"} 250`) {
		t.Errorf("expected unbounded S3 labels to collapse to Unknown/other; got:\n%s", out)
	}
	if !strings.Contains(out, `snowy_auth_outcomes_total{mechanism="other",outcome="other"} 250`) {
		t.Errorf("expected unbounded auth labels to collapse to other/other; got:\n%s", out)
	}

	// Verify total snowy_http_requests_total series count stays strictly bounded.
	httpReqLines := countSampleLines(out, "snowy_http_requests_total")
	if httpReqLines != 2 {
		t.Errorf("snowy_http_requests_total series count = %d, want 2", httpReqLines)
	}
	bucketLines := countSampleLines(out, "snowy_bucket_logical_bytes")
	if bucketLines != 0 {
		t.Errorf("snowy_bucket_logical_bytes series count = %d, want 0 for rejected bucket names", bucketLines)
	}
}

func TestRegistryDeletedBucketPruningAndSync(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()

	reg.SetBucketStats("keep-bucket", storage.StorageCAS, 512, 2)
	reg.SetBucketStats("drop-bucket", storage.StorageFiletree, 2048, 5)

	before := renderPrometheus(t, reg)
	if !strings.Contains(before, `snowy_bucket_logical_bytes{bucket="drop-bucket",storage_type="filetree"} 2048`) {
		t.Fatalf("expected drop-bucket before prune")
	}

	// PruneBucket immediately removes both byte and object series for the deleted bucket.
	reg.PruneBucket("drop-bucket")
	afterPrune := renderPrometheus(t, reg)
	validatePrometheusText(t, afterPrune)
	if strings.Contains(afterPrune, "drop-bucket") {
		t.Errorf("deleted bucket series still present after PruneBucket:\n%s", afterPrune)
	}
	if !strings.Contains(afterPrune, `snowy_bucket_logical_bytes{bucket="keep-bucket",storage_type="cas"} 512`) {
		t.Errorf("keep-bucket missing after pruning sibling bucket")
	}

	// RefreshBuckets replaces all bucket series atomically and prunes removed buckets.
	lister := &stubBucketLister{
		buckets: []storage.Bucket{
			{Name: "fresh-mem", StorageType: storage.StorageMemory, LogicalBytes: 999, ObjectCount: 4},
			{Name: "negative-clamped", StorageType: storage.StorageCAS, LogicalBytes: -10, ObjectCount: -3},
		},
	}
	if err := reg.RefreshBuckets(context.Background(), lister); err != nil {
		t.Fatalf("RefreshBuckets: %v", err)
	}

	afterSync := renderPrometheus(t, reg)
	validatePrometheusText(t, afterSync)
	if strings.Contains(afterSync, "keep-bucket") {
		t.Errorf("removed keep-bucket still present after RefreshBuckets")
	}
	if !strings.Contains(afterSync, `snowy_bucket_logical_bytes{bucket="fresh-mem",storage_type="memory"} 999`) {
		t.Errorf("fresh-mem logical bytes missing after RefreshBuckets")
	}
	if !strings.Contains(afterSync, `snowy_bucket_objects{bucket="fresh-mem",storage_type="memory"} 4`) {
		t.Errorf("fresh-mem object count missing after RefreshBuckets")
	}
	if !strings.Contains(afterSync, `snowy_bucket_logical_bytes{bucket="negative-clamped",storage_type="cas"} 0`) {
		t.Errorf("negative logical bytes should clamp to 0")
	}
	if !strings.Contains(afterSync, `snowy_bucket_objects{bucket="negative-clamped",storage_type="cas"} 0`) {
		t.Errorf("negative object count should clamp to 0")
	}

	// RefreshBuckets propagates lister errors without wiping previous snapshot.
	lister.err = errors.New("db unavailable")
	if err := reg.RefreshBuckets(context.Background(), lister); err == nil {
		t.Fatalf("expected RefreshBuckets error")
	}
	stillPresent := renderPrometheus(t, reg)
	if !strings.Contains(stillPresent, `bucket="fresh-mem"`) {
		t.Errorf("failed RefreshBuckets should preserve existing gauges")
	}
}

func TestRegistryInstrumentHTTPAndStatusHelpers(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()

	flushed := false
	h := reg.InstrumentHTTP(metrics.PlaneProbe, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		w.WriteHeader(http.StatusInternalServerError) // duplicate WriteHeader ignored
		_, _ = w.Write([]byte("created"))
		rc := http.NewResponseController(w)
		if err := rc.Flush(); err == nil {
			flushed = true
		}
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/snowy/healthz", nil)
	h.ServeHTTP(rec, req)

	if !flushed {
		t.Errorf("expected statusRecorder.Unwrap() to preserve http.Flusher")
	}
	if rec.Code != http.StatusCreated {
		t.Fatalf("recorded response code = %d, want 201", rec.Code)
	}

	// Default implicit 200 status when WriteHeader is omitted.
	rec2 := httptest.NewRecorder()
	reg.RecordHTTP(metrics.PlaneControl, rec2, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/snowy", nil), func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})

	out := renderPrometheus(t, reg)
	if !strings.Contains(out, `snowy_http_requests_total{method="POST",plane="probe",status_class="2xx"} 1`) {
		t.Errorf("expected POST probe 2xx counter, got:\n%s", out)
	}
	if !strings.Contains(out, `snowy_http_requests_total{method="GET",plane="control",status_class="2xx"} 1`) {
		t.Errorf("expected GET control 2xx counter, got:\n%s", out)
	}

	// Verify StatusClass and S3StatusFromCode mappings.
	if got := metrics.StatusClass(101); got != "1xx" {
		t.Errorf("StatusClass(101) = %q, want 1xx", got)
	}
	if got := metrics.StatusClass(302); got != "3xx" {
		t.Errorf("StatusClass(302) = %q, want 3xx", got)
	}
	if got := metrics.StatusClass(503); got != "5xx" {
		t.Errorf("StatusClass(503) = %q, want 5xx", got)
	}
	if got := metrics.StatusClass(0); got != "unknown" {
		t.Errorf("StatusClass(0) = %q, want unknown", got)
	}

	codeChecks := map[int]string{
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
	}
	for code, want := range codeChecks {
		if got := metrics.S3StatusFromCode(code); got != want {
			t.Errorf("S3StatusFromCode(%d) = %q, want %q", code, got, want)
		}
	}
}

func TestRegistryScrubberTimestampAndNilSafety(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	if reg.ScrubberLastRun() != nil {
		t.Fatalf("expected nil initial ScrubberLastRun")
	}

	ts := time.Date(2026, 12, 6, 12, 0, 0, 0, time.FixedZone("EST", -5*3600))
	reg.SetScrubberLastRun(ts)
	got := reg.ScrubberLastRun()
	if got == nil || !got.Equal(ts.UTC()) || got.Location() != time.UTC {
		t.Fatalf("ScrubberLastRun = %v, want %v UTC", got, ts.UTC())
	}

	// Mutating returned pointer must not affect registry state.
	*got = time.Time{}
	if reg.ScrubberLastRun() == nil || !reg.ScrubberLastRun().Equal(ts.UTC()) {
		t.Fatalf("mutating ScrubberLastRun pointer altered registry state")
	}

	// Resetting with zero time clears the timestamp back to 0 in Prometheus output.
	reg.SetScrubberLastRun(time.Time{})
	if reg.ScrubberLastRun() != nil {
		t.Fatalf("expected nil ScrubberLastRun after zero reset")
	}
	out := renderPrometheus(t, reg)
	if !strings.Contains(out, "snowy_scrubber_last_run_timestamp_seconds 0\n") {
		t.Errorf("expected scrubber timestamp 0 after reset")
	}

	// Nil receiver must safely no-op on every method.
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
		t.Fatalf("expected nil ScrubberLastRun on nil registry")
	}
	if err := nilReg.RefreshBuckets(context.Background(), &stubBucketLister{}); err != nil {
		t.Fatalf("nil RefreshBuckets returned error: %v", err)
	}
	outNil := renderPrometheus(t, nilReg)
	validatePrometheusText(t, outNil)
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
	validatePrometheusText(t, renderPrometheus(t, reg))
}

type stubBucketLister struct {
	buckets []storage.Bucket
	err     error
}

func (s *stubBucketLister) ListBuckets(_ context.Context) ([]storage.Bucket, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.buckets, nil
}

func renderPrometheus(t *testing.T, reg *metrics.Registry) string {
	t.Helper()
	var buf bytes.Buffer
	if err := reg.WritePrometheus(&buf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	return buf.String()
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

// validatePrometheusText verifies strict Prometheus text exposition format 0.0.4 compliance,
// including HELP/TYPE headers, label syntax, monotonic histogram buckets, and zero forbidden labels.
func validatePrometheusText(t *testing.T, text string) {
	t.Helper()
	if !strings.HasSuffix(text, "\n") {
		t.Fatalf("prometheus exposition output must end with a newline")
	}

	seenHelp := map[string]bool{}
	seenType := map[string]string{}
	histBuckets := map[string][]struct {
		le    float64
		count float64
	}{}
	histCounts := map[string]float64{}

	for lineNo, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "# HELP ") {
			rest := strings.TrimPrefix(line, "# HELP ")
			name, help, ok := strings.Cut(rest, " ")
			if !ok || !promMetricNameRe.MatchString(name) || strings.TrimSpace(help) == "" {
				t.Errorf("line %d: malformed HELP line: %q", lineNo+1, line)
				continue
			}
			if seenHelp[name] {
				t.Errorf("line %d: duplicate HELP for metric %q", lineNo+1, name)
			}
			seenHelp[name] = true
			continue
		}
		if strings.HasPrefix(line, "# TYPE ") {
			rest := strings.TrimPrefix(line, "# TYPE ")
			name, mType, ok := strings.Cut(rest, " ")
			if !ok || !promMetricNameRe.MatchString(name) {
				t.Errorf("line %d: malformed TYPE line: %q", lineNo+1, line)
				continue
			}
			switch mType {
			case "counter", "gauge", "histogram", "summary", "untyped":
			default:
				t.Errorf("line %d: invalid TYPE %q for %q", lineNo+1, mType, name)
			}
			if _, dup := seenType[name]; dup {
				t.Errorf("line %d: duplicate TYPE for metric %q", lineNo+1, name)
			}
			seenType[name] = mType
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}

		metricName, labels, valStr, ok := parsePromSampleLine(line)
		if !ok {
			t.Errorf("line %d: malformed sample line: %q", lineNo+1, line)
			continue
		}
		if !promMetricNameRe.MatchString(metricName) {
			t.Errorf("line %d: invalid metric name %q", lineNo+1, metricName)
		}

		val, err := strconv.ParseFloat(valStr, 64)
		if err != nil {
			t.Errorf("line %d: invalid sample value %q: %v", lineNo+1, valStr, err)
			continue
		}

		for k := range labels {
			if !promLabelNameRe.MatchString(k) {
				t.Errorf("line %d: invalid label name %q", lineNo+1, k)
			}
			if forbiddenLabelNames[k] {
				t.Errorf("line %d: forbidden high-cardinality label %q on metric %q", lineNo+1, k, metricName)
			}
		}

		if strings.HasSuffix(metricName, "_bucket") {
			leStr, hasLE := labels["le"]
			if !hasLE {
				t.Errorf("line %d: histogram bucket %q missing le label", lineNo+1, metricName)
				continue
			}
			leVal, err := strconv.ParseFloat(leStr, 64)
			if err != nil {
				t.Errorf("line %d: invalid le value %q: %v", lineNo+1, leStr, err)
				continue
			}
			seriesKey := histogramSeriesKey(strings.TrimSuffix(metricName, "_bucket"), labels)
			histBuckets[seriesKey] = append(histBuckets[seriesKey], struct {
				le    float64
				count float64
			}{le: leVal, count: val})
		} else if strings.HasSuffix(metricName, "_count") {
			base := strings.TrimSuffix(metricName, "_count")
			if seenType[base] == "histogram" {
				histCounts[histogramSeriesKey(base, labels)] = val
			}
		}
	}

	for name := range seenHelp {
		if _, ok := seenType[name]; !ok {
			t.Errorf("metric %q has HELP without TYPE", name)
		}
	}
	for name := range seenType {
		if !seenHelp[name] {
			t.Errorf("metric %q has TYPE without HELP", name)
		}
	}

	for key, buckets := range histBuckets {
		if len(buckets) == 0 {
			continue
		}
		for i := 1; i < len(buckets); i++ {
			if buckets[i].le <= buckets[i-1].le {
				t.Errorf("histogram %s bucket bounds not strictly ascending: %v", key, buckets)
			}
			if buckets[i].count < buckets[i-1].count {
				t.Errorf("histogram %s bucket counts not monotonic: %v", key, buckets)
			}
		}
		last := buckets[len(buckets)-1]
		if !math.IsInf(last.le, 1) {
			t.Errorf("histogram %s missing +Inf bucket", key)
		}
		if wantCount, ok := histCounts[key]; ok && last.count != wantCount {
			t.Errorf("histogram %s +Inf bucket=%v != _count=%v", key, last.count, wantCount)
		}
	}
}

func parsePromSampleLine(line string) (metricName string, labels map[string]string, val string, ok bool) {
	labels = map[string]string{}
	braceStart := strings.IndexByte(line, '{')
	if braceStart < 0 {
		name, v, found := strings.Cut(line, " ")
		return name, labels, strings.TrimSpace(v), found && name != "" && strings.TrimSpace(v) != ""
	}
	metricName = line[:braceStart]
	rest := line[braceStart+1:]
	// Find closing brace respecting escaped quotes.
	inQuote := false
	escaped := false
	braceEnd := -1
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if c == '}' && !inQuote {
			braceEnd = i
			break
		}
	}
	if braceEnd < 0 || braceEnd+1 >= len(rest) || rest[braceEnd+1] != ' ' {
		return "", nil, "", false
	}
	val = strings.TrimSpace(rest[braceEnd+2:])
	if val == "" {
		return "", nil, "", false
	}

	labelBlock := rest[:braceEnd]
	if labelBlock != "" {
		if !parseLabelPairs(labelBlock, labels) {
			return "", nil, "", false
		}
	}
	return metricName, labels, val, true
}

func parseLabelPairs(block string, out map[string]string) bool {
	i := 0
	for i < len(block) {
		eq := strings.IndexByte(block[i:], '=')
		if eq <= 0 {
			return false
		}
		name := block[i : i+eq]
		i += eq + 1
		if i >= len(block) || block[i] != '"' {
			return false
		}
		i++
		var valBuf strings.Builder
		closed := false
		for i < len(block) {
			c := block[i]
			i++
			if c == '\\' {
				if i >= len(block) {
					return false
				}
				valBuf.WriteByte(block[i])
				i++
				continue
			}
			if c == '"' {
				closed = true
				break
			}
			valBuf.WriteByte(c)
		}
		if !closed {
			return false
		}
		out[name] = valBuf.String()
		if i < len(block) {
			if block[i] != ',' {
				return false
			}
			i++
		}
	}
	return true
}

func histogramSeriesKey(base string, labels map[string]string) string {
	return fmt.Sprintf("%s|method=%s|plane=%s", base, labels["method"], labels["plane"])
}

func TestLifecycleMetricsRecordingAndBucketPruning(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	reg.RecordLifecycleRun(metrics.LifecycleOutcomeSuccess)
	reg.RecordLifecycleRun(metrics.LifecycleOutcomeError)
	reg.RecordLifecycleBucketResult("keep-bkt", 3, 2, 1)
	reg.RecordLifecycleBucketResult("drop-bkt", 5, 4, 2)
	// Invalid bucket name is rejected.
	reg.RecordLifecycleBucketResult("Bad_Bucket", 9, 9, 9)

	var buf bytes.Buffer
	if err := reg.WritePrometheus(&buf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		`snowy_lifecycle_runs_total{outcome="success"} 1`,
		`snowy_lifecycle_runs_total{outcome="error"} 1`,
		`snowy_lifecycle_expired_objects_total{bucket="keep-bkt"} 3`,
		`snowy_lifecycle_expired_versions_total{bucket="keep-bkt"} 2`,
		`snowy_lifecycle_aborted_multiparts_total{bucket="keep-bkt"} 1`,
		`snowy_lifecycle_expired_objects_total{bucket="drop-bkt"} 5`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing lifecycle metric %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, `Bad_Bucket`) {
		t.Fatalf("invalid bucket name leaked into Prometheus output:\n%s", out)
	}

	reg.PruneBucket("drop-bkt")
	buf.Reset()
	if err := reg.WritePrometheus(&buf); err != nil {
		t.Fatalf("WritePrometheus after PruneBucket: %v", err)
	}
	pruned := buf.String()
	if strings.Contains(pruned, `drop-bkt`) {
		t.Fatalf("pruned bucket drop-bkt still present in lifecycle metrics:\n%s", pruned)
	}
	if !strings.Contains(pruned, `snowy_lifecycle_expired_objects_total{bucket="keep-bkt"} 3`) {
		t.Fatalf("keep-bkt lifecycle metrics missing after pruning drop-bkt:\n%s", pruned)
	}
}

func TestAuditMetricsBoundedLabels(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	reg.RecordAuditEvent(metrics.AuditCategoryControl, metrics.AuditOutcomeSuccess)
	reg.RecordAuditEvent(metrics.AuditCategoryDataMutation, metrics.AuditOutcomeDenied)
	reg.RecordAuditEvent("untrusted-category", "untrusted-outcome")
	reg.RecordAuditDropped()
	reg.RecordAuditDropped()
	reg.RecordAuditSinkError(metrics.AuditSinkFile)
	reg.RecordAuditSinkError(metrics.AuditSinkWebhook)
	reg.RecordAuditSinkError("https://secret-collector.example.com/ingest?token=abc")
	reg.RecordAuditSinkError("/var/log/secret/audit.jsonl")

	out := renderPrometheus(t, reg)
	validatePrometheusText(t, out)
	for _, want := range []string{
		`snowy_audit_events_total{category="control",outcome="success"} 1`,
		`snowy_audit_events_total{category="data_mutation",outcome="denied"} 1`,
		`snowy_audit_events_total{category="other",outcome="other"} 1`,
		`snowy_audit_dropped_total 2`,
		`snowy_audit_sink_errors_total{sink="file"} 1`,
		`snowy_audit_sink_errors_total{sink="webhook"} 1`,
		`snowy_audit_sink_errors_total{sink="other"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing expected audit metric %q in:\n%s", want, out)
		}
	}
	for _, forbidden := range []string{"untrusted-category", "untrusted-outcome", "/var/log/secret/audit.jsonl", "secret-collector.example.com"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("unbounded value %q leaked into Prometheus metrics:\n%s", forbidden, out)
		}
	}
}

func TestWebhookNotificationMetricsBoundedLabels(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	reg.RecordS3Operation(metrics.S3OpGetBucketNotification, metrics.S3StatusOK)
	reg.RecordS3Operation(metrics.S3OpPutBucketNotification, metrics.S3StatusOK)
	reg.RecordWebhookDelivery(metrics.WebhookDeliverySucceeded)
	reg.RecordWebhookDelivery(metrics.WebhookDeliveryRetrying)
	reg.RecordWebhookDelivery(metrics.WebhookDeliveryFailed)
	reg.RecordWebhookDelivery(metrics.WebhookDeliverySkipped)
	reg.RecordWebhookDelivery("https://untrusted-target.example.com/secret")
	reg.RecordWebhookDropped()
	reg.RecordWebhookDropped()
	reg.SetWebhookQueueDepth(7)

	out := renderPrometheus(t, reg)
	validatePrometheusText(t, out)
	for _, want := range []string{
		`snowy_s3_operations_total{operation="GetBucketNotificationConfiguration",status="ok"} 1`,
		`snowy_s3_operations_total{operation="PutBucketNotificationConfiguration",status="ok"} 1`,
		`snowy_webhook_deliveries_total{status="succeeded"} 1`,
		`snowy_webhook_deliveries_total{status="retrying"} 1`,
		`snowy_webhook_deliveries_total{status="failed"} 1`,
		`snowy_webhook_deliveries_total{status="skipped"} 1`,
		`snowy_webhook_deliveries_total{status="other"} 1`,
		`snowy_webhook_dropped_total 2`,
		`snowy_webhook_queue_depth 7`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing expected webhook metric %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "untrusted-target.example.com") {
		t.Fatalf("unbounded target leaked into Prometheus metrics:\n%s", out)
	}
}

func TestRecordHTTPRecords5xxOnAbortHandlerPanicAndUnverifiableBlobsGauge(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	reg.SetScrubberUnverifiableBlobs(4)

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/bkt/obj", nil)
	rec := httptest.NewRecorder()

	var panicked any
	func() {
		defer func() {
			panicked = recover()
		}()
		reg.RecordHTTP(metrics.PlaneS3, rec, req, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("partial"))
			panic(http.ErrAbortHandler)
		})
	}()
	if panicErr, ok := panicked.(error); !ok || !errors.Is(panicErr, http.ErrAbortHandler) {
		t.Fatalf("recovered panic = %v, want http.ErrAbortHandler", panicked)
	}

	out := renderPrometheus(t, reg)
	if !strings.Contains(out, `snowy_http_requests_total{method="GET",plane="s3",status_class="5xx"} 1`) {
		t.Fatalf("aborted stream not recorded as 5xx in snowy_http_requests_total:\n%s", out)
	}
	if strings.Contains(out, `snowy_http_requests_total{method="GET",plane="s3",status_class="2xx"}`) {
		t.Fatalf("aborted stream must NOT be recorded as 2xx:\n%s", out)
	}
	if !strings.Contains(out, "snowy_integrity_unverifiable_blobs 4") {
		t.Fatalf("missing snowy_integrity_unverifiable_blobs 4:\n%s", out)
	}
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

func TestRegistryCachedBucketRefreshTTLAndInvalidation(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	reg.SetClock(func() time.Time { return now })
	reg.SetRefreshTTL(5 * time.Second)

	lister := &countingBucketLister{
		buckets: []storage.Bucket{
			{Name: "cached-bkt", StorageType: storage.StorageCAS, LogicalBytes: 128, ObjectCount: 2},
		},
	}

	if err := reg.RefreshBucketsCached(context.Background(), lister); err != nil {
		t.Fatalf("first RefreshBucketsCached: %v", err)
	}
	if got := lister.count(); got != 1 {
		t.Fatalf("lister calls = %d, want 1", got)
	}

	// Second call inside TTL reuses cached snapshot without re-querying.
	now = now.Add(2 * time.Second)
	lister.buckets[0].LogicalBytes = 256
	if err := reg.RefreshBucketsCached(context.Background(), lister); err != nil {
		t.Fatalf("second RefreshBucketsCached: %v", err)
	}
	if got := lister.count(); got != 1 {
		t.Fatalf("lister calls within TTL = %d, want 1", got)
	}
	if out := renderPrometheus(t, reg); !strings.Contains(out, `snowy_bucket_logical_bytes{bucket="cached-bkt",storage_type="cas"} 128`) {
		t.Fatalf("expected cached bytes 128 within TTL, got:\n%s", out)
	}

	// Explicit InvalidateCache forces immediate refresh on next call.
	reg.InvalidateCache()
	if err := reg.RefreshBucketsCached(context.Background(), lister); err != nil {
		t.Fatalf("RefreshBucketsCached after invalidate: %v", err)
	}
	if got := lister.count(); got != 2 {
		t.Fatalf("lister calls after invalidate = %d, want 2", got)
	}
	if out := renderPrometheus(t, reg); !strings.Contains(out, `snowy_bucket_logical_bytes{bucket="cached-bkt",storage_type="cas"} 256`) {
		t.Fatalf("expected refreshed bytes 256 after invalidate, got:\n%s", out)
	}

	// Advancing clock past TTL triggers refresh again.
	now = now.Add(6 * time.Second)
	lister.buckets[0].LogicalBytes = 512
	if err := reg.RefreshBucketsCached(context.Background(), lister); err != nil {
		t.Fatalf("RefreshBucketsCached after TTL expiry: %v", err)
	}
	if got := lister.count(); got != 3 {
		t.Fatalf("lister calls after TTL expiry = %d, want 3", got)
	}
	if out := renderPrometheus(t, reg); !strings.Contains(out, `snowy_bucket_logical_bytes{bucket="cached-bkt",storage_type="cas"} 512`) {
		t.Fatalf("expected refreshed bytes 512 after TTL expiry, got:\n%s", out)
	}
}

func TestVectorMetricsBoundedLabelsAndCachedRefresh(t *testing.T) {
	t.Parallel()

	reg := metrics.NewRegistry()
	now := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	reg.SetClock(func() time.Time { return now })
	reg.SetRefreshTTL(5 * time.Second)

	// Zero-seeded gauges and drop counter are always present even before vector activity.
	initial := renderPrometheus(t, reg)
	validatePrometheusText(t, initial)
	for _, want := range []string{
		"snowy_vector_indexes_total 0\n",
		"snowy_vector_items_total 0\n",
		"snowy_vector_cleanup_dropped_total 0\n",
	} {
		if !strings.Contains(initial, want) {
			t.Fatalf("missing initial vector metric %q in:\n%s", want, initial)
		}
	}

	reg.RecordVectorQuery(vectors.MetricCosine)
	reg.RecordVectorQuery(vectors.MetricEuclidean)
	reg.RecordVectorQuery("unbounded-bucket/index-name")
	reg.RecordVectorMutation(vectors.MutationCreateIndex)
	reg.RecordVectorMutation(vectors.MutationDeleteIndex)
	reg.RecordVectorMutation(vectors.MutationPut)
	reg.RecordVectorMutation(vectors.MutationDelete)
	reg.RecordVectorMutation("secret-operation/key")
	reg.IncVectorCleanupDropped()
	reg.IncVectorCleanupDropped()

	var (
		statsCalls int
		curIndexes int64 = 2
		curItems   int64 = 42
	)
	statsFn := func(_ context.Context) (int64, int64, error) {
		statsCalls++
		return curIndexes, curItems, nil
	}

	if err := reg.RefreshVectorsCached(context.Background(), statsFn); err != nil {
		t.Fatalf("first RefreshVectorsCached: %v", err)
	}
	if statsCalls != 1 {
		t.Fatalf("statsCalls = %d, want 1", statsCalls)
	}

	// Second call within TTL reuses cached counts without querying again.
	now = now.Add(2 * time.Second)
	curIndexes = 3
	curItems = 99
	if err := reg.RefreshVectorsCached(context.Background(), statsFn); err != nil {
		t.Fatalf("second RefreshVectorsCached: %v", err)
	}
	if statsCalls != 1 {
		t.Fatalf("statsCalls within TTL = %d, want 1", statsCalls)
	}

	out := renderPrometheus(t, reg)
	validatePrometheusText(t, out)
	for _, want := range []string{
		`snowy_vector_indexes_total 2`,
		`snowy_vector_items_total 42`,
		`snowy_vector_queries_total{metric="cosine"} 1`,
		`snowy_vector_queries_total{metric="euclidean"} 1`,
		`snowy_vector_queries_total{metric="other"} 1`,
		`snowy_vector_mutations_total{operation="create_index"} 1`,
		`snowy_vector_mutations_total{operation="delete_index"} 1`,
		`snowy_vector_mutations_total{operation="put"} 1`,
		`snowy_vector_mutations_total{operation="delete"} 1`,
		`snowy_vector_mutations_total{operation="other"} 1`,
		`snowy_vector_cleanup_dropped_total 2`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing expected vector metric %q in:\n%s", want, out)
		}
	}
	for _, forbidden := range []string{"unbounded-bucket", "index-name", "secret-operation"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("unbounded label value %q leaked into Prometheus output:\n%s", forbidden, out)
		}
	}

	// RecordVectorMutation invalidates cached vector stats so the next scrape refreshes immediately.
	reg.RecordVectorMutation(vectors.MutationPut)
	if err := reg.RefreshVectorsCached(context.Background(), statsFn); err != nil {
		t.Fatalf("RefreshVectorsCached after mutation: %v", err)
	}
	if statsCalls != 2 {
		t.Fatalf("statsCalls after mutation invalidation = %d, want 2", statsCalls)
	}
	outAfter := renderPrometheus(t, reg)
	if !strings.Contains(outAfter, "snowy_vector_indexes_total 3\n") || !strings.Contains(outAfter, "snowy_vector_items_total 99\n") {
		t.Fatalf("expected refreshed vector stats 3/99, got:\n%s", outAfter)
	}

	// Advancing clock past TTL triggers another refresh.
	now = now.Add(6 * time.Second)
	curIndexes = 1
	curItems = 7
	if err := reg.RefreshVectorsCached(context.Background(), statsFn); err != nil {
		t.Fatalf("RefreshVectorsCached after TTL expiry: %v", err)
	}
	if statsCalls != 3 {
		t.Fatalf("statsCalls after TTL expiry = %d, want 3", statsCalls)
	}
	outExpired := renderPrometheus(t, reg)
	if !strings.Contains(outExpired, "snowy_vector_indexes_total 1\n") || !strings.Contains(outExpired, "snowy_vector_items_total 7\n") {
		t.Fatalf("expected refreshed vector stats 1/7 after TTL expiry, got:\n%s", outExpired)
	}
}
