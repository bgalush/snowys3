package metrics

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	prom "github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/otlptranslator"
	"go.opentelemetry.io/otel/attribute"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	otelmetric "go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/storage"
)

const meterScopeName = "github.com/bgalush/snowys3/internal/metrics"

// Provider is optionally implemented by application service containers to expose
// their shared metrics Registry without introducing package cycles.
type Provider interface {
	MetricsRegistry() *Registry
}

// BucketLister lists buckets across configured storage backends (satisfied by *storage.Store).
type BucketLister interface {
	ListBuckets(ctx context.Context) ([]storage.Bucket, error)
}

type bucketStats struct {
	storageType  string
	logicalBytes int64
	objectCount  int64
}

type lifecycleBucketStats struct {
	expiredObjects    int64
	expiredVersions   int64
	abortedMultiparts int64
}

// Registry is a concurrency-safe OpenTelemetry Metrics SDK registry backed by a
// dedicated Prometheus exporter and Go runtime collector, enforcing strict bounded
// label cardinality across all SnowyS3 metrics.
type Registry struct {
	promReg       *prom.Registry
	meterProvider *sdkmetric.MeterProvider

	httpRequests         otelmetric.Int64Counter
	httpDuration         otelmetric.Float64Histogram
	s3Operations         otelmetric.Int64Counter
	authOutcomes         otelmetric.Int64Counter
	lifecycleRuns        otelmetric.Int64Counter
	auditEvents          otelmetric.Int64Counter
	auditDropped         otelmetric.Int64Counter
	auditSinkErrors      otelmetric.Int64Counter
	webhookDeliveries    otelmetric.Int64Counter
	webhookDropped       otelmetric.Int64Counter
	vectorQueries        otelmetric.Int64Counter
	vectorMutations      otelmetric.Int64Counter
	vectorCleanupDropped otelmetric.Int64Counter

	stateMu          sync.RWMutex
	buckets          map[string]bucketStats
	lifecycleBuckets map[string]lifecycleBucketStats
	scrubberLastRun  *time.Time

	corruptedObjects  atomic.Int64
	corruptedBlobs    atomic.Int64
	unverifiableBlobs atomic.Int64
	webhookQueueDepth atomic.Int64
	vectorIndexes     atomic.Int64
	vectorItems       atomic.Int64

	cache refreshCache
}

// NewRegistry creates a new SnowyS3 metrics registry backed by the OpenTelemetry
// Metrics SDK and Prometheus exporter.
func NewRegistry() *Registry {
	promReg := prom.NewRegistry()
	promReg.MustRegister(collectors.NewGoCollector())

	exporter, err := otelprom.New(
		otelprom.WithRegisterer(promReg),
		otelprom.WithoutScopeInfo(),
		otelprom.WithoutTargetInfo(),
		otelprom.WithTranslationStrategy(otlptranslator.NoTranslation),
	)
	if err != nil {
		panic(fmt.Errorf("metrics: create prometheus exporter: %w", err))
	}

	httpDurationView := sdkmetric.NewView(
		sdkmetric.Instrument{Name: "snowy_http_request_duration_seconds"},
		sdkmetric.Stream{
			Aggregation: sdkmetric.AggregationExplicitBucketHistogram{
				Boundaries: httpDurationBuckets,
			},
		},
	)

	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(exporter),
		sdkmetric.WithView(httpDurationView),
	)

	r := &Registry{
		promReg:          promReg,
		meterProvider:    mp,
		buckets:          make(map[string]bucketStats),
		lifecycleBuckets: make(map[string]lifecycleBucketStats),
		cache:            newRefreshCache(DefaultRefreshTTL),
	}
	r.initInstruments(mp.Meter(meterScopeName))
	return r
}

func (r *Registry) initInstruments(meter otelmetric.Meter) {
	r.initSyncInstruments(meter)
	r.initObservableInstruments(meter)
}

func (r *Registry) initSyncInstruments(meter otelmetric.Meter) {
	r.httpRequests = mustCounter(meter, "snowy_http_requests_total", "Total number of HTTP requests handled by SnowyS3.")
	r.httpDuration = mustHistogram(meter, "snowy_http_request_duration_seconds", "HTTP request latency in seconds.")
	r.s3Operations = mustCounter(meter, "snowy_s3_operations_total", "Total number of S3 API operations processed.")
	r.authOutcomes = mustCounter(meter, "snowy_auth_outcomes_total", "Total number of authentication and authorization outcomes.")
	r.lifecycleRuns = mustCounter(meter, "snowy_lifecycle_runs_total", "Total number of bucket lifecycle evaluation runs.")
	r.auditEvents = mustCounter(meter, "snowy_audit_events_total", "Total number of audit events recorded by SnowyS3.")
	r.auditDropped = mustCounter(meter, "snowy_audit_dropped_total", "Total number of audit events dropped because all configured sinks failed.")
	r.auditSinkErrors = mustCounter(meter, "snowy_audit_sink_errors_total", "Total number of audit sink write or reopen errors by bounded sink name.")
	r.webhookDeliveries = mustCounter(meter, "snowy_webhook_deliveries_total", "Total number of outbound bucket event webhook deliveries by bounded status.")
	r.webhookDropped = mustCounter(meter, "snowy_webhook_dropped_total", "Total number of bucket event notifications dropped because the in-memory delivery queue was full or closed.")
	r.vectorQueries = mustCounter(meter, "snowy_vector_queries_total", "Total number of bucket vector similarity queries executed by bounded distance metric.")
	r.vectorMutations = mustCounter(meter, "snowy_vector_mutations_total", "Total number of bucket vector index and item mutations by bounded operation.")
	r.vectorCleanupDropped = mustCounter(meter, "snowy_vector_cleanup_dropped_total", "Total number of async vector object-deletion cleanup events dropped because the in-memory queue was full or closed.")

	// Seed label-free scalar counters at 0 so Prometheus scrapes always expose them.
	ctx := context.Background()
	r.auditDropped.Add(ctx, 0)
	r.webhookDropped.Add(ctx, 0)
	r.vectorCleanupDropped.Add(ctx, 0)
}

func (r *Registry) initObservableInstruments(meter otelmetric.Meter) {
	bucketBytes := mustObservableGauge(meter, "snowy_bucket_logical_bytes", "Logical bytes stored in each bucket including active staged multipart parts.")
	bucketObjects := mustObservableGauge(meter, "snowy_bucket_objects", "Number of committed objects in each bucket.")
	corruptedObjs := mustObservableGauge(meter, "snowy_integrity_corrupted_objects", "Current number of latest objects flagged as corrupted or referencing corrupted blobs.")
	corruptedBlobs := mustObservableGauge(meter, "snowy_integrity_corrupted_blobs", "Current number of CAS blobs flagged as corrupted.")
	unverifiableBlobs := mustObservableGauge(meter, "snowy_integrity_unverifiable_blobs", "Number of SSE-S3 CAS blobs whose DEK could not be unwrapped with configured master keys during the latest scrubber pass.")
	scrubberLastRun := mustObservableGauge(meter, "snowy_scrubber_last_run_timestamp_seconds", "Unix timestamp in seconds of the last completed bit-rot scrubber run (0 if never run).")
	webhookQueueDepth := mustObservableGauge(meter, "snowy_webhook_queue_depth", "Current number of bucket event notifications queued in memory awaiting delivery.")
	vectorIndexes := mustObservableGauge(meter, "snowy_vector_indexes_total", "Current number of bucket vector indexes across persistent and ephemeral stores.")
	vectorItems := mustObservableGauge(meter, "snowy_vector_items_total", "Current number of vector items stored across all bucket vector indexes.")
	lifecycleExpObjs := mustObservableCounter(meter, "snowy_lifecycle_expired_objects_total", "Total number of current objects and expired delete markers expired by lifecycle rules per bucket.")
	lifecycleExpVers := mustObservableCounter(meter, "snowy_lifecycle_expired_versions_total", "Total number of noncurrent object versions expired by lifecycle rules per bucket.")
	lifecycleAborts := mustObservableCounter(meter, "snowy_lifecycle_aborted_multiparts_total", "Total number of incomplete multipart uploads aborted by lifecycle rules per bucket.")

	_, err := meter.RegisterCallback(func(_ context.Context, obs otelmetric.Observer) error {
		obs.ObserveInt64(corruptedObjs, r.corruptedObjects.Load())
		obs.ObserveInt64(corruptedBlobs, r.corruptedBlobs.Load())
		obs.ObserveInt64(unverifiableBlobs, r.unverifiableBlobs.Load())
		obs.ObserveInt64(webhookQueueDepth, r.webhookQueueDepth.Load())
		obs.ObserveInt64(vectorIndexes, r.vectorIndexes.Load())
		obs.ObserveInt64(vectorItems, r.vectorItems.Load())

		r.stateMu.RLock()
		var lastRunSecs int64
		if r.scrubberLastRun != nil && r.scrubberLastRun.Unix() > 0 {
			lastRunSecs = r.scrubberLastRun.Unix()
		}
		obs.ObserveInt64(scrubberLastRun, lastRunSecs)

		for name, st := range r.buckets {
			attrs := otelmetric.WithAttributes(
				attribute.String("bucket", name),
				attribute.String("storage_type", st.storageType),
			)
			obs.ObserveInt64(bucketBytes, st.logicalBytes, attrs)
			obs.ObserveInt64(bucketObjects, st.objectCount, attrs)
		}
		for name, lc := range r.lifecycleBuckets {
			attrs := otelmetric.WithAttributes(attribute.String("bucket", name))
			if lc.expiredObjects > 0 {
				obs.ObserveInt64(lifecycleExpObjs, lc.expiredObjects, attrs)
			}
			if lc.expiredVersions > 0 {
				obs.ObserveInt64(lifecycleExpVers, lc.expiredVersions, attrs)
			}
			if lc.abortedMultiparts > 0 {
				obs.ObserveInt64(lifecycleAborts, lc.abortedMultiparts, attrs)
			}
		}
		r.stateMu.RUnlock()
		return nil
	},
		bucketBytes,
		bucketObjects,
		corruptedObjs,
		corruptedBlobs,
		unverifiableBlobs,
		scrubberLastRun,
		webhookQueueDepth,
		vectorIndexes,
		vectorItems,
		lifecycleExpObjs,
		lifecycleExpVers,
		lifecycleAborts,
	)
	if err != nil {
		panic(fmt.Errorf("metrics: register observable callback: %w", err))
	}
}

func mustCounter(meter otelmetric.Meter, name, desc string) otelmetric.Int64Counter {
	inst, err := meter.Int64Counter(name, otelmetric.WithDescription(desc))
	if err != nil {
		panic(fmt.Errorf("metrics: create counter %s: %w", name, err))
	}
	return inst
}

func mustHistogram(meter otelmetric.Meter, name, desc string) otelmetric.Float64Histogram {
	inst, err := meter.Float64Histogram(name, otelmetric.WithDescription(desc))
	if err != nil {
		panic(fmt.Errorf("metrics: create histogram %s: %w", name, err))
	}
	return inst
}

func mustObservableGauge(meter otelmetric.Meter, name, desc string) otelmetric.Int64ObservableGauge {
	inst, err := meter.Int64ObservableGauge(name, otelmetric.WithDescription(desc))
	if err != nil {
		panic(fmt.Errorf("metrics: create gauge %s: %w", name, err))
	}
	return inst
}

func mustObservableCounter(meter otelmetric.Meter, name, desc string) otelmetric.Int64ObservableCounter {
	inst, err := meter.Int64ObservableCounter(name, otelmetric.WithDescription(desc))
	if err != nil {
		panic(fmt.Errorf("metrics: create observable counter %s: %w", name, err))
	}
	return inst
}

// RecordHTTPRequest records a completed HTTP request count and duration using strictly bounded labels.
func (r *Registry) RecordHTTPRequest(plane Plane, method string, statusCode int, duration time.Duration) {
	if r == nil {
		return
	}

	p := normalizePlane(plane)
	m := normalizeMethod(method)
	sc := StatusClass(statusCode)
	seconds := duration.Seconds()

	ctx := context.Background()
	r.httpRequests.Add(ctx, 1, otelmetric.WithAttributes(
		attribute.String("method", m),
		attribute.String("plane", p),
		attribute.String("status_class", sc),
	))

	if math.IsNaN(seconds) || math.IsInf(seconds, 0) {
		return
	}
	if seconds < 0 {
		seconds = 0
	}
	r.httpDuration.Record(ctx, seconds, otelmetric.WithAttributes(
		attribute.String("method", m),
		attribute.String("plane", p),
	))
}

// RecordS3Operation increments snowy_s3_operations_total using bounded operation and status enums.
func (r *Registry) RecordS3Operation(operation, status string) {
	if r == nil {
		return
	}
	r.s3Operations.Add(context.Background(), 1, otelmetric.WithAttributes(
		attribute.String("operation", normalizeS3Operation(operation)),
		attribute.String("status", normalizeS3Status(status)),
	))
}

// RecordAuthOutcome increments snowy_auth_outcomes_total using bounded mechanism and outcome enums.
func (r *Registry) RecordAuthOutcome(mechanism, outcome string) {
	if r == nil {
		return
	}
	r.authOutcomes.Add(context.Background(), 1, otelmetric.WithAttributes(
		attribute.String("mechanism", normalizeAuthMechanism(mechanism)),
		attribute.String("outcome", normalizeAuthOutcome(outcome)),
	))
}

// SetBucketStats sets the logical byte and object count gauges for a single valid bucket.
func (r *Registry) SetBucketStats(bucket string, storageType storage.StorageType, logicalBytes, objectCount int64) {
	if r == nil || !naming.ValidBucketName(bucket) {
		return
	}
	r.stateMu.Lock()
	r.buckets[bucket] = bucketStats{
		storageType:  normalizeStorageType(storageType),
		logicalBytes: max(int64(0), logicalBytes),
		objectCount:  max(int64(0), objectCount),
	}
	r.stateMu.Unlock()
}

// PruneBucket deletes all bucket-labeled series (gauges and lifecycle counters) for a removed bucket
// and invalidates the cached bucket refresh snapshot so subsequent scrapes observe the deletion immediately.
func (r *Registry) PruneBucket(bucketName string) {
	if r == nil || bucketName == "" {
		return
	}
	r.stateMu.Lock()
	delete(r.buckets, bucketName)
	delete(r.lifecycleBuckets, bucketName)
	r.cache.invalidateBuckets()
	r.cache.invalidateVectors()
	r.stateMu.Unlock()
}

// SyncBuckets replaces all bucket-labeled gauges with the supplied snapshot,
// automatically pruning any bucket series that no longer exist.
func (r *Registry) SyncBuckets(buckets []storage.Bucket) {
	if r == nil {
		return
	}

	r.stateMu.Lock()
	r.syncBucketsLocked(buckets)
	r.stateMu.Unlock()
}

func (r *Registry) syncBucketsLocked(buckets []storage.Bucket) {
	next := make(map[string]bucketStats, len(buckets))
	for _, b := range buckets {
		if !naming.ValidBucketName(b.Name) {
			continue
		}
		next[b.Name] = bucketStats{
			storageType:  normalizeStorageType(b.StorageType),
			logicalBytes: max(int64(0), b.LogicalBytes),
			objectCount:  max(int64(0), b.ObjectCount),
		}
	}

	r.buckets = next
	for name := range r.lifecycleBuckets {
		if _, ok := next[name]; !ok {
			delete(r.lifecycleBuckets, name)
		}
	}
}

// RecordLifecycleRun increments snowy_lifecycle_runs_total using a bounded outcome label ("success" | "error").
func (r *Registry) RecordLifecycleRun(outcome string) {
	if r == nil {
		return
	}
	norm := LifecycleOutcomeError
	if strings.EqualFold(strings.TrimSpace(outcome), LifecycleOutcomeSuccess) {
		norm = LifecycleOutcomeSuccess
	}
	r.lifecycleRuns.Add(context.Background(), 1, otelmetric.WithAttributes(
		attribute.String("outcome", norm),
	))
}

// RecordLifecycleBucketResult increments bounded bucket-labeled lifecycle expiration and abort counters.
func (r *Registry) RecordLifecycleBucketResult(bucket string, expiredObjects, expiredVersions, abortedMultiparts int64) {
	if r == nil || !naming.ValidBucketName(bucket) {
		return
	}
	expObj := max(int64(0), expiredObjects)
	expVer := max(int64(0), expiredVersions)
	aborted := max(int64(0), abortedMultiparts)
	if expObj == 0 && expVer == 0 && aborted == 0 {
		return
	}

	r.stateMu.Lock()
	cur := r.lifecycleBuckets[bucket]
	cur.expiredObjects += expObj
	cur.expiredVersions += expVer
	cur.abortedMultiparts += aborted
	r.lifecycleBuckets[bucket] = cur
	r.stateMu.Unlock()
}

// RecordAuditEvent increments snowy_audit_events_total using strictly bounded category and outcome enums.
func (r *Registry) RecordAuditEvent(category, outcome string) {
	if r == nil {
		return
	}
	r.auditEvents.Add(context.Background(), 1, otelmetric.WithAttributes(
		attribute.String("category", normalizeAuditCategory(category)),
		attribute.String("outcome", normalizeAuditOutcome(outcome)),
	))
}

// RecordAuditDropped increments snowy_audit_dropped_total when an audit event fails across all sinks.
func (r *Registry) RecordAuditDropped() {
	if r == nil {
		return
	}
	r.auditDropped.Add(context.Background(), 1)
}

// RecordAuditSinkError increments snowy_audit_sink_errors_total using a strictly bounded sink name enum.
func (r *Registry) RecordAuditSinkError(sinkName string) {
	if r == nil {
		return
	}
	r.auditSinkErrors.Add(context.Background(), 1, otelmetric.WithAttributes(
		attribute.String("sink", normalizeAuditSink(sinkName)),
	))
}

// RecordWebhookDelivery increments snowy_webhook_deliveries_total using a strictly bounded status enum.
func (r *Registry) RecordWebhookDelivery(status string) {
	if r == nil {
		return
	}
	r.webhookDeliveries.Add(context.Background(), 1, otelmetric.WithAttributes(
		attribute.String("status", normalizeWebhookDeliveryStatus(status)),
	))
}

// RecordWebhookDropped increments snowy_webhook_dropped_total when an event cannot be queued.
func (r *Registry) RecordWebhookDropped() {
	if r == nil {
		return
	}
	r.webhookDropped.Add(context.Background(), 1)
}

// SetWebhookQueueDepth updates snowy_webhook_queue_depth to the current in-memory queue depth.
func (r *Registry) SetWebhookQueueDepth(depth int64) {
	if r == nil {
		return
	}
	r.webhookQueueDepth.Store(max(int64(0), depth))
}

// RecordVectorQuery increments snowy_vector_queries_total using a strictly bounded
// distance metric enum ("cosine" | "euclidean" | "other"). Implements vectors.MetricsObserver.
func (r *Registry) RecordVectorQuery(metric string) {
	if r == nil {
		return
	}
	r.vectorQueries.Add(context.Background(), 1, otelmetric.WithAttributes(
		attribute.String("metric", normalizeVectorMetric(metric)),
	))
}

// RecordVectorMutation increments snowy_vector_mutations_total using a strictly bounded
// operation enum ("create_index" | "delete_index" | "put" | "delete" | "other") and
// invalidates the cached vector stats snapshot so subsequent scrapes observe fresh totals.
// Implements vectors.MetricsObserver.
func (r *Registry) RecordVectorMutation(op string) {
	if r == nil {
		return
	}
	r.vectorMutations.Add(context.Background(), 1, otelmetric.WithAttributes(
		attribute.String("operation", normalizeVectorMutation(op)),
	))
	r.cache.invalidateVectors()
}

// IncVectorCleanupDropped increments snowy_vector_cleanup_dropped_total when an async
// vector object-deletion cleanup event cannot be queued. Implements vectors.MetricsObserver.
func (r *Registry) IncVectorCleanupDropped() {
	if r == nil {
		return
	}
	r.vectorCleanupDropped.Add(context.Background(), 1)
}

// SetVectorStats updates the bounded global vector index and item count gauges.
func (r *Registry) SetVectorStats(indexes, items int64) {
	if r == nil {
		return
	}
	r.vectorIndexes.Store(max(int64(0), indexes))
	r.vectorItems.Store(max(int64(0), items))
}

// SetIntegrityCounts updates the corrupted object and blob integrity gauges.
func (r *Registry) SetIntegrityCounts(corruptedObjects, corruptedBlobs int64) {
	if r == nil {
		return
	}
	r.corruptedObjects.Store(max(int64(0), corruptedObjects))
	r.corruptedBlobs.Store(max(int64(0), corruptedBlobs))
}

// SetScrubberUnverifiableBlobs records the count of SSE-S3 blobs whose DEKs could not
// be unwrapped with the currently configured master keys during the latest scrubber pass.
func (r *Registry) SetScrubberUnverifiableBlobs(count int64) {
	if r == nil {
		return
	}
	r.unverifiableBlobs.Store(max(int64(0), count))
}

// ScrubberUnverifiableBlobs returns the latest recorded count of unverifiable SSE-S3 blobs.
func (r *Registry) ScrubberUnverifiableBlobs() int64 {
	if r == nil {
		return 0
	}
	return r.unverifiableBlobs.Load()
}

// SetScrubberLastRun records the UTC completion timestamp of the latest bit-rot scrubber run
// and invalidates the integrity cache so the next scrape picks up updated corruption counts.
func (r *Registry) SetScrubberLastRun(t time.Time) {
	if r == nil {
		return
	}
	r.stateMu.Lock()
	if t.IsZero() {
		r.scrubberLastRun = nil
	} else {
		utc := t.UTC()
		r.scrubberLastRun = &utc
	}
	r.cache.invalidateIntegrity()
	r.stateMu.Unlock()
}

// ScrubberLastRun returns a copy of the latest recorded scrubber run timestamp, or nil if unset.
func (r *Registry) ScrubberLastRun() *time.Time {
	if r == nil {
		return nil
	}
	r.stateMu.RLock()
	defer r.stateMu.RUnlock()
	if r.scrubberLastRun == nil {
		return nil
	}
	t := *r.scrubberLastRun
	return &t
}
