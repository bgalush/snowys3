package metrics

import "fmt"

// MetricType identifies the Prometheus exposition type of a SnowyS3 metric.
type MetricType string

const (
	MetricTypeCounter   MetricType = "Counter"
	MetricTypeGauge     MetricType = "Gauge"
	MetricTypeHistogram MetricType = "Histogram"
)

// MetricDoc describes a single SnowyS3 Prometheus metric for documentation and tests.
type MetricDoc struct {
	Name        string
	Type        MetricType
	Labels      []string
	Description string
}

var metricCatalog = []MetricDoc{
	{
		Name:        "snowy_http_requests_total",
		Type:        MetricTypeCounter,
		Labels:      []string{"method", "plane", "status_class"},
		Description: "Total number of HTTP requests handled by SnowyS3.",
	},
	{
		Name:        "snowy_http_request_duration_seconds",
		Type:        MetricTypeHistogram,
		Labels:      []string{"method", "plane"},
		Description: "HTTP request latency in seconds.",
	},
	{
		Name:        "snowy_s3_operations_total",
		Type:        MetricTypeCounter,
		Labels:      []string{"operation", "status"},
		Description: "Total number of S3 API operations processed.",
	},
	{
		Name:        "snowy_bucket_logical_bytes",
		Type:        MetricTypeGauge,
		Labels:      []string{"bucket", "storage_type"},
		Description: "Logical bytes stored in each bucket including active staged multipart parts.",
	},
	{
		Name:        "snowy_bucket_objects",
		Type:        MetricTypeGauge,
		Labels:      []string{"bucket", "storage_type"},
		Description: "Number of committed objects in each bucket.",
	},
	{
		Name:        "snowy_auth_outcomes_total",
		Type:        MetricTypeCounter,
		Labels:      []string{"mechanism", "outcome"},
		Description: "Total number of authentication and authorization outcomes.",
	},
	{
		Name:        "snowy_integrity_corrupted_objects",
		Type:        MetricTypeGauge,
		Description: "Current number of latest objects flagged as corrupted or referencing corrupted blobs.",
	},
	{
		Name:        "snowy_integrity_corrupted_blobs",
		Type:        MetricTypeGauge,
		Description: "Current number of CAS blobs flagged as corrupted.",
	},
	{
		Name:        "snowy_integrity_unverifiable_blobs",
		Type:        MetricTypeGauge,
		Description: "Number of SSE-S3 CAS blobs whose DEK could not be unwrapped with configured master keys during the latest scrubber pass.",
	},
	{
		Name:        "snowy_scrubber_last_run_timestamp_seconds",
		Type:        MetricTypeGauge,
		Description: "Unix timestamp in seconds of the last completed bit-rot scrubber run (0 if never run).",
	},
	{
		Name:        "snowy_lifecycle_runs_total",
		Type:        MetricTypeCounter,
		Labels:      []string{"outcome"},
		Description: "Total number of bucket lifecycle evaluation runs.",
	},
	{
		Name:        "snowy_lifecycle_expired_objects_total",
		Type:        MetricTypeCounter,
		Labels:      []string{"bucket"},
		Description: "Total number of current objects and expired delete markers expired by lifecycle rules per bucket.",
	},
	{
		Name:        "snowy_lifecycle_expired_versions_total",
		Type:        MetricTypeCounter,
		Labels:      []string{"bucket"},
		Description: "Total number of noncurrent object versions expired by lifecycle rules per bucket.",
	},
	{
		Name:        "snowy_lifecycle_aborted_multiparts_total",
		Type:        MetricTypeCounter,
		Labels:      []string{"bucket"},
		Description: "Total number of incomplete multipart uploads aborted by lifecycle rules per bucket.",
	},
	{
		Name:        "snowy_audit_events_total",
		Type:        MetricTypeCounter,
		Labels:      []string{"category", "outcome"},
		Description: "Total number of audit events recorded by SnowyS3.",
	},
	{
		Name:        "snowy_audit_dropped_total",
		Type:        MetricTypeCounter,
		Description: "Total number of audit events dropped because all configured sinks failed.",
	},
	{
		Name:        "snowy_audit_sink_errors_total",
		Type:        MetricTypeCounter,
		Labels:      []string{"sink"},
		Description: "Total number of audit sink write or reopen errors by bounded sink name.",
	},
	{
		Name:        "snowy_webhook_deliveries_total",
		Type:        MetricTypeCounter,
		Labels:      []string{"status"},
		Description: "Total number of outbound bucket event webhook deliveries by bounded status.",
	},
	{
		Name:        "snowy_webhook_dropped_total",
		Type:        MetricTypeCounter,
		Description: "Total number of bucket event notifications dropped because the in-memory delivery queue was full or closed.",
	},
	{
		Name:        "snowy_webhook_queue_depth",
		Type:        MetricTypeGauge,
		Description: "Current number of bucket event notifications queued in memory awaiting delivery.",
	},
	{
		Name:        "snowy_vector_indexes_total",
		Type:        MetricTypeGauge,
		Description: "Current number of bucket vector indexes across persistent and ephemeral stores.",
	},
	{
		Name:        "snowy_vector_items_total",
		Type:        MetricTypeGauge,
		Description: "Current number of vector items stored across all bucket vector indexes.",
	},
	{
		Name:        "snowy_vector_queries_total",
		Type:        MetricTypeCounter,
		Labels:      []string{"metric"},
		Description: "Total number of bucket vector similarity queries executed by bounded distance metric.",
	},
	{
		Name:        "snowy_vector_mutations_total",
		Type:        MetricTypeCounter,
		Labels:      []string{"operation"},
		Description: "Total number of bucket vector index and item mutations by bounded operation.",
	},
	{
		Name:        "snowy_vector_cleanup_dropped_total",
		Type:        MetricTypeCounter,
		Description: "Total number of async vector object-deletion cleanup events dropped because the in-memory queue was full or closed.",
	},
}

// Catalog returns a defensive copy of all registered SnowyS3 Prometheus metrics.
func Catalog() []MetricDoc {
	out := make([]MetricDoc, len(metricCatalog))
	for i, m := range metricCatalog {
		out[i] = MetricDoc{
			Name:        m.Name,
			Type:        m.Type,
			Labels:      append([]string(nil), m.Labels...),
			Description: m.Description,
		}
	}
	return out
}

func catalogDescription(name string) string {
	for _, m := range metricCatalog {
		if m.Name == name {
			return m.Description
		}
	}
	panic(fmt.Sprintf("metrics: metric %q missing from metricCatalog", name))
}
