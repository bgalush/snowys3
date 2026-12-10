package notifications

import (
	"sync"
	"time"
)

// DefaultRecentRingSize is the bounded per-target in-memory recent delivery history limit.
const DefaultRecentRingSize = 100

// DeliveryStatus represents the lifecycle state of an outbound webhook delivery.
type DeliveryStatus string

const (
	StatusSucceeded DeliveryStatus = "succeeded"
	StatusRetrying  DeliveryStatus = "retrying"
	StatusFailed    DeliveryStatus = "failed"
)

// DeliveryRecord captures the observable state of a single webhook event delivery
// held strictly in RAM (never persisted to SQLite).
type DeliveryRecord struct {
	DeliveryID     string         `json:"delivery_id" yaml:"delivery_id"`
	WebhookName    string         `json:"webhook_name" yaml:"webhook_name"`
	Bucket         string         `json:"bucket" yaml:"bucket"`
	EventName      string         `json:"event_name" yaml:"event_name"`
	ObjectKey      string         `json:"object_key" yaml:"object_key"`
	Status         DeliveryStatus `json:"status" yaml:"status"`
	Attempts       int            `json:"attempts" yaml:"attempts"`
	LastHTTPStatus int            `json:"last_http_status" yaml:"last_http_status"`
	LastError      string         `json:"last_error" yaml:"last_error"`
	CreatedAt      time.Time      `json:"created_at" yaml:"created_at"`
	LastAttemptAt  time.Time      `json:"last_attempt_at" yaml:"last_attempt_at"`
	// Seq is an internal monotonically increasing insertion sequence assigned by deliveryHistory
	// so pagination cursors preserve exact newest-first ring order on eviction fallback.
	Seq int64 `json:"-" yaml:"-"`
}

// deliveryHistory maintains a bounded in-memory ring of recent deliveries per target.
type deliveryHistory struct {
	mu      sync.RWMutex
	maxSize int
	nextSeq int64
	byName  map[string][]DeliveryRecord
}

func newDeliveryHistory(maxSize int) *deliveryHistory {
	if maxSize <= 0 {
		maxSize = DefaultRecentRingSize
	}
	return &deliveryHistory{
		maxSize: maxSize,
		byName:  make(map[string][]DeliveryRecord),
	}
}

// upsert inserts or updates a DeliveryRecord for its webhook target, evicting
// the oldest record when the target exceeds maxSize.
func (h *deliveryHistory) upsert(rec DeliveryRecord) {
	if h == nil || rec.WebhookName == "" || rec.DeliveryID == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	entries := h.byName[rec.WebhookName]
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].DeliveryID == rec.DeliveryID {
			rec.Seq = entries[i].Seq
			entries[i] = rec
			h.byName[rec.WebhookName] = entries
			return
		}
	}

	h.nextSeq++
	rec.Seq = h.nextSeq
	if len(entries) >= h.maxSize {
		copy(entries, entries[1:])
		entries[len(entries)-1] = rec
	} else {
		entries = append(entries, rec)
	}
	h.byName[rec.WebhookName] = entries
}

// list returns a copy of recent deliveries for webhookName ordered newest-first.
func (h *deliveryHistory) list(webhookName string) []DeliveryRecord {
	if h == nil || webhookName == "" {
		return []DeliveryRecord{}
	}
	h.mu.RLock()
	entries := h.byName[webhookName]
	if len(entries) == 0 {
		h.mu.RUnlock()
		return []DeliveryRecord{}
	}
	out := make([]DeliveryRecord, len(entries))
	for i := range entries {
		out[i] = entries[len(entries)-1-i]
	}
	h.mu.RUnlock()
	return out
}

// prune removes cached delivery history for a deleted webhook target.
func (h *deliveryHistory) prune(webhookName string) {
	if h == nil || webhookName == "" {
		return
	}
	h.mu.Lock()
	delete(h.byName, webhookName)
	h.mu.Unlock()
}
