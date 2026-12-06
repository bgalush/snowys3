package cas

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const digestShardCount = 256

// digestLocker serializes disk and SQLite metadata operations per SHA-256 digest across 256
// striped mutexes. Callers MUST NOT hold more than one digest lock at a time and MUST acquire
// digest locks outside QuotaManager.mu and WriterGate.
type digestLocker struct {
	shards [digestShardCount]sync.Mutex
}

func (l *digestLocker) Lock(sha256Hex string) func() {
	idx := digestShardIndex(sha256Hex)
	l.shards[idx].Lock()
	return sync.OnceFunc(func() {
		l.shards[idx].Unlock()
	})
}

func digestShardIndex(s string) uint8 {
	// FNV-1a 32-bit over the digest string distributes uniformly across 256 shards.
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return uint8((h ^ (h >> 8) ^ (h >> 16) ^ (h >> 24)) & 0xff)
}

// StagingRegistry tracks in-flight CAS staging temp paths alongside the server boot watermark
// so background crash-orphan sweepers never delete active uploads.
type StagingRegistry struct {
	bootWatermark time.Time
	seq           atomic.Uint64
	active        sync.Map
}

// NewStagingRegistry creates a StagingRegistry initialized with bootWatermark.
func NewStagingRegistry(bootWatermark time.Time) *StagingRegistry {
	if bootWatermark.IsZero() {
		bootWatermark = time.Now().UTC()
	}
	return &StagingRegistry{
		bootWatermark: bootWatermark.UTC(),
	}
}

// BootWatermark returns the registry creation timestamp used as the orphan-sweeper watermark.
func (r *StagingRegistry) BootWatermark() time.Time {
	return r.bootWatermark
}

// Track registers path as an active staging file and returns an idempotent untrack callback.
func (r *StagingRegistry) Track(path string) func() {
	clean := filepath.Clean(path)
	token := r.seq.Add(1)
	r.active.Store(clean, token)
	return sync.OnceFunc(func() {
		r.active.CompareAndDelete(clean, token)
	})
}

// IsActive reports whether path is currently registered as an active staging file.
func (r *StagingRegistry) IsActive(path string) bool {
	_, ok := r.active.Load(filepath.Clean(path))
	return ok
}
