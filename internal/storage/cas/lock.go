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

// blobPinRegistry tracks SHA-256 digests currently pinned by active readers so
// eagerUnlinkSingleBlob defers removing a blob row and file until the last active
// reader closes. Lock ordering: digestLock -> WriterGate -> blobPinRegistry.mu.
type blobPinRegistry struct {
	mu        sync.Mutex
	counts    map[string]int
	unlinking map[string]bool
	deferred  map[string]blobRef
}

func newBlobPinRegistry() *blobPinRegistry {
	return &blobPinRegistry{
		counts:    make(map[string]int),
		unlinking: make(map[string]bool),
		deferred:  make(map[string]blobRef),
	}
}

// Pin increments the active reader count for every unique digest in shas. If any
// digest is currently being unlinked, Pin leaves counts unchanged and returns ok=false.
func (p *blobPinRegistry) Pin(shas []string) ([]string, bool) {
	if len(shas) == 0 {
		return nil, true
	}
	unique := make([]string, 0, len(shas))
	seen := make(map[string]struct{}, len(shas))
	for _, sha := range shas {
		if sha == "" {
			continue
		}
		if _, dup := seen[sha]; dup {
			continue
		}
		seen[sha] = struct{}{}
		unique = append(unique, sha)
	}
	if len(unique) == 0 {
		return nil, true
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	for _, sha := range unique {
		if p.unlinking[sha] {
			return nil, false
		}
	}
	for _, sha := range unique {
		p.counts[sha]++
	}
	return unique, true
}

// Unpin decrements the active reader count for each unique digest and returns any
// deferred blobRefs whose pin count just reached zero.
func (p *blobPinRegistry) Unpin(unique []string) []blobRef {
	if len(unique) == 0 {
		return nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	var toUnlink []blobRef
	for _, sha := range unique {
		p.counts[sha]--
		if p.counts[sha] <= 0 {
			delete(p.counts, sha)
			if ref, ok := p.deferred[sha]; ok {
				delete(p.deferred, sha)
				toUnlink = append(toUnlink, ref)
			}
		}
	}
	return toUnlink
}

// TryBeginUnlink checks whether ref can be unlinked now. If active readers hold pins on
// ref.SHA256, it records ref for deferred unlink on final Unpin and returns false. Otherwise
// it marks ref.SHA256 as unlinking (caller MUST call FinishUnlink) and returns true.
func (p *blobPinRegistry) TryBeginUnlink(ref blobRef) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.counts[ref.SHA256] > 0 {
		p.deferred[ref.SHA256] = ref
		return false
	}
	delete(p.deferred, ref.SHA256)
	p.unlinking[ref.SHA256] = true
	return true
}

// FinishUnlink clears the in-progress unlink marker for sha.
func (p *blobPinRegistry) FinishUnlink(sha string) {
	p.mu.Lock()
	delete(p.unlinking, sha)
	p.mu.Unlock()
}
