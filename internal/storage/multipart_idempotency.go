package storage

import (
	"context"
	"maps"
	"slices"
	"sync"
	"time"
)

const (
	completedMultipartCacheMaxEntries = 4096
	completedMultipartCacheTTL        = 15 * time.Minute
)

type completedMultipartKey struct {
	bucketID int64
	key      string
	uploadID string
}

type uploadGate struct {
	sem  chan struct{}
	refs int
}

type completedMultipartEntry struct {
	key                  completedMultipartKey
	bucketName           string
	parts                []CompletePart
	expectedChecksumAlg  ChecksumAlgorithm
	expectedChecksum     string
	expectedChecksumType ChecksumType
	destPreconditions    Preconditions
	obj                  Object
	expiresAt            time.Time
}

// completedMultipartCache retains a bounded, TTL-expiring record of recently completed
// multipart uploads and serializes concurrent duplicate completions for the same
// (bucketID, key, uploadID) so identical retries return the original result idempotently
// across cas, filetree, and memory without re-mutating state.
type completedMultipartCache struct {
	mu      sync.Mutex
	entries map[completedMultipartKey]*completedMultipartEntry
	order   []completedMultipartKey
	gates   map[completedMultipartKey]*uploadGate
	maxSize int
	ttl     time.Duration
}

func newCompletedMultipartCache() *completedMultipartCache {
	return &completedMultipartCache{
		entries: make(map[completedMultipartKey]*completedMultipartEntry),
		gates:   make(map[completedMultipartKey]*uploadGate),
		maxSize: completedMultipartCacheMaxEntries,
		ttl:     completedMultipartCacheTTL,
	}
}

// acquire serializes concurrent CompleteMultipartUpload calls for the same
// (bucketID, key, uploadID) while respecting context cancellation.
func (c *completedMultipartCache) acquire(ctx context.Context, k completedMultipartKey) (func(), error) {
	if c == nil || k.bucketID <= 0 || k.key == "" || k.uploadID == "" {
		return func() {}, nil
	}

	c.mu.Lock()
	g := c.gates[k]
	if g == nil {
		g = &uploadGate{sem: make(chan struct{}, 1)}
		c.gates[k] = g
	}
	g.refs++
	c.mu.Unlock()

	releaseRef := func() {
		c.mu.Lock()
		g.refs--
		if g.refs == 0 {
			delete(c.gates, k)
		}
		c.mu.Unlock()
	}

	select {
	case g.sem <- struct{}{}:
		return func() {
			<-g.sem
			releaseRef()
		}, nil
	case <-ctx.Done():
		releaseRef()
		return nil, ctx.Err()
	}
}

func (c *completedMultipartCache) record(now time.Time, bucketName string, in CompleteMultipartUploadInput, obj Object) {
	if c == nil || obj.BucketID <= 0 || in.Key == "" || in.UploadID == "" {
		return
	}
	now = now.UTC()
	k := completedMultipartKey{
		bucketID: obj.BucketID,
		key:      in.Key,
		uploadID: in.UploadID,
	}
	entry := &completedMultipartEntry{
		key:                  k,
		bucketName:           bucketName,
		parts:                normalizeCompleteParts(in.Parts),
		expectedChecksumAlg:  in.ExpectedChecksumAlgorithm,
		expectedChecksum:     in.ExpectedChecksum,
		expectedChecksumType: in.ExpectedChecksumType,
		destPreconditions:    clonePreconditions(in.DestinationPreconditions),
		obj:                  cloneStorageObject(obj),
		expiresAt:            now.Add(c.ttl),
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.evictExpiredLocked(now)
	if _, exists := c.entries[k]; exists {
		c.entries[k] = entry
		return
	}
	for len(c.entries) >= c.maxSize && len(c.order) > 0 {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.entries, oldest)
	}
	c.entries[k] = entry
	c.order = append(c.order, k)
}

// lookup checks whether in is an exact idempotent retry of a recently completed multipart
// upload. It returns (obj, nil, true) on exact match, (Object{}, err, true) when SSE-C
// validation fails against the recorded encrypted object, and (Object{}, nil, false) on
// miss, expiry, or mismatched completion parameters.
func (c *completedMultipartCache) lookup(now time.Time, bucketID int64, in CompleteMultipartUploadInput) (Object, error, bool) {
	if c == nil || bucketID <= 0 || in.Key == "" || in.UploadID == "" {
		return Object{}, nil, false
	}
	now = now.UTC()
	k := completedMultipartKey{
		bucketID: bucketID,
		key:      in.Key,
		uploadID: in.UploadID,
	}

	c.mu.Lock()
	entry, ok := c.entries[k]
	if !ok {
		c.mu.Unlock()
		return Object{}, nil, false
	}
	if now.After(entry.expiresAt) {
		delete(c.entries, k)
		c.compactOrderLocked()
		c.mu.Unlock()
		return Object{}, nil, false
	}
	// Copy entry fields needed for validation while holding mutex to avoid races.
	recordedObj := cloneStorageObject(entry.obj)
	recordedParts := slices.Clone(entry.parts)
	recordedAlg := entry.expectedChecksumAlg
	recordedCS := entry.expectedChecksum
	recordedType := entry.expectedChecksumType
	recordedPreconds := clonePreconditions(entry.destPreconditions)
	c.mu.Unlock()

	if !completePartsEqual(recordedParts, in.Parts) {
		return Object{}, nil, false
	}
	if in.ExpectedChecksumAlgorithm != recordedAlg ||
		in.ExpectedChecksum != recordedCS ||
		in.ExpectedChecksumType != recordedType {
		return Object{}, nil, false
	}
	if !preconditionsEqual(recordedPreconds, in.DestinationPreconditions) {
		return Object{}, nil, false
	}
	if err := ValidateCompleteMultipartSSECustomer(
		recordedObj.SSECustomerAlgorithm,
		recordedObj.SSECustomerKeyMD5,
		in.SSECustomerAlgorithm,
		in.SSECustomerKey,
		in.SSECustomerKeyMD5,
	); err != nil {
		return Object{}, err, true
	}
	return recordedObj, nil, true
}

func (c *completedMultipartCache) invalidateBucket(bucketName string) {
	if c == nil || bucketName == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	removed := false
	for k, e := range c.entries {
		if e.bucketName == bucketName {
			delete(c.entries, k)
			removed = true
		}
	}
	if removed {
		c.compactOrderLocked()
	}
}

func (c *completedMultipartCache) invalidateKey(bucketName, key, versionID string) {
	if c == nil || bucketName == "" || key == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	removed := false
	for k, e := range c.entries {
		if e.bucketName != bucketName || e.key.key != key {
			continue
		}
		if versionID == "" || e.obj.VersionID == versionID {
			delete(c.entries, k)
			removed = true
		}
	}
	if removed {
		c.compactOrderLocked()
	}
}

func (c *completedMultipartCache) evictExpiredLocked(now time.Time) {
	removed := false
	for k, e := range c.entries {
		if now.After(e.expiresAt) {
			delete(c.entries, k)
			removed = true
		}
	}
	if removed {
		c.compactOrderLocked()
	}
}

func (c *completedMultipartCache) compactOrderLocked() {
	if len(c.order) == 0 {
		return
	}
	kept := c.order[:0]
	for _, k := range c.order {
		if _, ok := c.entries[k]; ok {
			kept = append(kept, k)
		}
	}
	c.order = kept
}

func normalizeCompleteParts(parts []CompletePart) []CompletePart {
	out := make([]CompletePart, len(parts))
	for i, p := range parts {
		out[i] = CompletePart{
			PartNumber:        p.PartNumber,
			ETag:              NormalizeETag(p.ETag),
			ChecksumAlgorithm: p.ChecksumAlgorithm,
			ChecksumValue:     p.ChecksumValue,
		}
	}
	return out
}

func completePartsEqual(recorded, submitted []CompletePart) bool {
	if len(recorded) != len(submitted) {
		return false
	}
	for i := range recorded {
		if recorded[i].PartNumber != submitted[i].PartNumber ||
			recorded[i].ETag != NormalizeETag(submitted[i].ETag) ||
			recorded[i].ChecksumAlgorithm != submitted[i].ChecksumAlgorithm ||
			recorded[i].ChecksumValue != submitted[i].ChecksumValue {
			return false
		}
	}
	return true
}

func clonePreconditions(p Preconditions) Preconditions {
	out := Preconditions{
		IfMatch:     p.IfMatch,
		IfNoneMatch: p.IfNoneMatch,
	}
	if p.IfModifiedSince != nil {
		t := *p.IfModifiedSince
		out.IfModifiedSince = &t
	}
	if p.IfUnmodifiedSince != nil {
		t := *p.IfUnmodifiedSince
		out.IfUnmodifiedSince = &t
	}
	return out
}

func preconditionsEqual(a, b Preconditions) bool {
	if a.IfMatch != b.IfMatch || a.IfNoneMatch != b.IfNoneMatch {
		return false
	}
	return timePtrEqual(a.IfModifiedSince, b.IfModifiedSince) &&
		timePtrEqual(a.IfUnmodifiedSince, b.IfUnmodifiedSince)
}

func timePtrEqual(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

func cloneStorageObject(obj Object) Object {
	out := obj
	if obj.SHA256 != nil {
		s := *obj.SHA256
		out.SHA256 = &s
	}
	if obj.UserMetadata != nil {
		out.UserMetadata = maps.Clone(obj.UserMetadata)
	}
	if obj.FileMtimeNs != nil {
		v := *obj.FileMtimeNs
		out.FileMtimeNs = &v
	}
	if obj.CorruptedAt != nil {
		t := *obj.CorruptedAt
		out.CorruptedAt = &t
	}
	if obj.LastVerifiedAt != nil {
		t := *obj.LastVerifiedAt
		out.LastVerifiedAt = &t
	}
	if obj.PartRange != nil {
		r := *obj.PartRange
		out.PartRange = &r
	}
	if obj.Retention != nil {
		ret := *obj.Retention
		out.Retention = &ret
	}
	return out
}
