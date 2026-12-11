package quota

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

// Config configures global and split-volume quota enforcement for Manager.
type Config struct {
	MemoryMaxBytes   int64
	DiskMaxBytes     int64
	DiskMinFreeBytes int64
	DBDir            string
	CASDir           string
	BucketsDir       string
	VectorsDir       string
	FreeSpaceFunc    func(dir string) (int64, error) // defaults to layout.FreeSpace
	Logger           *slog.Logger
}

// ReserveRequest describes an upload/copy reservation before payload streaming.
type ReserveRequest struct {
	BucketID              int64
	StorageType           storage.StorageType
	ContentLength         int64 // >= 0 if known, < 0 if unknown/chunked (logical plaintext bytes)
	PhysicalContentLength int64 // optional physical byte override for known-length encrypted writes (<= 0 defaults to ContentLength)
	ExistingBytes         int64 // logical size of existing object/part being replaced (>= 0)
	IsNewObject           bool  // true for new key PutObject/CopyObject, false for overwrite / UploadPart
}

// Snapshot supplies current committed usage read atomically under Manager.mu.
type Snapshot struct {
	BucketMaxBytes   int64
	BucketMaxObjects int64
	CommittedBytes   int64
	CommittedObjects int64
	GlobalDiskUsed   int64
	GlobalMemUsed    int64
}

// Manager coordinates atomic in-flight byte and object reservations across storage volumes.
type Manager struct {
	cfg Config

	mu                    sync.Mutex
	commitSeq             uint64
	inFlightCASBytes      int64
	inFlightBucketsBytes  int64
	inFlightMemBytes      int64
	vectorMemBytes        int64
	inFlightBucketBytes   map[int64]int64
	inFlightBucketObjects map[int64]int64
}

// NewManager creates a quota Manager. FreeSpaceFunc defaults to layout.FreeSpace if nil.
func NewManager(cfg Config) *Manager {
	if cfg.FreeSpaceFunc == nil {
		cfg.FreeSpaceFunc = layout.FreeSpace
	}
	return &Manager{
		cfg:                   cfg,
		inFlightBucketBytes:   make(map[int64]int64),
		inFlightBucketObjects: make(map[int64]int64),
	}
}

func (m *Manager) logWarn(ctx context.Context, msg string, args ...any) {
	if m != nil && m.cfg.Logger != nil {
		m.cfg.Logger.WarnContext(ctx, msg, args...)
	}
}

func (m *Manager) inFlightDiskBytesLocked() int64 {
	return m.inFlightCASBytes + m.inFlightBucketsBytes
}

func (m *Manager) exceedsMemoryCapLocked(objMemUsed, additionalBytes int64) bool {
	if m.cfg.MemoryMaxBytes <= 0 {
		return false
	}
	rem := m.cfg.MemoryMaxBytes
	for _, used := range []int64{max(objMemUsed, 0), m.vectorMemBytes, m.inFlightMemBytes} {
		if used > rem {
			return true
		}
		rem -= used
	}
	return additionalBytes > rem
}

// CheckVectorsDiskFloor verifies that the filesystem backing VectorsDir has enough
// free space above DiskMinFreeBytes for an additionalBytes write. When VectorsDir
// does not yet exist on disk (lazy layout), it walks up to the nearest existing
// ancestor directory before checking free space.
func (m *Manager) CheckVectorsDiskFloor(additionalBytes int64) error {
	if m == nil || m.cfg.DiskMinFreeBytes <= 0 {
		return nil
	}
	vectorsDir := strings.TrimSpace(m.cfg.VectorsDir)
	if vectorsDir == "" {
		return nil
	}

	targetDir := resolveFreeSpaceDir(vectorsDir)
	freeTarget, err := m.cfg.FreeSpaceFunc(targetDir)
	if err != nil {
		return fmt.Errorf("check vectors volume free space: %w", err)
	}
	if freeTarget <= m.cfg.DiskMinFreeBytes ||
		(additionalBytes > 0 && additionalBytes > freeTarget-m.cfg.DiskMinFreeBytes) {
		m.logWarn(context.Background(), "vector write rejected: disk free-space floor reached",
			"vectors_dir", targetDir,
			"requested_bytes", max(additionalBytes, 0),
			"free_bytes", freeTarget,
			"min_free_bytes", m.cfg.DiskMinFreeBytes,
		)
		return storage.ErrInsufficientStorage
	}
	return nil
}

func resolveFreeSpaceDir(dir string) string {
	cur := filepath.Clean(dir)
	for {
		info, err := os.Stat(cur)
		if err == nil && info.IsDir() {
			return cur
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return cur
		}
		cur = parent
	}
}

// ReserveVectorMemory checks and commits deltaBytes of ephemeral vector memory against
// the shared MemoryMaxBytes pool alongside committed S3 memory objects and in-flight
// memory reservations. Returns storage.ErrQuotaExceeded without mutating state if exceeded.
func (m *Manager) ReserveVectorMemory(deltaBytes int64, currentObjMemBytes func() int64) error {
	if m == nil || deltaBytes <= 0 {
		return nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.cfg.MemoryMaxBytes > 0 {
		var objMem int64
		if currentObjMemBytes != nil {
			objMem = currentObjMemBytes()
		}
		if m.exceedsMemoryCapLocked(objMem, deltaBytes) {
			m.logWarn(context.Background(), "vector write rejected: global memory quota exceeded",
				"requested_bytes", deltaBytes,
				"limit_bytes", m.cfg.MemoryMaxBytes,
			)
			return storage.ErrQuotaExceeded
		}
	}

	m.vectorMemBytes += deltaBytes
	return nil
}

// ReleaseVectorMemory subtracts bytes from tracked ephemeral vector memory, clamped at zero.
func (m *Manager) ReleaseVectorMemory(bytes int64) {
	if m == nil || bytes <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vectorMemBytes -= bytes
	if m.vectorMemBytes < 0 {
		m.vectorMemBytes = 0
	}
}

// VectorMemoryBytes returns currently tracked committed ephemeral vector memory in bytes.
func (m *Manager) VectorMemoryBytes() int64 {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.vectorMemBytes
}

// InFlightBytes returns current in-flight reserved bytes for cas, filetree buckets, and memory.
func (m *Manager) InFlightBytes() (cas, buckets, mem int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inFlightCASBytes, m.inFlightBucketsBytes, m.inFlightMemBytes
}

// InFlightBucketBytes returns current in-flight reserved bytes for bucketID.
func (m *Manager) InFlightBucketBytes(bucketID int64) int64 {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inFlightBucketBytes[bucketID]
}

// Reservation represents an active quota reservation that must be committed or released.
type Reservation struct {
	ctx                 context.Context
	manager             *Manager
	bucketID            int64
	storageType         storage.StorageType
	knownLength         bool
	declaredLength      int64
	existingBytes       int64
	reservedBytes       int64
	bucketReservedBytes int64
	reservedObjects     int64
	consumedBytes       int64
	snapshot            Snapshot
	snapFn              func(context.Context) (Snapshot, error)
	lastSnapSeq         uint64
	released            bool
}

// Reserve atomically reads committed usage via snapFn under Manager.mu, enforces disk free-space
// floors, global caps, and per-bucket byte/object quotas, and records an in-flight reservation.
func (m *Manager) Reserve(ctx context.Context, req ReserveRequest, snapFn func(context.Context) (Snapshot, error)) (*Reservation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !req.StorageType.Valid() {
		return nil, fmt.Errorf("%w: %q", storage.ErrInvalidStorageType, req.StorageType)
	}
	if snapFn == nil {
		return nil, errors.New("quota reserve requires non-nil snapshot function")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	snap, err := snapFn(ctx)
	if err != nil {
		return nil, err
	}

	knownLogical := max(req.ContentLength, 0)
	knownPhysical := knownLogical
	if req.ContentLength >= 0 && req.PhysicalContentLength > knownPhysical {
		knownPhysical = req.PhysicalContentLength
	}
	existingBytes := max(req.ExistingBytes, 0)
	netBucketBytes := max(knownLogical-existingBytes, 0)

	// 1. Disk Free-Space Floor (persistent kinds cas & filetree when DiskMinFreeBytes > 0).
	if m.cfg.DiskMinFreeBytes > 0 && req.StorageType != storage.StorageMemory {
		if err := m.checkDiskFloorLocked(req.StorageType, knownPhysical); err != nil {
			if errors.Is(err, storage.ErrInsufficientStorage) {
				m.logWarn(ctx, "storage write rejected: disk free-space floor reached",
					"bucket_id", req.BucketID,
					"storage_type", string(req.StorageType),
					"requested_bytes", knownPhysical,
					"min_free_bytes", m.cfg.DiskMinFreeBytes,
				)
			}
			return nil, err
		}
	}

	// 2. Global Cap (physical bytes coexist during staging before old payload is released).
	if req.StorageType == storage.StorageMemory {
		if m.exceedsMemoryCapLocked(snap.GlobalMemUsed, knownPhysical) {
			m.logWarn(ctx, "storage write rejected: global memory quota exceeded",
				"bucket_id", req.BucketID,
				"requested_bytes", knownPhysical,
				"limit_bytes", m.cfg.MemoryMaxBytes,
			)
			return nil, storage.ErrQuotaExceeded
		}
	} else {
		if m.cfg.DiskMaxBytes > 0 && knownPhysical > m.cfg.DiskMaxBytes-snap.GlobalDiskUsed-m.inFlightDiskBytesLocked() {
			m.logWarn(ctx, "storage write rejected: global disk quota exceeded",
				"bucket_id", req.BucketID,
				"storage_type", string(req.StorageType),
				"requested_bytes", knownPhysical,
				"limit_bytes", m.cfg.DiskMaxBytes,
			)
			return nil, storage.ErrQuotaExceeded
		}
	}

	// 3. Per-Bucket max_bytes (logical net increase over replaced object/part).
	if snap.BucketMaxBytes > 0 && netBucketBytes > snap.BucketMaxBytes-snap.CommittedBytes-m.inFlightBucketBytes[req.BucketID] {
		m.logWarn(ctx, "storage write rejected: bucket byte quota exceeded",
			"bucket_id", req.BucketID,
			"net_bytes", netBucketBytes,
			"limit_bytes", snap.BucketMaxBytes,
		)
		return nil, storage.ErrQuotaExceeded
	}

	// 4. Per-Bucket max_objects.
	if req.IsNewObject && snap.BucketMaxObjects > 0 {
		if 1 > snap.BucketMaxObjects-snap.CommittedObjects-m.inFlightBucketObjects[req.BucketID] {
			m.logWarn(ctx, "storage write rejected: bucket object quota exceeded",
				"bucket_id", req.BucketID,
				"limit_objects", snap.BucketMaxObjects,
			)
			return nil, storage.ErrQuotaExceeded
		}
	}

	var reservedObjects int64
	if req.IsNewObject {
		reservedObjects = 1
	}

	switch req.StorageType {
	case storage.StorageMemory:
		m.inFlightMemBytes += knownPhysical
	case storage.StorageCAS:
		m.inFlightCASBytes += knownPhysical
	case storage.StorageFiletree:
		m.inFlightBucketsBytes += knownPhysical
	}
	if netBucketBytes > 0 {
		m.inFlightBucketBytes[req.BucketID] += netBucketBytes
	}
	if reservedObjects > 0 {
		m.inFlightBucketObjects[req.BucketID] += reservedObjects
	}

	return &Reservation{
		ctx:                 ctx,
		manager:             m,
		bucketID:            req.BucketID,
		storageType:         req.StorageType,
		knownLength:         req.ContentLength >= 0,
		declaredLength:      req.ContentLength,
		existingBytes:       existingBytes,
		reservedBytes:       knownPhysical,
		bucketReservedBytes: netBucketBytes,
		reservedObjects:     reservedObjects,
		snapshot:            snap,
		snapFn:              snapFn,
		lastSnapSeq:         m.commitSeq,
	}, nil
}

func (m *Manager) checkDiskFloorLocked(kind storage.StorageType, additionalBytes int64) error {
	if m.cfg.DBDir != "" {
		freeDB, err := m.cfg.FreeSpaceFunc(m.cfg.DBDir)
		if err != nil {
			return fmt.Errorf("check db free space: %w", err)
		}
		if freeDB <= m.cfg.DiskMinFreeBytes {
			return storage.ErrInsufficientStorage
		}
	}

	var targetDir string
	var inFlightVol int64
	switch kind {
	case storage.StorageCAS:
		targetDir = m.cfg.CASDir
		inFlightVol = m.inFlightCASBytes
	case storage.StorageFiletree:
		targetDir = m.cfg.BucketsDir
		inFlightVol = m.inFlightBucketsBytes
	case storage.StorageMemory:
		return nil
	}
	if targetDir == "" {
		return nil
	}

	freeTarget, err := m.cfg.FreeSpaceFunc(targetDir)
	if err != nil {
		return fmt.Errorf("check target volume free space: %w", err)
	}
	if freeTarget-inFlightVol <= m.cfg.DiskMinFreeBytes {
		return storage.ErrInsufficientStorage
	}
	if additionalBytes > 0 && additionalBytes > freeTarget-inFlightVol-m.cfg.DiskMinFreeBytes {
		return storage.ErrInsufficientStorage
	}
	return nil
}

// WriteGateCommitWithInFlight holds Manager.mu across gate.Write, passes the in-flight bytes
// currently reserved for bucketID by other concurrent operations (excluding res), increments
// commitSeq, and atomically releases res on commit.
func (m *Manager) WriteGateCommitWithInFlight(
	ctx context.Context,
	gate *sqlitex.WriterGate,
	res *Reservation,
	bucketID int64,
	fn func(ctx context.Context, otherInFlightBucketBytes int64) error,
) error {
	if m == nil {
		return gate.Write(ctx, func(txCtx context.Context) error {
			return fn(txCtx, 0)
		})
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	otherInFlight := m.inFlightBucketBytes[bucketID]
	if res != nil && !res.released && res.bucketID == bucketID {
		otherInFlight -= res.bucketReservedBytes
		if otherInFlight < 0 {
			otherInFlight = 0
		}
	}

	if err := gate.Write(ctx, func(txCtx context.Context) error {
		return fn(txCtx, otherInFlight)
	}); err != nil {
		return err
	}
	m.commitSeq++
	if res != nil {
		res.releaseLocked()
	}
	return nil
}

// WriteGateCommit holds Manager.mu across gate.Write and atomically releases res on commit,
// eliminating TOCTOU windows between SQLite committed counters and in-flight reservations.
func (m *Manager) WriteGateCommit(ctx context.Context, gate *sqlitex.WriterGate, res *Reservation, fn func(context.Context) error) error {
	var bucketID int64
	if res != nil {
		bucketID = res.bucketID
	}
	return m.WriteGateCommitWithInFlight(ctx, gate, res, bucketID, func(txCtx context.Context, _ int64) error {
		return fn(txCtx)
	})
}

// Commit holds Manager.mu across fn (for in-memory commits) and atomically releases res on commit.
func (m *Manager) Commit(ctx context.Context, res *Reservation, fn func(context.Context) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := fn(ctx); err != nil {
		return err
	}
	m.commitSeq++
	if res != nil {
		res.releaseLocked()
	}
	return nil
}

// BoundedReader wraps r so every read chunk is validated through Consume.
func (r *Reservation) BoundedReader(src io.Reader) io.Reader {
	return &boundedReader{res: r, src: src}
}

type boundedReader struct {
	res *Reservation
	src io.Reader
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n, err := b.src.Read(p)
	if n > 0 {
		if cerr := b.res.Consume(int64(n)); cerr != nil {
			return n, cerr
		}
	}
	return n, err
}

// Consume records n streamed bytes against the reservation, enforcing caps and disk-free-space
// floors on unknown-length streams and guarding against streams exceeding declared ContentLength.
func (r *Reservation) Consume(n int64) error {
	if n == 0 {
		return nil
	}
	if n < 0 {
		return storage.ErrInvalidArgument
	}
	if r == nil || r.manager == nil {
		return errors.New("nil quota reservation")
	}

	m := r.manager
	m.mu.Lock()
	defer m.mu.Unlock()

	if r.released {
		return errors.New("quota reservation already released")
	}

	if r.knownLength {
		if r.consumedBytes+n > r.declaredLength {
			return storage.ErrQuotaExceeded
		}
		r.consumedBytes += n
		return nil
	}

	// Refresh snapshot if another upload committed since our last snapshot read.
	if r.snapFn != nil && r.lastSnapSeq != m.commitSeq {
		snap, err := r.snapFn(r.ctx)
		if err != nil {
			return err
		}
		r.snapshot = snap
		r.lastSnapSeq = m.commitSeq
	}

	if m.cfg.DiskMinFreeBytes > 0 && r.storageType != storage.StorageMemory {
		if err := m.checkDiskFloorLocked(r.storageType, n); err != nil {
			return err
		}
	}

	if r.storageType == storage.StorageMemory {
		if m.exceedsMemoryCapLocked(r.snapshot.GlobalMemUsed, n) {
			return storage.ErrQuotaExceeded
		}
	} else {
		if m.cfg.DiskMaxBytes > 0 && n > m.cfg.DiskMaxBytes-r.snapshot.GlobalDiskUsed-m.inFlightDiskBytesLocked() {
			return storage.ErrQuotaExceeded
		}
	}

	newBucketNeeded := max(r.consumedBytes+n-r.existingBytes, 0)
	bucketDelta := newBucketNeeded - r.bucketReservedBytes
	if bucketDelta > 0 && r.snapshot.BucketMaxBytes > 0 &&
		bucketDelta > r.snapshot.BucketMaxBytes-r.snapshot.CommittedBytes-m.inFlightBucketBytes[r.bucketID] {
		return storage.ErrQuotaExceeded
	}

	switch r.storageType {
	case storage.StorageMemory:
		m.inFlightMemBytes += n
	case storage.StorageCAS:
		m.inFlightCASBytes += n
	case storage.StorageFiletree:
		m.inFlightBucketsBytes += n
	}
	if bucketDelta > 0 {
		m.inFlightBucketBytes[r.bucketID] += bucketDelta
		r.bucketReservedBytes += bucketDelta
	}
	r.reservedBytes += n
	r.consumedBytes += n
	return nil
}

// ConsumePhysical records n additional physical storage bytes (such as encryption
// authentication tags on unknown-length streams) against disk free-space floors and
// global caps without affecting per-bucket logical byte quotas or declaredLength.
func (r *Reservation) ConsumePhysical(n int64) error {
	if n == 0 {
		return nil
	}
	if n < 0 {
		return storage.ErrInvalidArgument
	}
	if r == nil || r.manager == nil {
		return errors.New("nil quota reservation")
	}

	m := r.manager
	m.mu.Lock()
	defer m.mu.Unlock()

	if r.released {
		return errors.New("quota reservation already released")
	}

	if r.snapFn != nil && r.lastSnapSeq != m.commitSeq {
		snap, err := r.snapFn(r.ctx)
		if err != nil {
			return err
		}
		r.snapshot = snap
		r.lastSnapSeq = m.commitSeq
	}

	if m.cfg.DiskMinFreeBytes > 0 && r.storageType != storage.StorageMemory {
		if err := m.checkDiskFloorLocked(r.storageType, n); err != nil {
			return err
		}
	}

	if r.storageType == storage.StorageMemory {
		if m.exceedsMemoryCapLocked(r.snapshot.GlobalMemUsed, n) {
			return storage.ErrQuotaExceeded
		}
	} else {
		if m.cfg.DiskMaxBytes > 0 && n > m.cfg.DiskMaxBytes-r.snapshot.GlobalDiskUsed-m.inFlightDiskBytesLocked() {
			return storage.ErrQuotaExceeded
		}
	}

	switch r.storageType {
	case storage.StorageMemory:
		m.inFlightMemBytes += n
	case storage.StorageCAS:
		m.inFlightCASBytes += n
	case storage.StorageFiletree:
		m.inFlightBucketsBytes += n
	}
	r.reservedBytes += n
	return nil
}

// ReservedBytes returns the total bytes currently reserved by this reservation.
func (r *Reservation) ReservedBytes() int64 {
	if r == nil || r.manager == nil {
		return 0
	}
	r.manager.mu.Lock()
	defer r.manager.mu.Unlock()
	return r.reservedBytes
}

// ConsumedBytes returns the total bytes consumed via Consume/BoundedReader so far.
func (r *Reservation) ConsumedBytes() int64 {
	if r == nil || r.manager == nil {
		return 0
	}
	r.manager.mu.Lock()
	defer r.manager.mu.Unlock()
	return r.consumedBytes
}

// Release releases all in-flight byte and object reservations held by r. It is idempotent.
func (r *Reservation) Release() {
	if r == nil || r.manager == nil {
		return
	}
	r.manager.mu.Lock()
	defer r.manager.mu.Unlock()
	r.releaseLocked()
}

func (r *Reservation) releaseLocked() {
	if r == nil || r.released {
		return
	}
	r.released = true
	m := r.manager

	switch r.storageType {
	case storage.StorageMemory:
		m.inFlightMemBytes -= r.reservedBytes
	case storage.StorageCAS:
		m.inFlightCASBytes -= r.reservedBytes
	case storage.StorageFiletree:
		m.inFlightBucketsBytes -= r.reservedBytes
	}

	if r.bucketReservedBytes != 0 {
		m.inFlightBucketBytes[r.bucketID] -= r.bucketReservedBytes
		if m.inFlightBucketBytes[r.bucketID] <= 0 {
			delete(m.inFlightBucketBytes, r.bucketID)
		}
	}
	if r.reservedObjects != 0 {
		m.inFlightBucketObjects[r.bucketID] -= r.reservedObjects
		if m.inFlightBucketObjects[r.bucketID] <= 0 {
			delete(m.inFlightBucketObjects, r.bucketID)
		}
	}
}
