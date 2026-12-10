package cas

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

const (
	defaultMultipartTTL = 7 * 24 * time.Hour
	blobFileMode        = os.FileMode(0o400)
	maxListLimit        = 1000
	segmentInsertBatch  = 1000
)

// Config configures a CAS storage backend.
type Config struct {
	Dirs         layout.Dirs
	Gate         *sqlitex.WriterGate
	Quota        *quota.Manager
	KeyRing      *sse.KeyRing
	Logger       *slog.Logger
	DevMode      bool
	MultipartTTL time.Duration
	// MinMultipartPartSize overrides storage.MinMultipartPartSize when > 0 (test-only; never expose via CLI flags or env vars).
	MinMultipartPartSize int64
}

// Backend implements storage.CoreBackend and optional capability interfaces
// (BlobStore, VersionedBackend, LockableBackend, EncryptedBackend, MultipartReaper,
// PurgeableBackend, WriterGateProvider) for content-addressable `cas` buckets.
type Backend struct {
	dirs                 layout.Dirs
	gate                 *sqlitex.WriterGate
	quota                *quota.Manager
	keyRing              *sse.KeyRing
	logger               *slog.Logger
	devMode              bool
	multipartTTL         time.Duration
	minMultipartPartSize int64
	digestLock           digestLocker
	staging              *StagingRegistry
	pins                 *blobPinRegistry
}

// CasBackend aliases Backend for callers referencing the component name directly.
type CasBackend = Backend

var (
	_ storage.CoreBackend        = (*Backend)(nil)
	_ storage.BlobStore          = (*Backend)(nil)
	_ storage.VersionedBackend   = (*Backend)(nil)
	_ storage.LockableBackend    = (*Backend)(nil)
	_ storage.EncryptedBackend   = (*Backend)(nil)
	_ storage.MultipartReaper    = (*Backend)(nil)
	_ storage.PurgeableBackend   = (*Backend)(nil)
	_ storage.WriterGateProvider = (*Backend)(nil)
)

// New constructs a CasBackend and ensures CAS blob and staging directories exist.
func New(cfg Config) (*Backend, error) {
	if strings.TrimSpace(cfg.Dirs.CASDir) == "" {
		return nil, errors.New("cas backend requires non-empty Dirs.CASDir")
	}
	gate := cfg.Gate
	if gate == nil {
		gate = sqlitex.NewWriterGate()
	}
	qm := cfg.Quota
	if qm == nil {
		qm = quota.NewManager(quota.Config{
			DBDir:      cfg.Dirs.DBDir,
			CASDir:     cfg.Dirs.CASDir,
			BucketsDir: cfg.Dirs.BucketsDir,
		})
	}
	ttl := cfg.MultipartTTL
	if ttl <= 0 {
		ttl = defaultMultipartTTL
	}
	minPartSize := cfg.MinMultipartPartSize
	if minPartSize <= 0 {
		minPartSize = storage.MinMultipartPartSize
	}

	for _, dir := range []string{cfg.Dirs.CASDir, cfg.Dirs.CASBlobsDir(), cfg.Dirs.CASStagingDir()} {
		if err := os.MkdirAll(dir, layout.DirMode); err != nil {
			return nil, fmt.Errorf("create cas dir %s: %w", dir, err)
		}
	}

	keyRing := cfg.KeyRing
	if keyRing == nil {
		if cfg.DevMode {
			var krErr error
			keyRing, krErr = sse.NewEphemeralKeyRing()
			if krErr != nil {
				return nil, fmt.Errorf("init ephemeral sse keyring: %w", krErr)
			}
		} else {
			keyRing, _ = sse.NewKeyRing(false, "")
		}
	}

	return &Backend{
		dirs:                 cfg.Dirs,
		gate:                 gate,
		quota:                qm,
		keyRing:              keyRing,
		logger:               cfg.Logger,
		devMode:              cfg.DevMode,
		multipartTTL:         ttl,
		minMultipartPartSize: minPartSize,
		staging:              NewStagingRegistry(time.Now().UTC()),
		pins:                 newBlobPinRegistry(),
	}, nil
}

// Kind returns storage.StorageCAS.
func (b *Backend) Kind() storage.StorageType {
	return storage.StorageCAS
}

// SupportsVersioning reports that `cas` buckets support S3 object versioning.
func (b *Backend) SupportsVersioning() bool {
	return true
}

// CanEncrypt reports whether the CAS backend has an active SSE master key ring.
func (b *Backend) CanEncrypt() bool {
	return b.keyRing.CanEncrypt()
}

// WriterGate exposes the serialized SQLite WriterGate to storage.Store.
func (b *Backend) WriterGate() *sqlitex.WriterGate {
	if b == nil {
		return nil
	}
	return b.gate
}

// TrackStaging registers an active staging temp path so orphan sweepers skip it.
func (b *Backend) TrackStaging(path string) func() {
	return b.staging.Track(path)
}

// BootWatermark returns the server boot watermark recorded when the backend started.
func (b *Backend) BootWatermark() time.Time {
	return b.staging.BootWatermark()
}

// IsStagingActive reports whether path is currently registered in the active staging registry.
func (b *Backend) IsStagingActive(path string) bool {
	return b.staging.IsActive(path)
}

func (b *Backend) quotaSnapshotFn(bucketID int64) func(context.Context) (quota.Snapshot, error) {
	return func(ctx context.Context) (quota.Snapshot, error) {
		bucket, err := selectCASBucketByID(ctx, bucketID)
		if err != nil {
			return quota.Snapshot{}, err
		}
		globalDisk, err := db.SelectOne[int64](ctx, `
			SELECT
				COALESCE((SELECT SUM(stored_size) FROM blobs), 0) +
				COALESCE((SELECT SUM(o.size) FROM objects o JOIN buckets b ON b.id = o.bucket_id WHERE b.storage_type = 'filetree'), 0) +
				COALESCE((SELECT SUM(u.staged_bytes) FROM multipart_uploads u JOIN buckets b ON b.id = u.bucket_id WHERE b.storage_type = 'filetree'), 0)
		`)
		if err != nil {
			return quota.Snapshot{}, err
		}
		return quota.Snapshot{
			BucketMaxBytes:   bucket.MaxBytes,
			BucketMaxObjects: bucket.MaxObjects,
			CommittedBytes:   bucket.LogicalBytes,
			CommittedObjects: bucket.ObjectCount,
			GlobalDiskUsed:   globalDisk,
		}, nil
	}
}

func validateCASKey(key string) error {
	if key == "" || !utf8.ValidString(key) {
		return storage.ErrInvalidKey
	}
	return nil
}

func resolveListLimit(raw *int) (int, error) {
	if raw == nil {
		return maxListLimit, nil
	}
	if *raw < 0 {
		return 0, fmt.Errorf("%w: list limit must be non-negative", storage.ErrInvalidArgument)
	}
	if *raw > maxListLimit {
		return maxListLimit, nil
	}
	return *raw, nil
}
