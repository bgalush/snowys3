package services

import (
	"context"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"github.com/bgalush/snowys3/internal/build"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/memory"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

const defaultMultipartTTL = 7 * 24 * time.Hour

type Options struct {
	Dirs                    layout.Dirs
	HasPersistentSecretKey  bool
	Dev                     bool
	WriterGate              *sqlitex.WriterGate
	Quota                   *quota.Manager
	CAS                     *cas.Backend
	Filetree                *filetree.FiletreeBackend
	Memory                  *memory.Backend
	Store                   *storage.Store
	DefaultBucketType       storage.StorageType
	AllowMemberBucketCreate bool
	MemoryMaxBytes          int64
	DiskMaxBytes            int64
	DiskMinFreeBytes        int64
	DefaultBucketMaxBytes   int64
	DefaultBucketMaxObjects int64
	MultipartTTL            time.Duration
	MetricsPublic           bool
}

type Services struct {
	DataDir                 string
	Dirs                    layout.Dirs
	Version                 string
	HasPersistentSecretKey  bool
	Dev                     bool
	WriterGate              *sqlitex.WriterGate
	Quota                   *quota.Manager
	CAS                     *cas.Backend
	Filetree                *filetree.FiletreeBackend
	Memory                  *memory.Backend
	Store                   *storage.Store
	DefaultBucketType       storage.StorageType
	AllowMemberBucketCreate bool
	DefaultBucketMaxBytes   int64
	DefaultBucketMaxObjects int64
	MultipartTTL            time.Duration
	MetricsPublic           bool
}

func New(env *config.Env, app *laravel.App) Services {
	return NewWithOptions(Options{})(env, app)
}

func NewWithOptions(opts Options) func(*config.Env, *laravel.App) Services {
	return func(_ *config.Env, app *laravel.App) Services {
		dirs := opts.Dirs
		if dirs.DataDir == "" {
			if resolved, err := layout.Resolve(layout.Options{DataDir: app.Config().App.BasePath}); err == nil {
				dirs = resolved
			} else {
				dirs.DataDir = app.Config().App.BasePath
			}
		}

		gate := opts.WriterGate
		if gate == nil {
			gate = sqlitex.NewWriterGate()
		}

		ttl := opts.MultipartTTL
		if ttl <= 0 {
			ttl = defaultMultipartTTL
		}

		defaultBucketType := opts.DefaultBucketType
		if !defaultBucketType.Valid() {
			if opts.Dev {
				defaultBucketType = storage.StorageMemory
			} else {
				defaultBucketType = storage.StorageCAS
			}
		}

		qm := opts.Quota
		if qm == nil {
			qm = quota.NewManager(quota.Config{
				MemoryMaxBytes:   opts.MemoryMaxBytes,
				DiskMaxBytes:     opts.DiskMaxBytes,
				DiskMinFreeBytes: opts.DiskMinFreeBytes,
				DBDir:            dirs.DBDir,
				CASDir:           dirs.CASDir,
				BucketsDir:       dirs.BucketsDir,
			})
		}

		casB := opts.CAS
		if casB == nil && dirs.CASDir != "" {
			if b, err := cas.New(cas.Config{
				Dirs:         dirs,
				Gate:         gate,
				Quota:        qm,
				DevMode:      opts.Dev,
				MultipartTTL: ttl,
			}); err == nil {
				casB = b
			}
		}

		ftB := opts.Filetree
		if ftB == nil && dirs.BucketsDir != "" {
			if b, err := filetree.New(filetree.Config{
				Dirs:         dirs,
				Gate:         gate,
				Quota:        qm,
				DevMode:      opts.Dev,
				MultipartTTL: ttl,
			}); err == nil {
				ftB = b
			}
		}

		memB := opts.Memory
		if memB == nil {
			memB = memory.NewWithTTL(gate, qm, ttl)
		}

		store := opts.Store
		if store == nil {
			store = storage.NewStore(casB, ftB, memB)
		}

		return Services{
			DataDir:                 dirs.DataDir,
			Dirs:                    dirs,
			Version:                 build.Version,
			HasPersistentSecretKey:  opts.HasPersistentSecretKey,
			Dev:                     opts.Dev,
			WriterGate:              gate,
			Quota:                   qm,
			CAS:                     casB,
			Filetree:                ftB,
			Memory:                  memB,
			Store:                   store,
			DefaultBucketType:       defaultBucketType,
			AllowMemberBucketCreate: opts.AllowMemberBucketCreate,
			DefaultBucketMaxBytes:   opts.DefaultBucketMaxBytes,
			DefaultBucketMaxObjects: opts.DefaultBucketMaxObjects,
			MultipartTTL:            ttl,
			MetricsPublic:           opts.MetricsPublic,
		}
	}
}

func From(ctx context.Context) *Services {
	return laravel.ServicesOf[*Services](ctx)
}
