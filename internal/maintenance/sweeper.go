package maintenance

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"time"

	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/filetree"
)

// SweeperProvider is optionally implemented by application service containers
// to expose the shared crash-orphan Sweeper without introducing package cycles.
type SweeperProvider interface {
	StorageSweeper() *Sweeper
}

// SweeperConfig configures the background crash-orphan Sweeper across CAS and filetree storage.
type SweeperConfig struct {
	CAS           *cas.Backend
	Filetree      *filetree.FiletreeBackend
	BootWatermark time.Time
	Logger        *slog.Logger
}

// SweepReport summarizes crash-orphan artifacts reclaimed in a single sweep run.
type SweepReport struct {
	RunID                       string
	CASStagingFilesRemoved      int
	CASBlobRowsRemoved          int
	CASBlobFilesRemoved         int
	CASRemovedBlobHashes        []string
	FiletreeStagingFilesRemoved int
	FiletreeStagingDirsRemoved  int
}

// TotalRemoved returns the total count of orphan files, rows, and staging directories reclaimed.
func (r SweepReport) TotalRemoved() int {
	return r.CASStagingFilesRemoved +
		r.CASBlobRowsRemoved +
		r.CASBlobFilesRemoved +
		r.FiletreeStagingFilesRemoved +
		r.FiletreeStagingDirsRemoved
}

// Sweeper reclaims pre-boot staging temp files and unreferenced CAS blobs left
// behind by unclean process terminations without disturbing active uploads or readers.
type Sweeper struct {
	cas           *cas.Backend
	filetree      *filetree.FiletreeBackend
	bootWatermark time.Time
	logger        *slog.Logger
	sem           chan struct{}
}

// NewSweeper constructs a crash-orphan Sweeper using cfg.BootWatermark (defaulting to
// cfg.CAS.BootWatermark() when present, or time.Now().UTC() otherwise).
func NewSweeper(cfg SweeperConfig) *Sweeper {
	watermark := cfg.BootWatermark.UTC()
	if watermark.IsZero() {
		if cfg.CAS != nil {
			watermark = cfg.CAS.BootWatermark().UTC()
		} else {
			watermark = time.Now().UTC()
		}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Sweeper{
		cas:           cfg.CAS,
		filetree:      cfg.Filetree,
		bootWatermark: watermark,
		logger:        logger,
		sem:           make(chan struct{}, 1),
	}
}

// BootWatermark returns the UTC pre-boot cutoff timestamp used by this sweeper.
func (s *Sweeper) BootWatermark() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.bootWatermark
}

// Run executes a single serialized crash-orphan sweep across CAS and filetree storage.
func (s *Sweeper) Run(ctx context.Context) (SweepReport, error) {
	var report SweepReport
	if s == nil {
		return report, nil
	}

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return report, ctx.Err()
	}

	start := time.Now()
	report.RunID = newMaintenanceRunID("sweep")

	var errs []error
	if s.cas != nil {
		casRes, err := s.cas.SweepOrphansBefore(ctx, s.bootWatermark)
		report.CASStagingFilesRemoved = casRes.StagingFilesRemoved
		report.CASBlobRowsRemoved = casRes.BlobRowsRemoved
		report.CASBlobFilesRemoved = casRes.BlobFilesRemoved
		report.CASRemovedBlobHashes = casRes.RemovedBlobHashes
		if err != nil {
			if ctx.Err() != nil {
				return report, err
			}
			errs = append(errs, err)
		}
	}

	if s.filetree != nil {
		ftRes, err := s.filetree.SweepStagingOrphans(ctx, s.bootWatermark)
		report.FiletreeStagingFilesRemoved = ftRes.FilesRemoved
		report.FiletreeStagingDirsRemoved = ftRes.DirsRemoved
		if err != nil {
			if ctx.Err() != nil {
				return report, err
			}
			errs = append(errs, err)
		}
	}

	joinedErr := errors.Join(errs...)
	durationMS := time.Since(start).Milliseconds()
	if joinedErr != nil {
		s.logger.ErrorContext(ctx, "storage orphan sweep completed with errors",
			"run_id", report.RunID,
			"cas_staging_removed", report.CASStagingFilesRemoved,
			"cas_blob_rows_removed", report.CASBlobRowsRemoved,
			"cas_blob_files_removed", report.CASBlobFilesRemoved,
			"filetree_staging_files_removed", report.FiletreeStagingFilesRemoved,
			"filetree_staging_dirs_removed", report.FiletreeStagingDirsRemoved,
			"duration_ms", durationMS,
			"error", joinedErr,
		)
	} else if report.TotalRemoved() > 0 {
		s.logger.InfoContext(ctx, "storage orphan sweep reclaimed pre-boot artifacts",
			"run_id", report.RunID,
			"cas_staging_removed", report.CASStagingFilesRemoved,
			"cas_blob_rows_removed", report.CASBlobRowsRemoved,
			"cas_blob_files_removed", report.CASBlobFilesRemoved,
			"filetree_staging_files_removed", report.FiletreeStagingFilesRemoved,
			"filetree_staging_dirs_removed", report.FiletreeStagingDirsRemoved,
			"duration_ms", durationMS,
		)
	} else {
		s.logger.DebugContext(ctx, "storage orphan sweep completed with no orphans",
			"run_id", report.RunID,
			"duration_ms", durationMS,
		)
	}

	return report, joinedErr
}

func newMaintenanceRunID(prefix string) string {
	var raw [8]byte
	_, _ = rand.Read(raw[:])
	return prefix + "-" + hex.EncodeToString(raw[:])
}
