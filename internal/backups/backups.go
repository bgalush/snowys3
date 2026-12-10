package backups

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

const (
	snapshotTimeLayout   = "20060102T150405Z"
	maxSameSecondRetries = 10000
)

var (
	// ErrInvalidBackupName reports a backup filename that fails the strict allowlist regex.
	ErrInvalidBackupName = errors.New("invalid backup filename")
	// ErrBackupNotFound reports that the requested backup snapshot does not exist.
	ErrBackupNotFound = errors.New("backup not found")

	validBackupNameRe = regexp.MustCompile(`^snowy-(\d{8}T\d{6}Z)(?:-(\d+))?\.sqlite$`)
)

// BackupInfo describes a persisted SQLite backup snapshot in BackupDir.
type BackupInfo struct {
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
	RunID     string    `json:"-"`
}

// Config configures an online SQLite snapshot Manager.
type Config struct {
	Dirs             layout.Dirs
	Quota            *quota.Manager
	DiskMinFreeBytes int64
	Retention        int // 0 keeps all snapshots
	DevMode          bool
	Audit            *audit.Dispatcher
	Logger           *slog.Logger
	FreeSpaceFunc    func(dir string) (int64, error) // optional override for tests; defaults to layout.FreeSpace
}

// Manager creates, lists, opens, deletes, and prunes online SQLite VACUUM INTO snapshots.
type Manager struct {
	backupDir        string
	diskMinFreeBytes int64
	retention        int
	devMode          bool
	audit            *audit.Dispatcher
	logger           *slog.Logger
	freeSpace        func(dir string) (int64, error)

	// sem is a capacity-1 channel semaphore serializing Create calls while
	// allowing callers waiting to acquire serialization to honor ctx.Done().
	sem chan struct{}
	// beforePromoteHook is an unexported test hook (nil in production).
	// It runs while Create holds Manager's serialization lock (sem), so hooks
	// MUST NOT re-enter Manager.Create or block waiting on another Create call.
	beforePromoteHook func(tmpPath string)
}

type managerContextKey struct{}
type runIDContextKey struct{}

// WithRunID attaches a pre-generated backup run correlation ID to ctx so
// ControlPlane.CreateBackup and Backup.Create share one run_id across both intent and outcome.
func WithRunID(ctx context.Context, runID string) context.Context {
	if ctx == nil || strings.TrimSpace(runID) == "" {
		return ctx
	}
	return context.WithValue(ctx, runIDContextKey{}, strings.TrimSpace(runID))
}

// RunIDFromContext extracts a pre-generated backup run ID attached via WithRunID, if present.
func RunIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(runIDContextKey{}).(string)
	return v
}

// NewRunID generates a unique backup operation correlation ID.
func NewRunID() string {
	return newBackupRunID()
}

// WithManager attaches mgr to ctx for tests or custom wiring.
func WithManager(ctx context.Context, mgr *Manager) context.Context {
	return context.WithValue(ctx, managerContextKey{}, mgr)
}

// ManagerFromContext retrieves a Manager attached via WithManager, or nil if absent.
func ManagerFromContext(ctx context.Context) *Manager {
	if ctx == nil {
		return nil
	}
	mgr, _ := ctx.Value(managerContextKey{}).(*Manager)
	return mgr
}

// ValidFilename reports whether name matches the strict SnowyS3 backup snapshot allowlist.
func ValidFilename(name string) bool {
	return validBackupNameRe.MatchString(name)
}

// ParseSnapshotSeq extracts the same-second numeric collision suffix from a valid backup
// filename (0 for base snowy-<ts>.sqlite, N for snowy-<ts>-N.sqlite).
func ParseSnapshotSeq(name string) int {
	_, seq := parseSnapshotMetadata(name, time.Time{})
	return seq
}

// New constructs a backup Manager rooted at cfg.Dirs.BackupDir.
func New(cfg Config) (*Manager, error) {
	rawDir := strings.TrimSpace(cfg.Dirs.BackupDir)
	if rawDir == "" {
		return nil, errors.New("backups manager requires non-empty Dirs.BackupDir")
	}
	if cfg.Retention < 0 {
		return nil, fmt.Errorf("backups retention must be non-negative, got %d", cfg.Retention)
	}
	if cfg.DiskMinFreeBytes < 0 {
		return nil, fmt.Errorf("backups disk_min_free_bytes must be non-negative, got %d", cfg.DiskMinFreeBytes)
	}

	absDir, err := filepath.Abs(rawDir)
	if err != nil {
		return nil, fmt.Errorf("resolve backup dir: %w", err)
	}
	if strings.IndexByte(absDir, 0) >= 0 {
		return nil, errors.New("backup dir contains null byte")
	}

	freeFn := cfg.FreeSpaceFunc
	if freeFn == nil {
		freeFn = layout.FreeSpace
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Manager{
		backupDir:        absDir,
		diskMinFreeBytes: cfg.DiskMinFreeBytes,
		retention:        cfg.Retention,
		devMode:          cfg.DevMode,
		audit:            cfg.Audit,
		logger:           logger,
		freeSpace:        freeFn,
		sem:              make(chan struct{}, 1),
	}, nil
}

// BackupDir returns the canonical absolute directory holding SQLite snapshots.
func (m *Manager) BackupDir() string {
	return m.backupDir
}

// Retention returns the configured snapshot retention count (0 means keep all).
func (m *Manager) Retention() int {
	return m.retention
}

// DevMode reports whether durability fsync steps are relaxed for ephemeral dev mode.
func (m *Manager) DevMode() bool {
	return m.devMode
}

func (m *Manager) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.sem == nil {
		return nil
	}
	select {
	case m.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) release() {
	if m.sem != nil {
		<-m.sem
	}
}

// Create produces a consistent online SQLite snapshot via VACUUM INTO, fsyncs file and
// directory (outside dev mode), atomically promotes it to .sqlite, and prunes oldest snapshots.
func (m *Manager) Create(ctx context.Context) (BackupInfo, error) {
	if err := m.acquire(ctx); err != nil {
		return BackupInfo{}, err
	}
	defer m.release()

	start := time.Now()
	runID := RunIDFromContext(ctx)
	if runID == "" {
		runID = newBackupRunID()
	}

	if err := ensureBackupDir(m.backupDir); err != nil {
		m.logger.ErrorContext(ctx, "sqlite backup failed", "run_id", runID, "error", err)
		m.emitBackupAudit(ctx, runID, "Backup.Create", "", 0, time.Since(start).Milliseconds(), "BackupError")
		return BackupInfo{}, err
	}
	if err := m.checkDiskFloor(); err != nil {
		m.logger.ErrorContext(ctx, "sqlite backup aborted by disk floor", "run_id", runID, "error", err)
		m.emitBackupAudit(ctx, runID, "Backup.Create", "", 0, time.Since(start).Milliseconds(), "InsufficientStorage")
		return BackupInfo{}, err
	}

	now := nowUTC(ctx).Truncate(time.Second)
	finalName, err := m.chooseSnapshotNameLocked(now)
	if err != nil {
		m.logger.ErrorContext(ctx, "sqlite backup failed", "run_id", runID, "error", err)
		m.emitBackupAudit(ctx, runID, "Backup.Create", "", 0, time.Since(start).Milliseconds(), "BackupError")
		return BackupInfo{}, err
	}

	if err := m.emitBackupIntent(ctx, runID, "Backup.Create", finalName); err != nil {
		m.logger.ErrorContext(ctx, "sqlite backup aborted: strict audit intent failed", "run_id", runID, "name", finalName, "error", err)
		return BackupInfo{}, fmt.Errorf("create backup %s: audit intent failed: %w", finalName, err)
	}

	absFinalPath := filepath.Join(m.backupDir, finalName)
	absTmpPath := absFinalPath + ".tmp"
	if err := m.writeVacuumSnapshot(ctx, absTmpPath); err != nil {
		m.logger.ErrorContext(ctx, "sqlite backup failed", "run_id", runID, "name", finalName, "error", err)
		m.emitBackupAudit(ctx, runID, "Backup.Create", finalName, 0, time.Since(start).Milliseconds(), "BackupError")
		return BackupInfo{}, fmt.Errorf("create backup %s: %w", finalName, err)
	}
	if m.beforePromoteHook != nil {
		m.beforePromoteHook(absTmpPath)
	}

	if err := m.promoteSnapshot(absTmpPath, absFinalPath); err != nil {
		m.logger.ErrorContext(ctx, "sqlite backup promotion failed", "run_id", runID, "name", finalName, "error", err)
		m.emitBackupAudit(ctx, runID, "Backup.Create", finalName, 0, time.Since(start).Milliseconds(), "BackupError")
		return BackupInfo{}, fmt.Errorf("promote backup %s: %w", finalName, err)
	}

	info, err := os.Stat(absFinalPath)
	if err != nil {
		m.logger.ErrorContext(ctx, "sqlite backup stat failed", "run_id", runID, "name", finalName, "error", err)
		m.emitBackupAudit(ctx, runID, "Backup.Create", finalName, 0, time.Since(start).Milliseconds(), "BackupError")
		return BackupInfo{}, fmt.Errorf("stat backup %s: %w", finalName, err)
	}

	pruned := 0
	if m.retention > 0 {
		pruned, err = m.pruneLocked()
		if err != nil {
			m.logger.ErrorContext(ctx, "sqlite backup pruning failed", "run_id", runID, "name", finalName, "error", err)
			m.emitBackupAudit(ctx, runID, "Backup.Prune", finalName, 0, time.Since(start).Milliseconds(), "BackupPruneError")
			return BackupInfo{}, fmt.Errorf("backup %s created, but prune backups failed: %w", finalName, err)
		}
	}

	result := BackupInfo{
		Name:      finalName,
		Size:      info.Size(),
		CreatedAt: snapshotCreatedAt(finalName, info.ModTime()),
		RunID:     runID,
	}
	durationMS := time.Since(start).Milliseconds()
	m.logger.InfoContext(ctx, "sqlite backup created",
		"run_id", runID,
		"name", result.Name,
		"size", result.Size,
		"pruned", pruned,
		"duration_ms", durationMS,
	)
	m.emitBackupAudit(ctx, runID, "Backup.Create", result.Name, result.Size, durationMS, "")
	if pruned > 0 {
		m.emitBackupAudit(ctx, runID, "Backup.Prune", result.Name, 0, durationMS, "")
	}
	return result, nil
}

// List returns valid SQLite snapshots in BackupDir sorted newest-first.
func (m *Manager) List(ctx context.Context) ([]BackupInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := m.readSnapshots()
	if err != nil {
		return nil, err
	}
	out := make([]BackupInfo, len(entries))
	for i, e := range entries {
		out[i] = e.info
	}
	return out, nil
}

// Open validates name against the strict allowlist and opens the snapshot file inside BackupDir.
func (m *Manager) Open(name string) (*os.File, BackupInfo, error) {
	if !ValidFilename(name) {
		return nil, BackupInfo{}, fmt.Errorf("%w: %q", ErrInvalidBackupName, name)
	}

	root, err := os.OpenRoot(m.backupDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, BackupInfo{}, fmt.Errorf("%w: %q", ErrBackupNotFound, name)
		}
		return nil, BackupInfo{}, fmt.Errorf("open backup dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	linfo, err := root.Lstat(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, BackupInfo{}, fmt.Errorf("%w: %q", ErrBackupNotFound, name)
		}
		return nil, BackupInfo{}, fmt.Errorf("stat backup %q: %w", name, err)
	}
	if !linfo.Mode().IsRegular() {
		return nil, BackupInfo{}, fmt.Errorf("%w: %q", ErrBackupNotFound, name)
	}

	f, err := root.Open(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, BackupInfo{}, fmt.Errorf("%w: %q", ErrBackupNotFound, name)
		}
		return nil, BackupInfo{}, fmt.Errorf("open backup %q: %w", name, err)
	}

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		if err != nil {
			return nil, BackupInfo{}, fmt.Errorf("stat opened backup %q: %w", name, err)
		}
		return nil, BackupInfo{}, fmt.Errorf("%w: %q", ErrBackupNotFound, name)
	}

	safeName := linfo.Name()
	return f, BackupInfo{
		Name:      safeName,
		Size:      info.Size(),
		CreatedAt: snapshotCreatedAt(safeName, info.ModTime()),
	}, nil
}

// Delete validates name against the strict allowlist and removes the snapshot from BackupDir.
func (m *Manager) Delete(name string) error {
	if !ValidFilename(name) {
		return fmt.Errorf("%w: %q", ErrInvalidBackupName, name)
	}

	root, err := os.OpenRoot(m.backupDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %q", ErrBackupNotFound, name)
		}
		return fmt.Errorf("open backup dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	info, err := root.Lstat(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %q", ErrBackupNotFound, name)
		}
		return fmt.Errorf("stat backup %q: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %q", ErrBackupNotFound, name)
	}

	if err := root.Remove(name); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %q", ErrBackupNotFound, name)
		}
		return fmt.Errorf("remove backup %q: %w", name, err)
	}

	if !m.devMode {
		if err := layout.SyncDir(m.backupDir); err != nil {
			return fmt.Errorf("sync backup dir: %w", err)
		}
	}
	return nil
}

func (m *Manager) checkDiskFloor() error {
	if m.diskMinFreeBytes <= 0 {
		return nil
	}
	freeBytes, err := m.freeSpace(m.backupDir)
	if err != nil {
		return fmt.Errorf("check backup dir free space: %w", err)
	}
	if freeBytes <= m.diskMinFreeBytes {
		return fmt.Errorf("%w: backup dir free space %d <= floor %d", storage.ErrInsufficientStorage, freeBytes, m.diskMinFreeBytes)
	}
	return nil
}

func (m *Manager) chooseSnapshotNameLocked(now time.Time) (string, error) {
	ts := now.UTC().Format(snapshotTimeLayout)
	base := fmt.Sprintf("snowy-%s.sqlite", ts)
	if exists, err := pathExists(filepath.Join(m.backupDir, base)); err != nil {
		return "", err
	} else if !exists {
		return base, nil
	}

	for i := 1; i <= maxSameSecondRetries; i++ {
		candidate := fmt.Sprintf("snowy-%s-%d.sqlite", ts, i)
		exists, err := pathExists(filepath.Join(m.backupDir, candidate))
		if err != nil {
			return "", err
		}
		if !exists {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("exhausted snapshot collision suffixes for timestamp %s", ts)
}

func (m *Manager) writeVacuumSnapshot(ctx context.Context, absTmpPath string) error {
	if !filepath.IsAbs(absTmpPath) || strings.IndexByte(absTmpPath, 0) >= 0 {
		return errors.New("invalid snapshot temporary path")
	}

	if err := os.Remove(absTmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clean stale temp snapshot: %w", err)
	}

	if _, err := db.Exec(db.Outside(ctx), "VACUUM INTO ?", absTmpPath); err != nil {
		_ = os.Remove(absTmpPath)
		return fmt.Errorf("vacuum into: %w", err)
	}
	return nil
}

func (m *Manager) promoteSnapshot(absTmpPath, absFinalPath string) error {
	if err := layout.TightenFileIfExists(absTmpPath); err != nil {
		_ = os.Remove(absTmpPath)
		return err
	}
	if !m.devMode {
		if err := syncFile(absTmpPath); err != nil {
			_ = os.Remove(absTmpPath)
			return err
		}
	}
	if err := os.Rename(absTmpPath, absFinalPath); err != nil {
		_ = os.Remove(absTmpPath)
		return fmt.Errorf("atomic rename snapshot: %w", err)
	}
	if !m.devMode {
		if err := layout.SyncDir(m.backupDir); err != nil {
			return fmt.Errorf("sync backup dir: %w", err)
		}
	}
	return nil
}

func (m *Manager) pruneLocked() (int, error) {
	snapshots, err := m.readSnapshots()
	if err != nil {
		return 0, err
	}
	if len(snapshots) <= m.retention {
		return 0, nil
	}

	pruned := 0
	for _, snap := range snapshots[m.retention:] {
		target := filepath.Join(m.backupDir, snap.info.Name)
		if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return pruned, fmt.Errorf("remove expired backup %s: %w", snap.info.Name, err)
		}
		pruned++
	}
	if pruned > 0 && !m.devMode {
		if err := layout.SyncDir(m.backupDir); err != nil {
			return pruned, fmt.Errorf("sync backup dir after prune: %w", err)
		}
	}
	return pruned, nil
}

func newBackupRunID() string {
	var raw [8]byte
	_, _ = rand.Read(raw[:])
	return "backup-" + hex.EncodeToString(raw[:])
}

func (m *Manager) emitBackupIntent(ctx context.Context, runID, action, backupName string) error {
	if m.audit == nil || !m.audit.ShouldAudit(audit.CategorySystemMutation) {
		return nil
	}
	return m.audit.EmitIntent(ctx, audit.Event{
		RequestID:    web.RequestID(ctx),
		RunID:        runID,
		Category:     audit.CategorySystemMutation,
		Action:       action,
		Actor:        audit.Actor{AuthType: audit.AuthTypeSystem},
		ResourceType: "backup",
		ResourceID:   backupName,
	})
}

func (m *Manager) emitBackupAudit(ctx context.Context, runID, action, backupName string, bytesOut, durationMS int64, errCode string) {
	if m.audit == nil || !m.audit.ShouldAudit(audit.CategorySystemMutation) {
		return
	}
	if err := m.audit.EmitOutcome(ctx, audit.Event{
		RequestID:    web.RequestID(ctx),
		RunID:        runID,
		Category:     audit.CategorySystemMutation,
		Action:       action,
		Actor:        audit.Actor{AuthType: audit.AuthTypeSystem},
		ResourceType: "backup",
		ResourceID:   backupName,
		BytesOut:     bytesOut,
		DurationMS:   durationMS,
		ErrorCode:    errCode,
	}); err != nil {
		m.logger.WarnContext(ctx, "backup audit outcome emission failed", "run_id", runID, "action", action, "error", err)
	}
}

type snapshotEntry struct {
	info BackupInfo
	seq  int
}

func (m *Manager) readSnapshots() ([]snapshotEntry, error) {
	dirEntries, err := os.ReadDir(m.backupDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []snapshotEntry{}, nil
		}
		return nil, fmt.Errorf("read backup dir: %w", err)
	}

	entries := make([]snapshotEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		name := de.Name()
		if !ValidFilename(name) {
			continue
		}
		if de.Type()&os.ModeSymlink != 0 || !de.Type().IsRegular() {
			continue
		}
		info, err := de.Info()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("stat backup %s: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		createdAt, seq := parseSnapshotMetadata(name, info.ModTime())
		entries = append(entries, snapshotEntry{
			info: BackupInfo{
				Name:      name,
				Size:      info.Size(),
				CreatedAt: createdAt,
			},
			seq: seq,
		})
	}

	slices.SortFunc(entries, func(a, b snapshotEntry) int {
		if !a.info.CreatedAt.Equal(b.info.CreatedAt) {
			if a.info.CreatedAt.After(b.info.CreatedAt) {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(b.seq, a.seq); c != 0 {
			return c
		}
		return cmp.Compare(b.info.Name, a.info.Name)
	})
	return entries, nil
}

func snapshotCreatedAt(name string, modTime time.Time) time.Time {
	createdAt, _ := parseSnapshotMetadata(name, modTime)
	return createdAt
}

func parseSnapshotMetadata(name string, fallback time.Time) (time.Time, int) {
	matches := validBackupNameRe.FindStringSubmatch(name)
	if len(matches) < 3 {
		return fallback.UTC(), 0
	}
	ts, err := time.Parse(snapshotTimeLayout, matches[1])
	if err != nil {
		ts = fallback.UTC()
	}
	var seq int
	if matches[2] != "" {
		if parsed, err := strconv.Atoi(matches[2]); err == nil {
			seq = parsed
		}
	}
	return ts.UTC(), seq
}

func ensureBackupDir(dir string) error {
	cleanDir := filepath.Clean(dir)
	if err := os.MkdirAll(cleanDir, layout.DirMode); err != nil {
		return fmt.Errorf("create backup dir %s: %w", cleanDir, err)
	}
	info, err := os.Lstat(cleanDir)
	if err != nil {
		return fmt.Errorf("stat backup dir %s: %w", cleanDir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("backup dir %s exists and is not a directory", cleanDir)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(cleanDir, layout.DirMode); err != nil {
			return fmt.Errorf("restrict permissions on backup dir %s: %w", cleanDir, err)
		}
	}
	return nil
}

func pathExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("stat %s: %w", path, err)
}

func syncFile(path string) error {
	f, err := os.Open(filepath.Clean(path)) //nolint:gosec // G304: path validated inside BackupDir
	if err != nil {
		return fmt.Errorf("open snapshot for sync: %w", err)
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	return errors.Join(syncErr, closeErr)
}

func nowUTC(ctx context.Context) (t time.Time) {
	defer func() {
		if recover() != nil {
			t = time.Now().UTC()
		}
	}()
	return date.Now(ctx).UTC()
}
