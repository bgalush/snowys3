package layout

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultDataDir = "./data"

	DirMode  os.FileMode = 0o700
	FileMode os.FileMode = 0o600
)

// Options holds raw directory inputs before canonicalization.
type Options struct {
	DataDir    string
	DBDir      string
	CASDir     string
	BucketsDir string
	BackupDir  string
	VectorsDir string
}

// Dirs holds canonical absolute paths for all SnowyS3 storage subtrees.
type Dirs struct {
	DataDir    string
	DBDir      string
	CASDir     string
	BucketsDir string
	BackupDir  string
	VectorsDir string
}

// Resolve canonicalizes DataDir and split-volume override paths via filepath.Abs.
func Resolve(opts Options) (Dirs, error) {
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = DefaultDataDir
	}

	absData, err := filepath.Abs(dataDir)
	if err != nil {
		return Dirs{}, fmt.Errorf("resolve data dir: %w", err)
	}

	dbDir, err := resolveSubdir(opts.DBDir, absData, "db")
	if err != nil {
		return Dirs{}, fmt.Errorf("resolve db dir: %w", err)
	}

	casDir, err := resolveSubdir(opts.CASDir, absData, "cas")
	if err != nil {
		return Dirs{}, fmt.Errorf("resolve cas dir: %w", err)
	}

	bucketsDir, err := resolveSubdir(opts.BucketsDir, absData, "buckets")
	if err != nil {
		return Dirs{}, fmt.Errorf("resolve buckets dir: %w", err)
	}

	backupDir, err := resolveSubdir(opts.BackupDir, absData, "backups")
	if err != nil {
		return Dirs{}, fmt.Errorf("resolve backup dir: %w", err)
	}

	vectorsDir, err := resolveSubdir(opts.VectorsDir, absData, "vectors")
	if err != nil {
		return Dirs{}, fmt.Errorf("resolve vectors dir: %w", err)
	}

	return Dirs{
		DataDir:    absData,
		DBDir:      dbDir,
		CASDir:     casDir,
		BucketsDir: bucketsDir,
		BackupDir:  backupDir,
		VectorsDir: vectorsDir,
	}, nil
}

func resolveSubdir(override, baseDir, child string) (string, error) {
	if override == "" {
		return filepath.Join(baseDir, child), nil
	}
	return filepath.Abs(override)
}

func (d Dirs) DBPath() string {
	return filepath.Join(d.DBDir, "snowy.sqlite")
}

func (d Dirs) LockPath() string {
	return filepath.Join(d.DBDir, "snowy.lock")
}

func (d Dirs) CASBlobsDir() string {
	return filepath.Join(d.CASDir, "blobs")
}

func (d Dirs) CASStagingDir() string {
	return filepath.Join(d.CASDir, "staging")
}

func (d Dirs) VectorsDBPath() string {
	return filepath.Join(d.VectorsDir, "vectors.sqlite")
}

// Ensure creates all canonical storage directories, enforces restricted permissions,
// and validates/initializes .snowy-layout-version markers across active storage roots.
func (d Dirs) Ensure() error {
	if err := d.ValidateVersion(); err != nil {
		return err
	}
	for _, dir := range []string{
		d.DBDir,
		d.CASDir,
		d.CASBlobsDir(),
		d.CASStagingDir(),
		d.BucketsDir,
		d.BackupDir,
	} {
		if err := ensurePrivateDir(dir); err != nil {
			return err
		}
	}
	return d.EnsureVersion()
}

// EnsureDBDir creates the database directory, enforces restricted permissions, and
// validates/initializes its .snowy-layout-version marker before opening SQLite or snowy.lock.
func (d Dirs) EnsureDBDir() error {
	if isAncestorDir(d.DataDir, d.DBDir) {
		if err := ValidateDirVersion(d.DataDir); err != nil {
			return err
		}
	}
	if err := ValidateDirVersion(d.DBDir); err != nil {
		return err
	}
	if err := ensurePrivateDir(d.DBDir); err != nil {
		return err
	}
	return EnsureDirVersion(d.DBDir)
}

// EnsureVectorsDir creates the lazy vectors directory, enforces restricted permissions,
// and validates/initializes its .snowy-layout-version marker before opening vectors.sqlite.
func (d Dirs) EnsureVectorsDir() error {
	if strings.TrimSpace(d.VectorsDir) == "" {
		return errors.New("ensure vectors dir: empty directory path")
	}
	if isAncestorDir(d.DataDir, d.VectorsDir) {
		if err := ValidateDirVersion(d.DataDir); err != nil {
			return err
		}
	}
	if err := ValidateDirVersion(d.VectorsDir); err != nil {
		return err
	}
	if err := ensurePrivateDir(d.VectorsDir); err != nil {
		return err
	}
	return EnsureDirVersion(d.VectorsDir)
}

// ErrLocked reports that another snowy serve or snowy restore process holds snowy.lock.
var ErrLocked = errors.New("data directory is locked by another snowy process")
