package layout

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
}

// Dirs holds canonical absolute paths for all SnowyS3 storage subtrees.
type Dirs struct {
	DataDir    string
	DBDir      string
	CASDir     string
	BucketsDir string
	BackupDir  string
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

	return Dirs{
		DataDir:    absData,
		DBDir:      dbDir,
		CASDir:     casDir,
		BucketsDir: bucketsDir,
		BackupDir:  backupDir,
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

// Ensure creates all canonical storage directories and enforces restricted permissions.
func (d Dirs) Ensure() error {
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
	return nil
}

// EnsureDBDir creates the database directory and enforces restricted permissions before opening SQLite or snowy.lock.
func (d Dirs) EnsureDBDir() error {
	return ensurePrivateDir(d.DBDir)
}

// ErrLocked reports that another snowy serve or snowy restore process holds snowy.lock.
var ErrLocked = errors.New("data directory is locked by another snowy process")
