package layout

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// CurrentVersion is the on-disk storage layout format version supported by this binary.
	CurrentVersion = 1

	// VersionMarkerFile is the JSON marker stamped in active SnowyS3 storage directories.
	// It uses the reserved .snowy* prefix so it can never collide with an S3 bucket name.
	VersionMarkerFile = ".snowy-layout-version"

	maxMarkerTempAttempts = 16
	maxMarkerBytes        = 4096
)

var (
	// ErrUnsupportedLayoutVersion reports an on-disk layout version that this binary cannot safely open.
	ErrUnsupportedLayoutVersion = errors.New("unsupported on-disk layout version")

	// ErrInvalidLayoutVersion reports a malformed, symlinked, or unreadable layout version marker.
	ErrInvalidLayoutVersion = errors.New("invalid on-disk layout version marker")
)

type versionMarker struct {
	Version int `json:"version"`
}

// VersionMarkerDirs returns the deduplicated list of active storage directories
// that hold .snowy-layout-version markers: DBDir, CASDir, BucketsDir, plus
// VectorsDir when VectorsDir already exists on disk, and DataDir when DataDir
// is non-empty and either already exists or is an ancestor of at least one
// active configured storage directory.
func (d Dirs) VersionMarkerDirs() []string {
	vectorsClean := ""
	if trimmedVectors := strings.TrimSpace(d.VectorsDir); trimmedVectors != "" {
		vectorsClean = filepath.Clean(trimmedVectors)
	}
	vectorsExists := vectorsClean != "" && dirExists(vectorsClean)

	candidates := make([]string, 0, 5)
	if trimmedData := strings.TrimSpace(d.DataDir); trimmedData != "" {
		cleanData := filepath.Clean(trimmedData)
		if dirExists(cleanData) ||
			isAncestorDir(cleanData, d.DBDir) ||
			isAncestorDir(cleanData, d.CASDir) ||
			isAncestorDir(cleanData, d.BucketsDir) ||
			isAncestorDir(cleanData, d.BackupDir) ||
			(vectorsExists && isAncestorDir(cleanData, vectorsClean)) {
			candidates = append(candidates, cleanData)
		}
	}
	for _, dir := range []string{d.DBDir, d.CASDir, d.BucketsDir} {
		if trimmed := strings.TrimSpace(dir); trimmed != "" {
			candidates = append(candidates, filepath.Clean(trimmed))
		}
	}
	if vectorsExists {
		candidates = append(candidates, vectorsClean)
	}

	seen := make(map[string]struct{}, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, dir := range candidates {
		if _, ok := seen[dir]; ok {
			continue
		}
		seen[dir] = struct{}{}
		out = append(out, dir)
	}
	return out
}

// ValidateVersion checks any existing .snowy-layout-version markers across the
// configured storage directories without creating or modifying files.
func (d Dirs) ValidateVersion() error {
	seen := make(map[string]struct{}, 5)
	for _, dir := range []string{d.DataDir, d.DBDir, d.CASDir, d.BucketsDir, d.VectorsDir} {
		trimmed := strings.TrimSpace(dir)
		if trimmed == "" {
			continue
		}
		clean := filepath.Clean(trimmed)
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		if err := ValidateDirVersion(clean); err != nil {
			return err
		}
	}
	return nil
}

// EnsureVersion validates existing markers and atomically stamps version 1 in
// every active storage directory that does not yet have one.
func (d Dirs) EnsureVersion() error {
	for _, dir := range d.VersionMarkerDirs() {
		if err := EnsureDirVersion(dir); err != nil {
			return err
		}
	}
	return nil
}

// ValidateDirVersion performs a read-only check of dir/.snowy-layout-version if
// both dir and the marker file exist, failing fast on unsupported or malformed versions.
func ValidateDirVersion(dir string) error {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil
	}
	cleanDir := filepath.Clean(trimmed)
	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open layout directory %s: %w", cleanDir, err)
	}
	defer func() { _ = root.Close() }()

	info, err := root.Lstat(VersionMarkerFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat layout version marker in %s: %w", cleanDir, err)
	}
	return validateMarkerInRoot(root, cleanDir, info)
}

// EnsureDirVersion validates dir/.snowy-layout-version if present or atomically
// creates it with {"version":1}, mode 0600, and directory fsync if absent.
func EnsureDirVersion(dir string) error {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return errors.New("ensure layout version: empty directory path")
	}
	cleanDir := filepath.Clean(trimmed)
	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return fmt.Errorf("open layout directory %s: %w", cleanDir, err)
	}
	defer func() { _ = root.Close() }()

	info, err := root.Lstat(VersionMarkerFile)
	if err == nil {
		if err := validateMarkerInRoot(root, cleanDir, info); err != nil {
			return err
		}
		return TightenFileIfExists(filepath.Join(cleanDir, VersionMarkerFile))
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat layout version marker in %s: %w", cleanDir, err)
	}

	return writeMarkerAtomic(root, cleanDir)
}

func validateMarkerInRoot(root *os.Root, dir string, info os.FileInfo) error {
	markerPath := filepath.Join(dir, VersionMarkerFile)
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrInvalidLayoutVersion, markerPath)
	}
	if info.Size() > maxMarkerBytes {
		return fmt.Errorf("%w: %s exceeds maximum marker size", ErrInvalidLayoutVersion, markerPath)
	}

	f, err := root.Open(VersionMarkerFile)
	if err != nil {
		return fmt.Errorf("open layout version marker %s: %w", markerPath, err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxMarkerBytes+1))
	closeErr := f.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return fmt.Errorf("read layout version marker %s: %w", markerPath, err)
	}
	if len(raw) > maxMarkerBytes {
		return fmt.Errorf("%w: %s exceeds maximum marker size", ErrInvalidLayoutVersion, markerPath)
	}

	var marker versionMarker
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&marker); err != nil {
		return fmt.Errorf("%w: parse %s: %w", ErrInvalidLayoutVersion, markerPath, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: unexpected trailing data in %s", ErrInvalidLayoutVersion, markerPath)
	}

	if marker.Version <= 0 {
		return fmt.Errorf("%w: %s reports invalid version %d", ErrInvalidLayoutVersion, markerPath, marker.Version)
	}
	if marker.Version > CurrentVersion {
		return fmt.Errorf(
			"%w: %s has layout version %d, which is newer than supported version %d (refusing to downgrade)",
			ErrUnsupportedLayoutVersion, markerPath, marker.Version, CurrentVersion,
		)
	}
	if marker.Version < CurrentVersion {
		return fmt.Errorf(
			"%w: %s has layout version %d, expected version %d",
			ErrUnsupportedLayoutVersion, markerPath, marker.Version, CurrentVersion,
		)
	}
	return nil
}

func writeMarkerAtomic(root *os.Root, dir string) error {
	payload, err := json.Marshal(versionMarker{Version: CurrentVersion})
	if err != nil {
		return fmt.Errorf("marshal layout version marker: %w", err)
	}
	payload = append(payload, '\n')

	f, tmpName, err := createExclusiveMarkerTemp(root)
	if err != nil {
		return fmt.Errorf("create temp layout version marker in %s: %w", dir, err)
	}

	_, writeErr := f.Write(payload)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = root.Remove(tmpName)
		return fmt.Errorf("write layout version marker in %s: %w", dir, err)
	}
	if err := TightenFileIfExists(filepath.Join(dir, tmpName)); err != nil {
		_ = root.Remove(tmpName)
		return err
	}
	if err := root.Rename(tmpName, VersionMarkerFile); err != nil {
		_ = root.Remove(tmpName)
		return fmt.Errorf("install layout version marker in %s: %w", dir, err)
	}
	if err := SyncRootDir(root, "."); err != nil {
		return fmt.Errorf("sync layout directory %s: %w", dir, err)
	}
	return nil
}

func createExclusiveMarkerTemp(root *os.Root) (*os.File, string, error) {
	var raw [8]byte
	for range maxMarkerTempAttempts {
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, "", fmt.Errorf("generate marker temp name: %w", err)
		}
		tmpName := fmt.Sprintf("%s.%s.tmp", VersionMarkerFile, hex.EncodeToString(raw[:]))
		f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, FileMode)
		if err == nil {
			return f, tmpName, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", errors.New("exhausted unique layout version temp filenames")
}

func isAncestorDir(parent, child string) bool {
	parent = strings.TrimSpace(parent)
	child = strings.TrimSpace(child)
	if parent == "" || child == "" {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(parent), filepath.Clean(child))
	if err != nil || rel == "" || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func dirExists(dir string) bool {
	info, err := os.Stat(dir)
	return err == nil && info.IsDir()
}
