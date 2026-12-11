package restore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

const maxFKViolationSamples = 5

var requiredTables = []string{"buckets", "objects", "blobs", "users"}

func defaultKnownMigrationNames() map[string]struct{} {
	names := make(map[string]struct{}, len(migrations.All))
	for _, m := range migrations.All {
		names[m.Name] = struct{}{}
	}
	return names
}

func validateOptions(opts Options) error {
	if strings.TrimSpace(opts.SnapshotFile) == "" {
		return errors.New("restore requires a non-empty snapshot file path")
	}
	if strings.TrimSpace(opts.Dirs.DBDir) == "" {
		return errors.New("restore requires a non-empty DBDir")
	}
	info, err := os.Stat(opts.SnapshotFile)
	if err != nil {
		return fmt.Errorf("stat snapshot %s: %w", opts.SnapshotFile, err)
	}
	if info.IsDir() {
		return fmt.Errorf("snapshot path %s is a directory", opts.SnapshotFile)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("snapshot path %s is not a regular file", opts.SnapshotFile)
	}
	return validateOptionalVectorsDB(opts.Dirs)
}

func validateOptionalVectorsDB(dirs layout.Dirs) error {
	if strings.TrimSpace(dirs.VectorsDir) == "" {
		return nil
	}
	vecDBPath := dirs.VectorsDBPath()
	for _, path := range []string{vecDBPath, vecDBPath + "-wal", vecDBPath + "-shm"} {
		info, err := os.Lstat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("stat vectors database path %s: %w", path, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("vectors database path %s is not a regular file", path)
		}
	}
	return nil
}

func validateStagedSnapshot(ctx context.Context, stagedPath string) (int, error) {
	conn, err := sql.Open("sqlite", sqliteReadOnlyDSN(stagedPath))
	if err != nil {
		return 0, fmt.Errorf("validate snapshot: open sqlite: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if err := verifyIntegrityCheck(ctx, conn); err != nil {
		return 0, err
	}
	if err := verifyRequiredTables(ctx, conn); err != nil {
		return 0, err
	}
	snapVersion, err := verifySchemaVersion(ctx, conn)
	if err != nil {
		return 0, err
	}
	if err := verifyForeignKeyCheck(ctx, conn, "validate snapshot"); err != nil {
		return 0, err
	}
	if err := conn.Close(); err != nil {
		return 0, fmt.Errorf("validate snapshot: close sqlite: %w", err)
	}
	return snapVersion, nil
}

func verifyStagedVectorsIntegrity(ctx context.Context, stagedPath string) error {
	conn, err := sql.Open("sqlite", sqliteLiveBackupDSN(stagedPath))
	if err != nil {
		return fmt.Errorf("validate vectors database: open sqlite: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if err := verifyIntegrityCheckForPhase(ctx, conn, "validate vectors database"); err != nil {
		return err
	}
	if err := conn.Close(); err != nil {
		return fmt.Errorf("validate vectors database: close sqlite: %w", err)
	}
	return nil
}

func verifyIntegrityCheck(ctx context.Context, conn *sql.DB) error {
	return verifyIntegrityCheckForPhase(ctx, conn, "validate snapshot")
}

func verifyIntegrityCheckForPhase(ctx context.Context, conn *sql.DB, phase string) error {
	rows, err := conn.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return fmt.Errorf("%s: integrity check failed: %w", phase, err)
	}
	defer func() { _ = rows.Close() }()

	var results []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return fmt.Errorf("%s: read integrity check result: %w", phase, err)
		}
		results = append(results, line)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%s: integrity check failed: %w", phase, err)
	}
	if len(results) != 1 || results[0] != "ok" {
		return fmt.Errorf("%s: PRAGMA integrity_check failed: %s", phase, strings.Join(results, "; "))
	}
	return nil
}

func verifyRequiredTables(ctx context.Context, conn *sql.DB) error {
	rows, err := conn.QueryContext(ctx, `
		SELECT name
		FROM sqlite_master
		WHERE type = 'table' AND name IN ('buckets', 'objects', 'blobs', 'users')
	`)
	if err != nil {
		return fmt.Errorf("validate snapshot: inspect schema tables: %w", err)
	}
	defer func() { _ = rows.Close() }()

	present := make(map[string]bool, len(requiredTables))
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return fmt.Errorf("validate snapshot: scan table name: %w", err)
		}
		present[name] = true
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("validate snapshot: iterate tables: %w", err)
	}

	var missing []string
	for _, table := range requiredTables {
		if !present[table] {
			missing = append(missing, table)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("validate snapshot: missing required SnowyS3 tables: %s", strings.Join(missing, ", "))
	}
	return nil
}

func verifySchemaVersion(ctx context.Context, conn *sql.DB) (int, error) {
	var snapVersion int
	if err := conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&snapVersion); err != nil {
		return 0, fmt.Errorf("validate snapshot: read PRAGMA user_version: %w", err)
	}
	targetVersion := currentSchemaVersion()
	if snapVersion > targetVersion {
		return 0, fmt.Errorf(
			"validate snapshot: %w: snapshot PRAGMA user_version=%d is newer than supported version %d (refusing to downgrade)",
			ErrUnsupportedSchemaVersion, snapVersion, targetVersion,
		)
	}
	if err := verifyMigrationsTable(ctx, conn); err != nil {
		return 0, err
	}
	return snapVersion, nil
}

func verifyPostMigrationSchemaVersion(ctx context.Context, stagedPath string, targetVersion int) error {
	conn, err := sql.Open("sqlite", sqliteReadOnlyDSN(stagedPath))
	if err != nil {
		return fmt.Errorf("migrate staged snapshot: reopen sqlite: %w", err)
	}
	defer func() { _ = conn.Close() }()

	var afterVersion int
	if err := conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&afterVersion); err != nil {
		return fmt.Errorf("migrate staged snapshot: read PRAGMA user_version: %w", err)
	}
	if afterVersion != targetVersion {
		return fmt.Errorf(
			"migrate staged snapshot: %w: expected PRAGMA user_version=%d after migration, got %d",
			ErrUnsupportedSchemaVersion, targetVersion, afterVersion,
		)
	}
	if err := conn.Close(); err != nil {
		return fmt.Errorf("migrate staged snapshot: close sqlite: %w", err)
	}
	return nil
}

func verifyMigrationsTable(ctx context.Context, conn *sql.DB) error {
	var count int
	if err := conn.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM sqlite_master
		WHERE type = 'table' AND name = 'migrations'
	`).Scan(&count); err != nil {
		return fmt.Errorf("validate snapshot: inspect migrations table: %w", err)
	}
	if count == 0 {
		return fmt.Errorf("validate snapshot: %w: snapshot is missing the migrations table", ErrUnsupportedSchemaVersion)
	}

	rows, err := conn.QueryContext(ctx, "SELECT migration FROM migrations ORDER BY id ASC")
	if err != nil {
		return fmt.Errorf("validate snapshot: query migrations table: %w", err)
	}
	defer func() { _ = rows.Close() }()

	known := knownMigrationNames()
	var unknown []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return fmt.Errorf("validate snapshot: scan migration name: %w", err)
		}
		if _, ok := known[name]; !ok {
			unknown = append(unknown, name)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("validate snapshot: iterate migrations table: %w", err)
	}
	if len(unknown) > 0 {
		return fmt.Errorf(
			"validate snapshot: %w: snapshot contains unsupported migration(s): %s",
			ErrUnsupportedSchemaVersion, strings.Join(unknown, ", "),
		)
	}
	return nil
}

func verifyForeignKeyCheck(ctx context.Context, conn *sql.DB, phase string) error {
	rows, err := conn.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("%s: PRAGMA foreign_key_check failed: %w", phase, err)
	}
	defer func() { _ = rows.Close() }()

	var (
		total   int
		samples []string
	)
	for rows.Next() {
		var (
			table  string
			rowid  sql.NullInt64
			parent string
			fkid   int
		)
		if err := rows.Scan(&table, &rowid, &parent, &fkid); err != nil {
			return fmt.Errorf("%s: scan foreign_key_check row: %w", phase, err)
		}
		total++
		if len(samples) < maxFKViolationSamples {
			if rowid.Valid {
				samples = append(samples, fmt.Sprintf("%s(rowid=%d->%s)", table, rowid.Int64, parent))
			} else {
				samples = append(samples, fmt.Sprintf("%s(->%s)", table, parent))
			}
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%s: iterate foreign_key_check: %w", phase, err)
	}
	if total > 0 {
		return fmt.Errorf("%s: %w: %d violation(s): %s", phase, ErrForeignKeyViolation, total, strings.Join(samples, ", "))
	}
	return nil
}

func vacuumLiveDBToBackup(ctx context.Context, dbPath, bakPath string) error {
	absBak, err := filepath.Abs(bakPath)
	if err != nil {
		return err
	}
	if strings.IndexByte(absBak, 0) >= 0 {
		return errors.New("backup path contains null byte")
	}

	conn, err := sql.Open("sqlite", sqliteLiveBackupDSN(dbPath))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(ctx, "VACUUM INTO ?", absBak); err != nil {
		return err
	}
	return conn.Close()
}

func sqliteReadOnlyDSN(dbPath string) string {
	u := url.URL{
		Scheme: "file",
		Path:   filepath.ToSlash(dbPath),
	}
	q := url.Values{}
	q.Set("mode", "ro")
	q.Set("immutable", "1")
	q.Add("_pragma", "query_only(1)")
	u.RawQuery = q.Encode()
	return u.String()
}

func sqliteLiveBackupDSN(dbPath string) string {
	u := url.URL{
		Scheme: "file",
		Path:   filepath.ToSlash(dbPath),
	}
	q := url.Values{}
	q.Set("mode", "rw")
	q.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = q.Encode()
	return u.String()
}
