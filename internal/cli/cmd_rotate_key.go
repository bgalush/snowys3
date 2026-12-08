package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

// RotateKeyConfig holds the resolved and validated inputs for offline `snowy rotate-key`.
type RotateKeyConfig struct {
	Dirs               layout.Dirs
	SecretKey          string
	PreviousSecretKeys []string
	Output             OutputFormat
}

type rotateKeyFlagValues struct {
	dataDir            string
	dbDir              string
	casDir             string
	bucketsDir         string
	backupDir          string
	secretKey          string
	previousSecretKeys string
	output             string
}

func (f *rotateKeyFlagValues) bind(fs *pflag.FlagSet) {
	fs.StringVar(&f.dataDir, "data-dir", layout.DefaultDataDir, "Root data directory (SNOWY_SERVER_DATA_DIR)")
	fs.StringVar(&f.dbDir, "db-dir", "", "SQLite database directory override (SNOWY_SERVER_DB_DIR)")
	fs.StringVar(&f.casDir, "cas-dir", "", "CAS blob directory override (SNOWY_SERVER_CAS_DIR)")
	fs.StringVar(&f.bucketsDir, "buckets-dir", "", "Filetree buckets directory override (SNOWY_SERVER_BUCKETS_DIR)")
	fs.StringVar(&f.backupDir, "backup-dir", "", "SQLite backup directory override (SNOWY_SERVER_BACKUP_DIR)")
	fs.StringVar(&f.secretKey, "secret-key", "", "New persistent master secret key (SNOWY_SERVER_SECRET_KEY / *_FILE)")
	fs.StringVar(&f.previousSecretKeys, "previous-secret-keys", "", "Comma-separated previous master secret keys to re-wrap from (SNOWY_SERVER_PREVIOUS_SECRET_KEYS / *_FILE)")
	fs.StringVarP(&f.output, "output", "o", string(OutputTable), "Output format: table, json, or yaml (SNOWY_OUTPUT)")
}

// ResolveRotateKeyConfigFromFlags reads parsed flag values from fs and resolves
// `snowy rotate-key` configuration in strict flag > env > *_FILE > default order.
func ResolveRotateKeyConfigFromFlags(fs *pflag.FlagSet, lookup func(string) (string, bool)) (RotateKeyConfig, error) {
	str := func(name string) string {
		v, _ := fs.GetString(name)
		return v
	}
	flags := rotateKeyFlagValues{
		dataDir:            str("data-dir"),
		dbDir:              str("db-dir"),
		casDir:             str("cas-dir"),
		bucketsDir:         str("buckets-dir"),
		backupDir:          str("backup-dir"),
		secretKey:          str("secret-key"),
		previousSecretKeys: str("previous-secret-keys"),
		output:             str("output"),
	}
	return ResolveRotateKeyConfig(fs, &flags, lookup)
}

// ResolveRotateKeyConfig resolves offline `snowy rotate-key` flags and SNOWY_SERVER_* env vars.
func ResolveRotateKeyConfig(fs *pflag.FlagSet, flags *rotateKeyFlagValues, lookup envLookup) (RotateKeyConfig, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}

	pickDir := func(flagName, envName, flagVal, def string) string {
		val, _, _ := resolveStringFlag(fs, lookup, flagName, envName, flagVal, def, false)
		return val
	}

	dirs, err := layout.Resolve(layout.Options{
		DataDir:    pickDir("data-dir", "SNOWY_SERVER_DATA_DIR", flags.dataDir, layout.DefaultDataDir),
		DBDir:      pickDir("db-dir", "SNOWY_SERVER_DB_DIR", flags.dbDir, ""),
		CASDir:     pickDir("cas-dir", "SNOWY_SERVER_CAS_DIR", flags.casDir, ""),
		BucketsDir: pickDir("buckets-dir", "SNOWY_SERVER_BUCKETS_DIR", flags.bucketsDir, ""),
		BackupDir:  pickDir("backup-dir", "SNOWY_SERVER_BACKUP_DIR", flags.backupDir, ""),
	})
	if err != nil {
		return RotateKeyConfig{}, err
	}

	rawOut, _, err := resolveStringFlag(fs, lookup, "output", "SNOWY_OUTPUT", flags.output, string(OutputTable), false)
	if err != nil {
		return RotateKeyConfig{}, err
	}
	outputFmt, err := ParseOutputFormat(rawOut)
	if err != nil {
		return RotateKeyConfig{}, err
	}

	secretKey, _, err := resolveStringFlag(fs, lookup, "secret-key", "SNOWY_SERVER_SECRET_KEY", flags.secretKey, "", true)
	if err != nil {
		return RotateKeyConfig{}, err
	}
	if strings.TrimSpace(secretKey) == "" {
		return RotateKeyConfig{}, errors.New("--secret-key (or SNOWY_SERVER_SECRET_KEY / *_FILE) is required")
	}
	decodedSecret, err := sse.ParseSecretKey(secretKey)
	clear(decodedSecret)
	if err != nil {
		return RotateKeyConfig{}, fmt.Errorf("invalid --secret-key: %w", err)
	}

	rawPrev, _, err := resolveStringFlag(fs, lookup, "previous-secret-keys", "SNOWY_SERVER_PREVIOUS_SECRET_KEYS", flags.previousSecretKeys, "", true)
	if err != nil {
		return RotateKeyConfig{}, err
	}
	prevKeys, err := sse.ParseSecretKeyList(rawPrev)
	if err != nil {
		return RotateKeyConfig{}, fmt.Errorf("invalid --previous-secret-keys: %w", err)
	}
	if len(prevKeys) == 0 {
		return RotateKeyConfig{}, errors.New("--previous-secret-keys (or SNOWY_SERVER_PREVIOUS_SECRET_KEYS / *_FILE) is required")
	}

	return RotateKeyConfig{
		Dirs:               dirs,
		SecretKey:          secretKey,
		PreviousSecretKeys: prevKeys,
		Output:             outputFmt,
	}, nil
}

func newRotateKeyCmd() *cobra.Command {
	var flags rotateKeyFlagValues

	cmd := &cobra.Command{
		Use:   "rotate-key",
		Short: "Re-wrap stored SSE-S3 DEKs and S3 credentials offline onto a new master secret key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := ResolveRotateKeyConfig(cmd.Flags(), &flags, os.LookupEnv)
			if err != nil {
				return err
			}
			res, err := runOfflineRotateKey(cmd, cfg)
			if err != nil {
				return err
			}
			return renderEncryptionRotateResult(cmd, cfg.Output, res)
		},
	}

	flags.bind(cmd.Flags())
	return cmd
}

func runOfflineRotateKey(cmd *cobra.Command, cfg RotateKeyConfig) (encryptionRotateResult, error) {
	dbPath := cfg.Dirs.DBPath()
	info, err := os.Stat(dbPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return encryptionRotateResult{}, fmt.Errorf("SQLite database not found at %s (check --data-dir / --db-dir)", dbPath)
		}
		return encryptionRotateResult{}, fmt.Errorf("stat SQLite database %s: %w", dbPath, err)
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return encryptionRotateResult{}, fmt.Errorf("SQLite database path %s is not a regular file", dbPath)
	}

	lock, err := layout.AcquireLock(cfg.Dirs.LockPath())
	if err != nil {
		return encryptionRotateResult{}, err
	}
	defer func() { _ = lock.Release() }()

	keyRing, err := sse.NewKeyRing(true, cfg.SecretKey, cfg.PreviousSecretKeys...)
	if err != nil {
		return encryptionRotateResult{}, fmt.Errorf("initialize encryption key ring: %w", err)
	}
	credCodec, err := s3auth.NewSecretCodec(true, cfg.SecretKey, cfg.PreviousSecretKeys...)
	if err != nil {
		return encryptionRotateResult{}, fmt.Errorf("initialize S3 credential codec: %w", err)
	}

	database, err := db.Open(db.Config{
		URL:            "sqlite://" + filepath.ToSlash(dbPath),
		MaxConnections: 2,
	}, sqlite.Driver)
	if err != nil {
		return encryptionRotateResult{}, fmt.Errorf("open SQLite database: %w", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = database.Close()
			_ = tightenOfflineSQLiteSidecars(dbPath)
		}
	}()

	gate := sqlitex.NewWriterGate()
	res, err := sse.RotateDatabaseKeys(database.Context(cmd.Context()), gate, keyRing, credCodec, 0)
	if err != nil {
		switch {
		case errors.Is(err, sse.ErrDEKDecryptFailed),
			errors.Is(err, sse.ErrInvalidWrappedDEK),
			errors.Is(err, sse.ErrInvalidNoncePrefix),
			errors.Is(err, s3auth.ErrSecretDecrypt):
			return encryptionRotateResult{}, errors.New("unable to decrypt one or more stored keys with the configured --secret-key and --previous-secret-keys")
		default:
			return encryptionRotateResult{}, err
		}
	}

	closed = true
	closeErr := database.Close()
	tightenErr := tightenOfflineSQLiteSidecars(dbPath)
	if closeErr != nil {
		return encryptionRotateResult{}, fmt.Errorf("close SQLite database: %w", closeErr)
	}
	if tightenErr != nil {
		return encryptionRotateResult{}, tightenErr
	}

	return encryptionRotateResult{
		RewrappedBlobs:       res.RewrappedBlobs,
		RewrappedCredentials: res.RewrappedCredentials,
		SkippedCurrent:       res.SkippedCurrent,
	}, nil
}

func tightenOfflineSQLiteSidecars(dbPath string) error {
	var errs []error
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := layout.TightenFileIfExists(p); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("tighten SQLite file permissions: %w", errors.Join(errs...))
	}
	return nil
}
