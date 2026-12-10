package cli

import (
	"crypto/subtle"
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
	"github.com/bgalush/snowys3/internal/webhook"
)

// RotateKeyConfig holds the resolved and validated inputs for offline `snowy rotate-key`.
type RotateKeyConfig struct {
	Dirs               layout.Dirs
	SecretKey          string
	PreviousSecretKeys []string
	DryRun             bool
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
	dryRun             bool
	output             string
}

func (f *rotateKeyFlagValues) bind(fs *pflag.FlagSet) {
	fs.StringVar(&f.dataDir, "data-dir", layout.DefaultDataDir, "Root data directory (SNOWY_SERVER_DATA_DIR)")
	fs.StringVar(&f.dbDir, "db-dir", "", "SQLite database directory override (SNOWY_SERVER_DB_DIR)")
	fs.StringVar(&f.casDir, "cas-dir", "", "CAS blob directory override (SNOWY_SERVER_CAS_DIR; unused by rotate-key)")
	fs.StringVar(&f.bucketsDir, "buckets-dir", "", "Filetree buckets directory override (SNOWY_SERVER_BUCKETS_DIR; unused by rotate-key)")
	fs.StringVar(&f.backupDir, "backup-dir", "", "SQLite backup directory override (SNOWY_SERVER_BACKUP_DIR; unused by rotate-key)")
	fs.StringVar(&f.secretKey, "secret-key", "", "New persistent master secret key (prefer SNOWY_SERVER_SECRET_KEY_FILE over argv to avoid process-list exposure)")
	fs.StringVar(&f.previousSecretKeys, "previous-secret-keys", "", "Comma-separated previous master secret keys to re-wrap from (prefer SNOWY_SERVER_PREVIOUS_SECRET_KEYS_FILE over argv)")
	fs.BoolVar(&f.dryRun, "dry-run", false, "Inspect and count rows that would be rotated without modifying SQLite")
	fs.StringVarP(&f.output, "output", "o", string(OutputTable), "Output format: table, json, or yaml (SNOWY_OUTPUT)")
}

// ResolveRotateKeyConfigFromFlags reads parsed flag values from fs and resolves
// `snowy rotate-key` configuration in strict flag > env > *_FILE > default order.
func ResolveRotateKeyConfigFromFlags(fs *pflag.FlagSet, lookup func(string) (string, bool)) (RotateKeyConfig, error) {
	str := func(name string) string {
		v, _ := fs.GetString(name)
		return v
	}
	dryRun, _ := fs.GetBool("dry-run")
	flags := rotateKeyFlagValues{
		dataDir:            str("data-dir"),
		dbDir:              str("db-dir"),
		casDir:             str("cas-dir"),
		bucketsDir:         str("buckets-dir"),
		backupDir:          str("backup-dir"),
		secretKey:          str("secret-key"),
		previousSecretKeys: str("previous-secret-keys"),
		dryRun:             dryRun,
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
	if err != nil {
		clear(decodedSecret)
		return RotateKeyConfig{}, fmt.Errorf("invalid --secret-key: %w", err)
	}
	defer clear(decodedSecret)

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

	for i, prev := range prevKeys {
		decodedPrev, parseErr := sse.ParseSecretKey(prev)
		if parseErr != nil {
			clear(decodedPrev)
			return RotateKeyConfig{}, fmt.Errorf("invalid --previous-secret-keys entry %d: %w", i, parseErr)
		}
		same := len(decodedPrev) == len(decodedSecret) && subtle.ConstantTimeCompare(decodedPrev, decodedSecret) == 1
		clear(decodedPrev)
		if same {
			return RotateKeyConfig{}, errors.New("--secret-key must differ from every entry in --previous-secret-keys")
		}
	}

	return RotateKeyConfig{
		Dirs:               dirs,
		SecretKey:          secretKey,
		PreviousSecretKeys: prevKeys,
		DryRun:             flags.dryRun,
		Output:             outputFmt,
	}, nil
}

func newRotateKeyCmd() *cobra.Command {
	var flags rotateKeyFlagValues

	cmd := &cobra.Command{
		Use:   "rotate-key",
		Short: "Re-wrap stored SSE-S3 DEKs, S3 credentials, and webhook secrets offline onto a new master secret key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := ResolveRotateKeyConfig(cmd.Flags(), &flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			res, err := runOfflineRotateKey(cmd, cfg)
			if err != nil {
				if res.hasProgressOrFailures() {
					_ = renderEncryptionRotateResultTo(cmd.ErrOrStderr(), lookupEnv(cmd), cfg.Output, res)
				}
				return err
			}
			return renderEncryptionRotateResult(cmd, cfg.Output, res)
		},
	}

	flags.bind(cmd.Flags())
	return cmd
}

func runOfflineRotateKey(cmd *cobra.Command, cfg RotateKeyConfig) (encryptionRotateResult, error) {
	if err := cfg.Dirs.ValidateVersion(); err != nil {
		return encryptionRotateResult{}, err
	}
	dbPath := cfg.Dirs.DBPath()
	// Pre-flight check BEFORE opening SQLite or mutating any rows:
	// use Lstat so symlinks are refused cleanly without touching the target DB.
	info, err := os.Lstat(dbPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return encryptionRotateResult{}, fmt.Errorf("SQLite database not found at %s (check --data-dir / --db-dir)", dbPath)
		}
		return encryptionRotateResult{}, fmt.Errorf("stat SQLite database %s: %w", dbPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return encryptionRotateResult{}, fmt.Errorf("tighten SQLite file permissions: refusing to modify symlink %s", dbPath)
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return encryptionRotateResult{}, fmt.Errorf("SQLite database path %s is not a regular file", dbPath)
	}

	lock, err := layout.AcquireLock(cfg.Dirs.LockPath())
	if err != nil {
		return encryptionRotateResult{}, err
	}
	defer func() { _ = lock.Release() }()

	// Pre-flight check SQLite DB and any existing -wal/-shm sidecars BEFORE opening the DB:
	// 1. Validate all 3 paths without mutating modes (reject symlinks, non-regular files, and inaccessible files).
	// 2. On non-dry-run, tighten permissions before db.Open so permission failures abort before any commit.
	//    In --dry-run mode, skip chmod completely so dry-run stays strictly side-effect-free.
	if err := preflightOfflineSQLiteSidecars(dbPath, cfg.DryRun); err != nil {
		return encryptionRotateResult{}, err
	}
	if !cfg.DryRun {
		if err := tightenOfflineSQLiteSidecars(dbPath); err != nil {
			return encryptionRotateResult{}, err
		}
	}

	keyRing, err := sse.NewKeyRing(true, cfg.SecretKey, cfg.PreviousSecretKeys...)
	if err != nil {
		return encryptionRotateResult{}, fmt.Errorf("initialize encryption key ring: %w", err)
	}
	credCodec, err := s3auth.NewSecretCodec(true, cfg.SecretKey, cfg.PreviousSecretKeys...)
	if err != nil {
		return encryptionRotateResult{}, fmt.Errorf("initialize S3 credential codec: %w", err)
	}
	webhookCodec, err := webhook.NewSecretCodec(true, cfg.SecretKey, cfg.PreviousSecretKeys...)
	if err != nil {
		return encryptionRotateResult{}, fmt.Errorf("initialize webhook secret codec: %w", err)
	}

	dbURL := "sqlite://" + filepath.ToSlash(dbPath)
	if cfg.DryRun {
		dbURL += "?_pragma=query_only(1)"
	}
	database, err := db.Open(db.Config{
		URL:            dbURL,
		MaxConnections: 2,
	}, sqlite.Driver)
	if err != nil {
		return encryptionRotateResult{}, fmt.Errorf("open SQLite database: %w", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = database.Close()
			if !cfg.DryRun {
				_ = tightenOfflineSQLiteSidecars(dbPath)
			}
		}
	}()

	gate := sqlitex.NewWriterGate()
	rawRes, rotateErr := sse.RotateDatabaseKeysWithOptions(database.Context(cmd.Context()), gate, keyRing, credCodec, sse.RotateOptions{
		DryRun:       cfg.DryRun,
		WebhookCodec: webhookCodec,
	})
	out := encryptionRotateResult{
		RewrappedBlobs:       rawRes.RewrappedBlobs,
		RewrappedCredentials: rawRes.RewrappedCredentials,
		RewrappedWebhooks:    rawRes.RewrappedWebhooks,
		SkippedCurrent:       rawRes.SkippedCurrent,
		FailedBlobs:          rawRes.FailedBlobs,
		FailedCredentials:    rawRes.FailedCredentials,
		FailedWebhooks:       rawRes.FailedWebhooks,
		FailedBlobIDs:        rawRes.FailedBlobIDs,
		FailedCredentialIDs:  rawRes.FailedCredentialIDs,
		FailedWebhookNames:   rawRes.FailedWebhookNames,
		DryRun:               cfg.DryRun,
	}

	closed = true
	closeErr := database.Close()
	var tightenErr error
	if !cfg.DryRun {
		tightenErr = tightenOfflineSQLiteSidecars(dbPath)
	}

	if rotateErr != nil {
		if closeErr != nil {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Warning: failed to close SQLite database after partial rotation: %v\n", closeErr)
		}
		if tightenErr != nil {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Warning: failed to tighten SQLite file permissions after partial rotation: %v\n", tightenErr)
		}
		switch {
		case errors.Is(rotateErr, sse.ErrPartialRotation),
			errors.Is(rotateErr, sse.ErrDEKDecryptFailed),
			errors.Is(rotateErr, sse.ErrInvalidWrappedDEK),
			errors.Is(rotateErr, sse.ErrInvalidNoncePrefix),
			errors.Is(rotateErr, s3auth.ErrSecretDecrypt),
			errors.Is(rotateErr, s3auth.ErrInvalidSecretFormat),
			errors.Is(rotateErr, webhook.ErrSecretDecrypt),
			errors.Is(rotateErr, webhook.ErrInvalidSecretFormat):
			return out, fmt.Errorf(
				"unable to decrypt one or more stored keys with the configured --secret-key and --previous-secret-keys (%s)",
				formatPartialRotationSummary(out),
			)
		default:
			return out, rotateErr
		}
	}

	// Rotation succeeded and committed cleanly; NEVER return an error from post-commit
	// close or permission tightening, because exiting non-zero could mislead an operator
	// into restarting snowy serve with the old key after envelopes were irreversibly re-wrapped.
	if closeErr != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Warning: key rotation succeeded, but closing SQLite database returned an error: %v\n", closeErr)
	}
	if tightenErr != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Warning: key rotation succeeded, but tightening SQLite file permissions failed: %v\n", tightenErr)
	}

	return out, nil
}

func preflightOfflineSQLiteSidecars(dbPath string, dryRun bool) error {
	openFlag := os.O_RDWR
	if dryRun {
		openFlag = os.O_RDONLY
	}
	var errs []error
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		cleanPath := filepath.Clean(p)
		info, err := os.Lstat(cleanPath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			errs = append(errs, fmt.Errorf("stat %s: %w", cleanPath, err))
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			errs = append(errs, fmt.Errorf("refusing to modify symlink %s", cleanPath))
			continue
		}
		if !info.Mode().IsRegular() {
			errs = append(errs, fmt.Errorf("SQLite path %s is not a regular file", cleanPath))
			continue
		}
		f, openErr := os.OpenFile(cleanPath, openFlag, 0) //nolint:gosec // G304: operator-configured SQLite DB/sidecar path verified non-symlink above
		if openErr != nil {
			errs = append(errs, fmt.Errorf("open %s: %w", cleanPath, openErr))
			continue
		}
		_ = f.Close()
	}
	if len(errs) > 0 {
		return fmt.Errorf("pre-flight SQLite file check: %w", errors.Join(errs...))
	}
	return nil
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
