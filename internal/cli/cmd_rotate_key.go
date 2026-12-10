package cli

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/internal/audit"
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
	LogLevel           string
	LogFormat          string
	AuditLevel         string
	AuditLogPath       string
	AuditStdout        bool
}

type rotateKeyFlagValues struct {
	dataDir                string
	dbDir                  string
	casDir                 string
	bucketsDir             string
	backupDir              string
	masterKey              string
	masterKeyFile          string
	previousMasterKeys     string
	previousMasterKeysFile string
	dryRun                 bool
	output                 string
	logLevel               string
	logFormat              string
	auditLevel             string
	auditLogPath           string
	auditStdout            bool
}

func (f *rotateKeyFlagValues) bind(fs *pflag.FlagSet) {
	fs.StringVar(&f.dataDir, "data-dir", layout.DefaultDataDir, "Root data directory (SNOWY_SERVER_DATA_DIR)")
	fs.StringVar(&f.dbDir, "db-dir", "", "SQLite database directory override (SNOWY_SERVER_DB_DIR)")
	fs.StringVar(&f.casDir, "cas-dir", "", "CAS blob directory override (SNOWY_SERVER_CAS_DIR; unused by rotate-key)")
	fs.StringVar(&f.bucketsDir, "buckets-dir", "", "Filetree buckets directory override (SNOWY_SERVER_BUCKETS_DIR; unused by rotate-key)")
	fs.StringVar(&f.backupDir, "backup-dir", "", "SQLite backup directory override (SNOWY_SERVER_BACKUP_DIR; unused by rotate-key)")
	fs.StringVar(&f.masterKey, "master-key", "", "New persistent master encryption key (prefer --master-key-file or SNOWY_SERVER_MASTER_KEY_FILE over argv to avoid process-list exposure)")
	fs.StringVar(&f.masterKeyFile, "master-key-file", "", "Path to file containing new persistent master encryption key (SNOWY_SERVER_MASTER_KEY_FILE)")
	fs.StringVar(&f.previousMasterKeys, "previous-master-keys", "", "Comma-separated previous master encryption keys to re-wrap from (prefer --previous-master-keys-file or SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE over argv)")
	fs.StringVar(&f.previousMasterKeysFile, "previous-master-keys-file", "", "Path to file containing comma-separated previous master encryption keys (SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE)")
	fs.BoolVar(&f.dryRun, "dry-run", false, "Inspect and count rows that would be rotated without modifying SQLite")
	fs.StringVarP(&f.output, "output", "o", string(OutputTable), "Output format: table, json, or yaml (SNOWY_OUTPUT)")
	fs.StringVar(&f.logLevel, "log-level", DefaultLogLevel, "Diagnostic stderr log level: debug, info, warn, or error (SNOWY_SERVER_LOG_LEVEL)")
	fs.StringVar(&f.logFormat, "log-format", bootstrap.LogFormatJSON, "Diagnostic stderr log format: json or text (SNOWY_SERVER_LOG_FORMAT)")
	fs.StringVar(&f.auditLevel, "audit-level", "", "Audit log scope: off, control, mutations, or all (SNOWY_SERVER_AUDIT_LEVEL)")
	fs.StringVar(&f.auditLogPath, "audit-log-path", "", "Dedicated JSONL audit log file path for recording the key rotation event (SNOWY_SERVER_AUDIT_LOG_PATH)")
	fs.BoolVar(&f.auditStdout, "audit-stdout", false, "Emit key rotation system_mutation audit JSONL event to stdout (SNOWY_SERVER_AUDIT_STDOUT)")
}

// ResolveRotateKeyConfigFromFlags reads parsed flag values from fs and resolves
// `snowy rotate-key` configuration in strict flag > env > *_FILE > default order.
func ResolveRotateKeyConfigFromFlags(fs *pflag.FlagSet, lookup func(string) (string, bool)) (RotateKeyConfig, error) {
	str := func(name string) string {
		v, _ := fs.GetString(name)
		return v
	}
	dryRun, _ := fs.GetBool("dry-run")
	auditStdout, _ := fs.GetBool("audit-stdout")
	flags := rotateKeyFlagValues{
		dataDir:                str("data-dir"),
		dbDir:                  str("db-dir"),
		casDir:                 str("cas-dir"),
		bucketsDir:             str("buckets-dir"),
		backupDir:              str("backup-dir"),
		masterKey:              str("master-key"),
		masterKeyFile:          str("master-key-file"),
		previousMasterKeys:     str("previous-master-keys"),
		previousMasterKeysFile: str("previous-master-keys-file"),
		dryRun:                 dryRun,
		output:                 str("output"),
		logLevel:               str("log-level"),
		logFormat:              str("log-format"),
		auditLevel:             str("audit-level"),
		auditLogPath:           str("audit-log-path"),
		auditStdout:            auditStdout,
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

	if err := rejectLegacyMasterKeyEnvVars(lookup, true); err != nil {
		return RotateKeyConfig{}, err
	}

	secretKey, err := resolveOptionalSecretFlag(
		fs, lookup,
		"master-key", "master-key-file",
		"SNOWY_SERVER_MASTER_KEY",
		flags.masterKey, flags.masterKeyFile,
	)
	if err != nil {
		return RotateKeyConfig{}, err
	}
	if strings.TrimSpace(secretKey) == "" {
		return RotateKeyConfig{}, errors.New("--master-key (or --master-key-file / SNOWY_SERVER_MASTER_KEY / *_FILE) is required")
	}
	decodedSecret, err := sse.ParseSecretKey(secretKey)
	if err != nil {
		clear(decodedSecret)
		return RotateKeyConfig{}, fmt.Errorf("invalid --master-key: %w", err)
	}
	defer clear(decodedSecret)

	rawPrev, err := resolveOptionalSecretFlag(
		fs, lookup,
		"previous-master-keys", "previous-master-keys-file",
		"SNOWY_SERVER_PREVIOUS_MASTER_KEYS",
		flags.previousMasterKeys, flags.previousMasterKeysFile,
	)
	if err != nil {
		return RotateKeyConfig{}, err
	}
	prevKeys, err := sse.ParseSecretKeyList(rawPrev)
	if err != nil {
		return RotateKeyConfig{}, fmt.Errorf("invalid --previous-master-keys: %w", err)
	}
	if len(prevKeys) == 0 {
		return RotateKeyConfig{}, errors.New("--previous-master-keys (or --previous-master-keys-file / SNOWY_SERVER_PREVIOUS_MASTER_KEYS / *_FILE) is required")
	}

	for i, prev := range prevKeys {
		decodedPrev, parseErr := sse.ParseSecretKey(prev)
		if parseErr != nil {
			clear(decodedPrev)
			return RotateKeyConfig{}, fmt.Errorf("invalid --previous-master-keys entry %d: %w", i, parseErr)
		}
		same := len(decodedPrev) == len(decodedSecret) && subtle.ConstantTimeCompare(decodedPrev, decodedSecret) == 1
		clear(decodedPrev)
		if same {
			return RotateKeyConfig{}, errors.New("--master-key must differ from every entry in --previous-master-keys")
		}
	}

	rawLogLevel, _, err := resolveStringFlag(fs, lookup, "log-level", "SNOWY_SERVER_LOG_LEVEL", flags.logLevel, DefaultLogLevel, false)
	if err != nil {
		return RotateKeyConfig{}, err
	}
	_, logLevel, err := bootstrap.ParseLogLevel(rawLogLevel)
	if err != nil {
		return RotateKeyConfig{}, err
	}
	rawLogFormat, _, err := resolveStringFlag(fs, lookup, "log-format", "SNOWY_SERVER_LOG_FORMAT", flags.logFormat, bootstrap.LogFormatJSON, false)
	if err != nil {
		return RotateKeyConfig{}, err
	}
	logFormat, err := bootstrap.ParseLogFormat(rawLogFormat, false)
	if err != nil {
		return RotateKeyConfig{}, err
	}
	rawAuditLogPath, _, err := resolveStringFlag(fs, lookup, "audit-log-path", "SNOWY_SERVER_AUDIT_LOG_PATH", flags.auditLogPath, "", false)
	if err != nil {
		return RotateKeyConfig{}, err
	}
	auditLogPath := strings.TrimSpace(rawAuditLogPath)
	auditStdout, _, err := resolveBoolFlag(fs, lookup, "audit-stdout", "SNOWY_SERVER_AUDIT_STDOUT", flags.auditStdout, false)
	if err != nil {
		return RotateKeyConfig{}, err
	}
	defaultAuditLevel := string(audit.LevelOff)
	if auditLogPath != "" || auditStdout {
		defaultAuditLevel = string(audit.LevelMutations)
	}
	rawAuditLevel, _, err := resolveStringFlag(fs, lookup, "audit-level", "SNOWY_SERVER_AUDIT_LEVEL", flags.auditLevel, defaultAuditLevel, false)
	if err != nil {
		return RotateKeyConfig{}, err
	}
	auditLevel, err := audit.ParseLevel(rawAuditLevel)
	if err != nil {
		return RotateKeyConfig{}, err
	}

	return RotateKeyConfig{
		Dirs:               dirs,
		SecretKey:          secretKey,
		PreviousSecretKeys: prevKeys,
		DryRun:             flags.dryRun,
		Output:             outputFmt,
		LogLevel:           logLevel,
		LogFormat:          logFormat,
		AuditLevel:         string(auditLevel),
		AuditLogPath:       auditLogPath,
		AuditStdout:        auditStdout,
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
			auditToStdout := cfg.AuditLevel != string(audit.LevelOff) && (cfg.AuditLogPath == "" || cfg.AuditStdout)
			res, err := runOfflineRotateKey(cmd, cfg)
			if err != nil {
				if res.hasProgressOrFailures() {
					_ = renderEncryptionRotateResultTo(cmd.ErrOrStderr(), lookupEnv(cmd), cfg.Output, res)
				}
				return err
			}
			if auditToStdout {
				if cfg.LogFormat != bootstrap.LogFormatJSON {
					return renderEncryptionRotateResultTo(cmd.ErrOrStderr(), lookupEnv(cmd), cfg.Output, res)
				}
				return nil
			}
			return renderEncryptionRotateResult(cmd, cfg.Output, res)
		},
	}

	flags.bind(cmd.Flags())
	return cmd
}

func newRotateRunID() string {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("rotate-%d", time.Now().UTC().UnixNano())
	}
	return "rotate-" + hex.EncodeToString(raw[:])
}

func buildOfflineRotateLoggerAndAudit(cmd *cobra.Command, cfg RotateKeyConfig) (*slog.Logger, *audit.Dispatcher, error) {
	logger, _, _, err := bootstrap.ResolveLogger(bootstrap.LogConfig{
		Level:  cfg.LogLevel,
		Format: cfg.LogFormat,
		Writer: cmd.ErrOrStderr(),
	})
	if err != nil {
		return nil, nil, err
	}
	if cfg.AuditLevel == string(audit.LevelOff) {
		return logger, nil, nil
	}

	var sinks []audit.Sink
	if cfg.AuditLogPath != "" {
		fileSink, sinkErr := audit.NewRotatingFileSink(audit.DefaultFileSinkOptions(cfg.AuditLogPath))
		if sinkErr != nil {
			return nil, nil, fmt.Errorf("init audit file sink: %w", sinkErr)
		}
		sinks = append(sinks, fileSink)
		if cfg.AuditStdout {
			sinks = append(sinks, audit.NewStdoutSink(cmd.OutOrStdout()))
		}
	} else {
		sinks = append(sinks, audit.NewStdoutSink(cmd.OutOrStdout()))
	}

	disp, err := audit.NewDispatcher(audit.Config{
		Level:  audit.Level(cfg.AuditLevel),
		Mode:   audit.ModeBestEffort,
		Sinks:  sinks,
		Logger: logger,
	})
	if err != nil {
		for _, s := range sinks {
			_ = s.Close()
		}
		return nil, nil, err
	}
	return logger, disp, nil
}

func runOfflineRotateKey(cmd *cobra.Command, cfg RotateKeyConfig) (out encryptionRotateResult, retErr error) {
	start := time.Now()
	runID := newRotateRunID()
	logger, auditDisp, err := buildOfflineRotateLoggerAndAudit(cmd, cfg)
	if err != nil {
		return encryptionRotateResult{}, err
	}
	if auditDisp != nil {
		defer func() { _ = auditDisp.Close() }()
	}
	ctx := cmd.Context()
	defer func() {
		if cfg.DryRun {
			return
		}
		durationMS := time.Since(start).Milliseconds()
		var errCode string
		if retErr != nil {
			errCode = "RotateKeyFailed"
			logger.ErrorContext(ctx, "offline key rotation failed",
				"run_id", runID,
				"rewrapped_blobs", out.RewrappedBlobs,
				"rewrapped_credentials", out.RewrappedCredentials,
				"rewrapped_webhooks", out.RewrappedWebhooks,
				"failed_blobs", out.FailedBlobs,
				"failed_credentials", out.FailedCredentials,
				"failed_webhooks", out.FailedWebhooks,
				"duration_ms", durationMS,
				"error", retErr,
			)
		} else {
			logger.InfoContext(ctx, "offline key rotation completed",
				"run_id", runID,
				"rewrapped_blobs", out.RewrappedBlobs,
				"rewrapped_credentials", out.RewrappedCredentials,
				"rewrapped_webhooks", out.RewrappedWebhooks,
				"skipped_current", out.SkippedCurrent,
				"duration_ms", durationMS,
			)
		}
		if auditDisp != nil && auditDisp.ShouldAudit(audit.CategorySystemMutation) {
			if outErr := auditDisp.EmitOutcome(ctx, audit.Event{
				RunID:        runID,
				Category:     audit.CategorySystemMutation,
				Action:       "Encryption.RotateKey",
				Actor:        audit.Actor{AuthType: audit.AuthTypeSystem},
				ResourceType: "encryption",
				ResourceID:   "master-key",
				DurationMS:   durationMS,
				ErrorCode:    errCode,
			}); outErr != nil {
				logger.WarnContext(ctx, "offline key rotation audit outcome failed", "run_id", runID, "error", outErr)
			}
		}
	}()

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
	out = encryptionRotateResult{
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
				"unable to decrypt one or more stored keys with the configured --master-key and --previous-master-keys (%s)",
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
