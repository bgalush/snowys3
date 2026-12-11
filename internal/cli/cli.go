package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/build"
	"github.com/bgalush/snowys3/internal/restore"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

const (
	groupServer    = "server"
	groupAuth      = "auth"
	groupControl   = "control"
	groupS3        = "s3"
	groupUtilities = "utilities"
)

type envLookupCtxKey struct{}

// WithEnvLookup binds a custom environment lookup function to ctx for
// parallel in-process CLI tests without mutating process globals.
func WithEnvLookup(ctx context.Context, lookup func(string) (string, bool)) context.Context {
	if lookup == nil {
		return ctx
	}
	return context.WithValue(ctx, envLookupCtxKey{}, envLookup(lookup))
}

// lookupEnv returns the isolated envLookup bound to cmd's context via
// WithEnvLookup, or nil when running against the default host process
// environment (allowing ProfilesPath to fall back to os.UserConfigDir).
func lookupEnv(cmd *cobra.Command) envLookup {
	if cmd != nil && cmd.Context() != nil {
		if fn, ok := cmd.Context().Value(envLookupCtxKey{}).(envLookup); ok && fn != nil {
			return fn
		}
	}
	return nil
}

func lookupEnvFromContext(ctx context.Context) envLookup {
	if ctx != nil {
		if fn, ok := ctx.Value(envLookupCtxKey{}).(envLookup); ok && fn != nil {
			return fn
		}
	}
	return nil
}

var (
	testServerDefaultsMu sync.RWMutex
	testServerDefaultsFn func(*server.Config)
)

// SetTestServerDefaults registers a test-only mutator applied to server.Config
// constructed by `snowy serve`. It must only be called from test binaries (e.g.
// TestMain) and is never wired to CLI flags or production environment variables.
// When SetTestServerDefaults is not called (the default in production binaries
// such as cmd/snowy), applyTestServerDefaults is a no-op and all production
// defaults (bcrypt cost 12, fsync enabled, graceful shutdown backups, and
// background workers) remain intact.
func SetTestServerDefaults(fn func(*server.Config)) {
	testServerDefaultsMu.Lock()
	testServerDefaultsFn = fn
	testServerDefaultsMu.Unlock()
}

func applyTestServerDefaults(cfg *server.Config) {
	testServerDefaultsMu.RLock()
	fn := testServerDefaultsFn
	testServerDefaultsMu.RUnlock()
	if fn != nil {
		fn(cfg)
	}
}

// Execute runs the SnowyS3 CLI with explicit args and stdio streams and returns the process exit code.
func Execute(args []string, in io.Reader, out, errOut io.Writer) int {
	return ExecuteContext(context.Background(), args, in, out, errOut)
}

// ExecuteContext runs the SnowyS3 CLI under ctx and returns a structured process exit code.
func ExecuteContext(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) int {
	root := NewRootCmd(in, out, errOut)
	root.SetArgs(args)
	executed, err := root.ExecuteContextC(ctx)
	if err != nil {
		errFmt := requestedErrorOutputFormat(executed, args, lookupEnvFromContext(ctx))
		return writeErrorOutput(errOut, errFmt, err)
	}
	return ExitOK
}

// NewRootCmd constructs the Cobra command tree without global os.Args or os.Exit side effects.
func NewRootCmd(in io.Reader, out, errOut io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:   "snowy",
		Short: "SnowyS3 S3-compatible object storage server and CLI",
		Long: "SnowyS3 is a single-node, S3-compatible object storage server and Vault-style CLI.\n\n" +
			"Host commands (serve, restore, encryption rotate --offline, audit hash) operate locally.\n" +
			"Control-Plane commands authenticate with Bearer tokens via --addr/--token or profiles.yaml.\n" +
			"S3 Data-Plane commands under `snowy s3` authenticate with S3 SigV4 access keys.",
		Example: "  # Start an ephemeral local dev server\n" +
			"  snowy serve --dev\n\n" +
			"  # Log in, create a bucket, and upload an object\n" +
			"  snowy login --addr http://127.0.0.1:9000 --username admin\n" +
			"  snowy bucket create backups --type cas\n" +
			"  snowy key create cli --save\n" +
			"  snowy s3 cp ./archive.tar.gz s3://backups/archive.tar.gz",
		Version:       formatVersionLine(),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetVersionTemplate("{{.Version}}\n")
	root.SetUsageTemplate(strings.ReplaceAll(
		root.UsageTemplate(),
		"{{rpad .Name .NamePadding }} {{.Short}}",
		"{{rpad .Name .NamePadding }}  {{.Short}}",
	))
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(errOut)

	root.AddGroup(
		&cobra.Group{ID: groupServer, Title: "Server & Maintenance:"},
		&cobra.Group{ID: groupAuth, Title: "Auth & Profiles:"},
		&cobra.Group{ID: groupControl, Title: "Control Plane:"},
		&cobra.Group{ID: groupS3, Title: "S3 Data Plane:"},
		&cobra.Group{ID: groupUtilities, Title: "Utilities:"},
	)
	root.SetHelpCommandGroupID(groupUtilities)

	addGrouped := func(groupID string, cmds ...*cobra.Command) {
		for _, c := range cmds {
			c.GroupID = groupID
			root.AddCommand(c)
		}
	}

	addGrouped(groupServer,
		newServeCmd(),
		newRestoreCmd(),
		newHealthcheckCmd(),
		newEncryptionCmd(),
		newAuditCmd(),
	)
	addGrouped(groupAuth,
		newInitCmd(),
		newLoginCmd(),
		newLogoutCmd(),
		newWhoamiCmd(),
		newProfileCmd(),
	)
	addGrouped(groupControl,
		newStatusCmd(),
		newMetricsCmd(),
		newOpenAPICmd(),
		newBucketCmd(),
		newUserCmd(),
		newKeyCmd(),
		newTokenCmd(),
		newBackupCmd(),
		newWebhookCmd(),
	)
	addGrouped(groupS3,
		newS3Cmd(),
	)
	addGrouped(groupUtilities,
		newCompletionCmd(),
		newVersionCmd(),
	)
	return root
}

func formatVersionLine() string {
	return fmt.Sprintf("snowy %s (%s, %s)", build.Version, build.Commit, build.Date)
}

type versionOutput struct {
	Version string `json:"version" yaml:"version"`
	Commit  string `json:"commit" yaml:"commit"`
	Date    string `json:"date" yaml:"date"`
}

func newVersionCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "version",
		Short: "Print version, commit, and build date",
		Long:  "Print the SnowyS3 binary version, Git commit hash, and build timestamp.",
		Example: "  snowy version\n" +
			"  snowy version -q\n" +
			"  snowy version -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := resolveCmdOutputFormat(cmd)
			if err != nil {
				return err
			}
			quiet, err := resolveCmdQuiet(cmd)
			if err != nil {
				return err
			}
			if format != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), format, versionOutput{
					Version: build.Version,
					Commit:  build.Commit,
					Date:    build.Date,
				})
			}
			if quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), build.Version)
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), formatVersionLine())
			return err
		},
	}
	bindOutputAndQuietFlags(cmd, false)
	return cmd
}

func newServeCmd() *cobra.Command {
	var flags serveFlagValues

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the SnowyS3 server",
		Long: "Start the single-port SnowyS3 HTTP(S) server hosting the S3 data plane on / and\n" +
			"the Control-Plane API and health probes under /snowy.\n\n" +
			"Every flag maps 1:1 to a SNOWY_SERVER_<FLAG_NAME> environment variable (flags\n" +
			"override env vars, which override defaults). Secret flags also accept --*-file\n" +
			"and *_FILE variants. Send SIGHUP to reopen audit log files and reload TLS certs.",
		Example: "  # Ephemeral local development server (in-memory buckets, dev admin)\n" +
			"  snowy serve --dev\n\n" +
			"  # Production server with persistent data directory and file-backed master key\n" +
			"  snowy serve --listen 0.0.0.0:9000 --data-dir /var/lib/snowy \\\n" +
			"    --master-key-file /run/secrets/snowy-master-key",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := ResolveServeConfig(cmd.Flags(), &flags, lookupEnv(cmd))
			if err != nil {
				return usageError(err.Error())
			}

			dataDir := cfg.Storage.DataDir
			if cfg.Dev && !cfg.DataDirExplicit {
				tmpDir, err := os.MkdirTemp("", "snowy-dev-*")
				if err != nil {
					return fmt.Errorf("create temp data dir: %w", err)
				}
				defer func() { _ = os.RemoveAll(tmpDir) }()
				dataDir = tmpDir
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			srvCfg := buildServeServerConfig(cfg, dataDir, cmd.OutOrStdout(), cmd.ErrOrStderr())
			applyTestServerDefaults(&srvCfg)
			srv, err := server.New(ctx, srvCfg)
			if err != nil {
				return err
			}

			ln, err := net.Listen("tcp", cfg.HTTP.ListenAddr)
			if err != nil {
				_ = srv.Close()
				return err
			}

			stopSIGHUP := startSIGHUPReopen(ctx, srv.Reload, srv.Logger)
			defer stopSIGHUP()

			if cfg.Telemetry.LogFormat != bootstrap.LogFormatJSON {
				scheme := "http"
				if srv.TLSEnabled() {
					scheme = "https"
				}
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "SnowyS3 listening on %s://%s (control plane: %s://%s/snowy)\n", scheme, ln.Addr(), scheme, ln.Addr())
			}
			return srv.ServeListener(ctx, ln)
		},
	}

	flags.bind(cmd.Flags())
	registerServeFlagCompletions(cmd)
	cmd.SetUsageFunc(renderServeUsage)
	return cmd
}

func registerServeFlagCompletions(cmd *cobra.Command) {
	_ = cmd.RegisterFlagCompletionFunc("default-bucket-type", completeBucketTypes)
	_ = cmd.RegisterFlagCompletionFunc("log-level", completeLogLevels)
	_ = cmd.RegisterFlagCompletionFunc("log-format", completeLogFormats)
	_ = cmd.RegisterFlagCompletionFunc("audit-level", completeAuditLevels)
	_ = cmd.RegisterFlagCompletionFunc("audit-mode", completeAuditModes)
	_ = cmd.RegisterFlagCompletionFunc("audit-redact-pii", completeAuditRedactPII)

	for _, dirFlag := range []string{"data-dir", "db-dir", "cas-dir", "buckets-dir", "backup-dir", "vectors-dir"} {
		_ = cmd.MarkFlagDirname(dirFlag)
	}
	_ = cmd.MarkFlagFilename("tls-cert", "pem", "crt", "cer")
	_ = cmd.MarkFlagFilename("tls-key", "pem", "key")
	for _, fileFlag := range []string{
		"master-key-file",
		"previous-master-keys-file",
		"bootstrap-admin-password-file",
		"otel-headers-file",
		"audit-log-path",
		"audit-webhook-secret-file",
		"audit-webhook-token-file",
	} {
		_ = cmd.MarkFlagFilename(fileFlag)
	}
	registerNoFileFlagCompletions(cmd,
		"listen",
		"worker-concurrency",
		"watch",
		"master-key",
		"previous-master-keys",
		"bootstrap-admin-username",
		"bootstrap-admin-password",
		"memory-max-bytes",
		"disk-max-bytes",
		"disk-min-free-bytes",
		"default-bucket-max-bytes",
		"default-bucket-max-objects",
		"multipart-ttl",
		"scrubber-interval",
		"scrubber-budget",
		"backup-interval",
		"backup-retention",
		"lifecycle-interval",
		"s3-domain",
		"website-domain",
		"website-custom-domains",
		"public-url",
		"allowed-hosts",
		"trusted-proxies",
		"hsts-max-age",
		"shutdown-timeout",
		"shutdown-backup-timeout",
		"otel-endpoint",
		"otel-service-name",
		"otel-sample-ratio",
		"otel-headers",
		"audit-log-max-size",
		"audit-log-max-backups",
		"audit-log-max-age",
		"webhook-allowed-cidrs",
		"webhook-timeout",
		"webhook-queue-size",
		"webhook-concurrency",
		"audit-webhook-url",
		"audit-webhook-secret",
		"audit-webhook-token",
		"audit-webhook-batch-size",
		"audit-webhook-flush-interval",
	)
}

func renderServeUsage(cmd *cobra.Command) error {
	out := cmd.OutOrStderr()
	if _, err := fmt.Fprintf(out, "Usage:\n  %s\n", cmd.UseLine()); err != nil {
		return err
	}
	if cmd.HasExample() {
		if _, err := fmt.Fprintf(out, "\nExamples:\n%s\n", cmd.Example); err != nil {
			return err
		}
	}

	seen := make(map[string]bool)
	for _, sec := range serveFlagSections {
		secFS := pflag.NewFlagSet(sec.Title, pflag.ContinueOnError)
		secFS.SortFlags = false
		for _, name := range sec.Flags {
			f := cmd.Flags().Lookup(name)
			if f == nil || f.Hidden {
				continue
			}
			secFS.AddFlag(f)
			seen[name] = true
		}
		if secFS.HasAvailableFlags() {
			if _, err := fmt.Fprintf(out, "\n%s:\n%s", sec.Title, secFS.FlagUsages()); err != nil {
				return err
			}
		}
	}

	otherFS := pflag.NewFlagSet("other", pflag.ContinueOnError)
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if !f.Hidden && !seen[f.Name] {
			otherFS.AddFlag(f)
		}
	})
	if otherFS.HasAvailableFlags() {
		if _, err := fmt.Fprintf(out, "\nOther Flags:\n%s", otherFS.FlagUsages()); err != nil {
			return err
		}
	}
	return nil
}

func buildServeServerConfig(cfg ServeConfig, dataDir string, out, errOut io.Writer) server.Config {
	return cfg.ToServerConfig(dataDir, out, errOut)
}

func newRestoreCmd() *cobra.Command {
	var flags restoreFlagValues

	cmd := &cobra.Command{
		Use:   "restore <snapshot-file>",
		Short: "Restore SQLite metadata from an offline snapshot",
		Long: "Validate, migrate, and reconcile a SQLite metadata snapshot against on-disk CAS\n" +
			"and filetree storage before atomically replacing db/snowy.sqlite.\n\n" +
			"Stop `snowy serve` before running restore; the command acquires the exclusive\n" +
			"db/snowy.lock and backs up any existing database before swapping.",
		Example: "  # Restore from a snapshot into /var/lib/snowy\n" +
			"  snowy restore ./snowy-20261205T140000Z.sqlite --data-dir /var/lib/snowy -y\n\n" +
			"  # Restore with audit log written to file and JSON summary on stdout\n" +
			"  snowy restore ./snap.sqlite --data-dir /var/lib/snowy \\\n" +
			"    --audit-log-path /var/log/snowy/audit.jsonl -o json -y",
		Args: cobra.ExactArgs(1),
		ValidArgsFunction: func(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			return []string{"sqlite", "db"}, cobra.ShellCompDirectiveFilterFileExt
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRestoreCmd(cmd, &flags, args[0])
		},
	}

	flags.bind(cmd.Flags())
	bindOutputAndQuietFlags(cmd, false)
	_ = cmd.RegisterFlagCompletionFunc("log-level", completeLogLevels)
	_ = cmd.RegisterFlagCompletionFunc("log-format", completeLogFormats)
	_ = cmd.RegisterFlagCompletionFunc("audit-level", completeAuditLevels)
	for _, dirFlag := range []string{"data-dir", "db-dir", "cas-dir", "buckets-dir", "backup-dir", "vectors-dir"} {
		_ = cmd.MarkFlagDirname(dirFlag)
	}
	_ = cmd.MarkFlagFilename("audit-log-path")
	return cmd
}

func runRestoreCmd(cmd *cobra.Command, flags *restoreFlagValues, snapshotFile string) error {
	outFmt, err := resolveCmdOutputFormat(cmd)
	if err != nil {
		return err
	}
	cfg, err := ResolveRestoreConfig(cmd.Flags(), flags, snapshotFile, lookupEnv(cmd))
	if err != nil {
		return usageError(err.Error())
	}
	if err := validateOfflineStructuredAuditOutput(outFmt, cfg.AuditLevel, cfg.AuditLogPath, cfg.AuditStdout); err != nil {
		return err
	}
	if err := validateRestoreSnapshotFile(cfg.SnapshotFile); err != nil {
		return err
	}

	prompt := fmt.Sprintf("Restore database %s from snapshot %s?", cfg.Dirs.DBPath(), cfg.SnapshotFile)
	if err := ConfirmDestructive(cmd, cfg.Yes, prompt); err != nil {
		return err
	}

	if err := cfg.Dirs.EnsureDBDir(); err != nil {
		return err
	}
	lock, err := layout.AcquireLock(cfg.Dirs.LockPath())
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	logger, _, _, err := bootstrap.ResolveLogger(bootstrap.LogConfig{
		Level:  cfg.LogLevel,
		Format: cfg.LogFormat,
		Writer: cmd.ErrOrStderr(),
	})
	if err != nil {
		return err
	}

	auditDisp, auditToStdout, err := buildOfflineAuditDispatcher(cmd, cfg.AuditLevel, cfg.AuditLogPath, cfg.AuditStdout, "", logger)
	if err != nil {
		return err
	}
	if auditDisp != nil {
		defer func() { _ = auditDisp.Close() }()
	}

	summary, err := restore.Run(cmd.Context(), restore.Options{
		SnapshotFile: cfg.SnapshotFile,
		Dirs:         cfg.Dirs,
		LockHeld:     true,
		Logger:       logger,
		Audit:        auditDisp,
	})
	if err != nil {
		return err
	}
	return renderRestoreSummary(cmd, cfg, outFmt, auditToStdout, summary)
}

func validateRestoreSnapshotFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat snapshot %s: %w", path, err)
	}
	if info.IsDir() {
		return usageErrorf("snapshot path %s is a directory", path)
	}
	return nil
}

func validateOfflineStructuredAuditOutput(outFmt OutputFormat, auditLevel, auditLogPath string, auditStdout bool) error {
	auditToStdout := auditLevel != string(audit.LevelOff) && (auditLogPath == "" || auditStdout)
	if auditToStdout && outFmt != OutputTable {
		return usageErrorf("cannot combine -o %s with stdout audit logging; pass --audit-log-path to write audit events to a file instead", outFmt)
	}
	return nil
}

type offlineAuditEnvOptions struct {
	mode       audit.Mode
	redactPII  audit.RedactPII
	masterKey  []byte
	maxSize    int64
	maxBackups int
	maxAge     time.Duration
	compress   bool
}

func resolveOfflineAuditEnvOptions(lookup envLookup, masterKeyRaw string) (offlineAuditEnvOptions, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	opts := offlineAuditEnvOptions{
		mode:       audit.ModeBestEffort,
		redactPII:  audit.RedactNone,
		maxSize:    audit.DefaultMaxSizeBytes,
		maxBackups: audit.DefaultMaxBackups,
		maxAge:     audit.DefaultMaxAge,
		compress:   DefaultAuditLogCompress,
	}
	if err := applyOfflineAuditRotationEnv(&opts, lookup); err != nil {
		return offlineAuditEnvOptions{}, err
	}
	if err := applyOfflineAuditPolicyEnv(&opts, lookup, masterKeyRaw); err != nil {
		return offlineAuditEnvOptions{}, err
	}
	return opts, nil
}

func applyOfflineAuditRotationEnv(opts *offlineAuditEnvOptions, lookup envLookup) error {
	if v, ok := lookup("SNOWY_SERVER_AUDIT_LOG_MAX_SIZE"); ok && strings.TrimSpace(v) != "" {
		parsed, err := ParseByteSize(v)
		if err != nil {
			return usageErrorf("invalid SNOWY_SERVER_AUDIT_LOG_MAX_SIZE %q: %v", v, err)
		}
		opts.maxSize = parsed
	}
	if v, ok := lookup("SNOWY_SERVER_AUDIT_LOG_MAX_BACKUPS"); ok && strings.TrimSpace(v) != "" {
		parsed, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || parsed < 0 {
			return usageErrorf("invalid SNOWY_SERVER_AUDIT_LOG_MAX_BACKUPS %q: must be >= 0", v)
		}
		opts.maxBackups = parsed
	}
	if v, ok := lookup("SNOWY_SERVER_AUDIT_LOG_MAX_AGE"); ok && strings.TrimSpace(v) != "" {
		parsed, err := ParseDuration(v)
		if err != nil {
			return usageErrorf("invalid SNOWY_SERVER_AUDIT_LOG_MAX_AGE %q: %v", v, err)
		}
		opts.maxAge = parsed
	}
	if v, ok := lookup("SNOWY_SERVER_AUDIT_LOG_COMPRESS"); ok && strings.TrimSpace(v) != "" {
		parsed, err := parseBoolValue("SNOWY_SERVER_AUDIT_LOG_COMPRESS", v)
		if err != nil {
			return usageError(err.Error())
		}
		opts.compress = parsed
	}
	return nil
}

func applyOfflineAuditPolicyEnv(opts *offlineAuditEnvOptions, lookup envLookup, masterKeyRaw string) error {
	if v, ok := lookup("SNOWY_SERVER_AUDIT_MODE"); ok && strings.TrimSpace(v) != "" {
		parsed, err := audit.ParseMode(v)
		if err != nil {
			return usageError(err.Error())
		}
		opts.mode = parsed
	}
	if v, ok := lookup("SNOWY_SERVER_AUDIT_REDACT_PII"); ok && strings.TrimSpace(v) != "" {
		parsed, err := audit.ParseRedactPII(v)
		if err != nil {
			return usageError(err.Error())
		}
		opts.redactPII = parsed
	}
	if opts.redactPII == audit.RedactHMAC {
		decoded, err := resolveOfflineAuditMasterKey(lookup, masterKeyRaw)
		if err != nil {
			return err
		}
		opts.masterKey = decoded
	}
	return nil
}

func resolveOfflineAuditMasterKey(lookup envLookup, masterKeyRaw string) ([]byte, error) {
	raw := strings.TrimSpace(masterKeyRaw)
	if raw == "" {
		if v, ok := lookup("SNOWY_SERVER_MASTER_KEY"); ok && strings.TrimSpace(v) != "" {
			raw = strings.TrimSpace(v)
		} else if path, ok := lookup("SNOWY_SERVER_MASTER_KEY_FILE"); ok && strings.TrimSpace(path) != "" {
			loaded, err := readSecretKeyFile("SNOWY_SERVER_MASTER_KEY_FILE", path)
			if err != nil {
				return nil, err
			}
			raw = loaded
		}
	}
	if raw == "" {
		return nil, usageErrorf("SNOWY_SERVER_AUDIT_REDACT_PII=hmac requires SNOWY_SERVER_MASTER_KEY or SNOWY_SERVER_MASTER_KEY_FILE: %v", audit.ErrMissingMasterKey)
	}
	decoded, err := sse.ParseSecretKey(raw)
	if err != nil {
		clear(decoded)
		return nil, usageErrorf("invalid master key for SNOWY_SERVER_AUDIT_REDACT_PII=hmac: %v", err)
	}
	return decoded, nil
}

func buildOfflineAuditDispatcher(cmd *cobra.Command, auditLevel, auditLogPath string, auditStdout bool, masterKeyRaw string, logger *slog.Logger) (*audit.Dispatcher, bool, error) {
	if auditLevel == string(audit.LevelOff) {
		return nil, false, nil
	}
	envOpts, err := resolveOfflineAuditEnvOptions(lookupEnv(cmd), masterKeyRaw)
	if err != nil {
		return nil, false, err
	}
	defer clear(envOpts.masterKey)

	var sinks []audit.Sink
	auditToStdout := false
	if auditLogPath != "" {
		fileOpts := audit.DefaultFileSinkOptions(auditLogPath)
		fileOpts.MaxSizeBytes = envOpts.maxSize
		fileOpts.MaxBackups = envOpts.maxBackups
		fileOpts.MaxAge = envOpts.maxAge
		fileOpts.Compress = envOpts.compress
		fileSink, sinkErr := audit.NewRotatingFileSink(fileOpts)
		if sinkErr != nil {
			return nil, false, fmt.Errorf("init audit file sink: %w", sinkErr)
		}
		sinks = append(sinks, fileSink)
		if auditStdout {
			sinks = append(sinks, audit.NewStdoutSink(cmd.OutOrStdout()))
			auditToStdout = true
		}
	} else {
		sinks = append(sinks, audit.NewStdoutSink(cmd.OutOrStdout()))
		auditToStdout = true
	}
	disp, err := audit.NewDispatcher(audit.Config{
		Level:     audit.Level(auditLevel),
		Mode:      envOpts.mode,
		RedactPII: envOpts.redactPII,
		MasterKey: envOpts.masterKey,
		Sinks:     sinks,
		Logger:    logger,
	})
	if err != nil {
		for _, s := range sinks {
			_ = s.Close()
		}
		return nil, false, err
	}
	return disp, auditToStdout, nil
}

func renderRestoreSummary(cmd *cobra.Command, cfg RestoreConfig, outFmt OutputFormat, auditToStdout bool, summary restore.Summary) error {
	quiet, err := resolveCmdQuiet(cmd)
	if err != nil {
		return err
	}
	if auditToStdout {
		if cfg.LogFormat == bootstrap.LogFormatJSON || quiet {
			return nil
		}
		return renderRestoreTable(cmd.ErrOrStderr(), lookupEnv(cmd), summary)
	}
	if outFmt != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), outFmt, summary)
	}
	if quiet {
		return nil
	}
	return renderRestoreTable(cmd.OutOrStdout(), lookupEnv(cmd), summary)
}

func renderRestoreTable(w io.Writer, lookup envLookup, summary restore.Summary) error {
	runID := summary.RunID
	if runID == "" {
		runID = "-"
	}
	backupPath := summary.BackupPath
	if backupPath == "" {
		backupPath = "-"
	}
	rows := [][2]string{
		{"RUN_ID", runID},
		{"BACKUP_PATH", backupPath},
		{"RECONCILED_BUCKETS", strconv.FormatInt(summary.ReconciledBuckets, 10)},
		{"RESET_MEMORY_BUCKETS", strconv.FormatInt(summary.ResetMemoryBuckets, 10)},
		{"PRUNED_BLOBS", strconv.FormatInt(summary.PrunedBlobs, 10)},
		{"PRUNED_OBJECTS", strconv.FormatInt(summary.PrunedObjects, 10)},
		{"PRUNED_UPLOADS", strconv.FormatInt(summary.PrunedUploads, 10)},
		{"INDEXED_FILETREE_OBJECTS", strconv.FormatInt(summary.IndexedFiletreeObjects, 10)},
		{"UPDATED_FILETREE_OBJECTS", strconv.FormatInt(summary.UpdatedFiletreeObjects, 10)},
		{"CLEARED_JOBS", strconv.FormatInt(summary.ClearedJobs, 10)},
		{"CLEARED_WORKFLOW_RUNS", strconv.FormatInt(summary.ClearedWorkflowRuns, 10)},
	}
	if summary.PrunedVectorIndexes > 0 || summary.PreservedVectorIndexes > 0 {
		rows = append(rows,
			[2]string{"PRUNED_VECTOR_INDEXES", strconv.FormatInt(summary.PrunedVectorIndexes, 10)},
			[2]string{"PRESERVED_VECTOR_INDEXES", strconv.FormatInt(summary.PreservedVectorIndexes, 10)},
		)
	}
	return WriteKeyValueTable(w, lookup, rows)
}

func newCompletionCmd() *cobra.Command {
	var noDescriptions bool

	cmd := &cobra.Command{
		Use:   "completion <bash|zsh|fish|powershell>",
		Short: "Generate shell completion script",
		Long: "Generate an autocompletion script for bash, zsh, fish, or powershell covering\n" +
			"commands, enum flags, local profiles, Control-Plane resources, and s3:// URIs.\n\n" +
			"Load the script in your shell profile or install it into your shell's completion\n" +
			"directory (pass --no-descriptions to omit completion hints).",
		Example: "  # Bash\n" +
			"  source <(snowy completion bash)\n\n" +
			"  # Zsh\n" +
			"  source <(snowy completion zsh)\n\n" +
			"  # Fish\n" +
			"  snowy completion fish | source\n\n" +
			"  # PowerShell\n" +
			"  snowy completion powershell | Out-String | Invoke-Expression",
		Args: cobra.ExactArgs(1),
		ValidArgsFunction: func(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			return completeEnum("bash", "zsh", "fish", "powershell")(nil, args, toComplete)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			switch args[0] {
			case "bash":
				return cmd.Root().GenBashCompletionV2(out, !noDescriptions)
			case "zsh":
				if noDescriptions {
					return cmd.Root().GenZshCompletionNoDesc(out)
				}
				return cmd.Root().GenZshCompletion(out)
			case "fish":
				return cmd.Root().GenFishCompletion(out, !noDescriptions)
			case "powershell":
				if noDescriptions {
					return cmd.Root().GenPowerShellCompletion(out)
				}
				return cmd.Root().GenPowerShellCompletionWithDesc(out)
			default:
				return usageErrorf("unsupported shell %q: expected bash, zsh, fish, or powershell", args[0])
			}
		},
	}
	cmd.Flags().BoolVar(&noDescriptions, "no-descriptions", false, "Disable completion descriptions")
	return cmd
}
