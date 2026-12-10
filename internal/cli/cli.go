package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/build"
	"github.com/bgalush/snowys3/internal/restore"
	"github.com/bgalush/snowys3/internal/server"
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

func lookupEnvKey(cmd *cobra.Command, key string) (string, bool) {
	if fn := lookupEnv(cmd); fn != nil {
		return fn(key)
	}
	return os.LookupEnv(key)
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
		jsonMode := isJSONOutputRequested(executed, args, lookupEnvFromContext(ctx))
		return writeErrorOutput(errOut, jsonMode, err)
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
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := resolveCmdOutputFormat(cmd)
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
			if isQuiet(cmd) {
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
		Args: cobra.NoArgs,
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
	_ = cmd.RegisterFlagCompletionFunc("default-bucket-type", completeBucketTypes)
	_ = cmd.RegisterFlagCompletionFunc("log-level", completeLogLevels)
	_ = cmd.RegisterFlagCompletionFunc("log-format", completeLogFormats)
	_ = cmd.RegisterFlagCompletionFunc("audit-level", completeAuditLevels)
	_ = cmd.RegisterFlagCompletionFunc("audit-mode", completeAuditModes)
	_ = cmd.RegisterFlagCompletionFunc("audit-redact-pii", completeAuditRedactPII)
	return cmd
}

func buildServeServerConfig(cfg ServeConfig, dataDir string, out, errOut io.Writer) server.Config {
	return cfg.ToServerConfig(dataDir, out, errOut)
}

func newRestoreCmd() *cobra.Command {
	var flags restoreFlagValues

	cmd := &cobra.Command{
		Use:   "restore <snapshot-file>",
		Short: "Restore SQLite metadata from an offline snapshot and reconcile storage",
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
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRestoreCmd(cmd, &flags, args[0])
		},
	}

	flags.bind(cmd.Flags())
	bindOutputAndQuietFlags(cmd, false)
	_ = cmd.RegisterFlagCompletionFunc("log-level", completeLogLevels)
	_ = cmd.RegisterFlagCompletionFunc("log-format", completeLogFormats)
	_ = cmd.RegisterFlagCompletionFunc("audit-level", completeAuditLevels)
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

	auditDisp, auditToStdout, err := buildOfflineAuditDispatcher(cmd, cfg.AuditLevel, cfg.AuditLogPath, cfg.AuditStdout, logger)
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

func buildOfflineAuditDispatcher(cmd *cobra.Command, auditLevel, auditLogPath string, auditStdout bool, logger *slog.Logger) (*audit.Dispatcher, bool, error) {
	if auditLevel == string(audit.LevelOff) {
		return nil, false, nil
	}
	var sinks []audit.Sink
	auditToStdout := false
	if auditLogPath != "" {
		fileSink, sinkErr := audit.NewRotatingFileSink(audit.DefaultFileSinkOptions(auditLogPath))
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
		Level:  audit.Level(auditLevel),
		Mode:   audit.ModeBestEffort,
		Sinks:  sinks,
		Logger: logger,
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
	if auditToStdout {
		if cfg.LogFormat == bootstrap.LogFormatJSON || isQuiet(cmd) {
			return nil
		}
		if outFmt != OutputTable {
			return WriteStructured(cmd.ErrOrStderr(), outFmt, summary)
		}
		_, err := fmt.Fprintln(cmd.ErrOrStderr(), summary.String())
		return err
	}
	if outFmt != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), outFmt, summary)
	}
	if isQuiet(cmd) {
		return nil
	}
	_, err := fmt.Fprintln(cmd.OutOrStdout(), summary.String())
	return err
}

func newCompletionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "completion <bash|zsh|fish>",
		Short: "Generate shell completion script",
		Long: "Generate an autocompletion script for bash, zsh, or fish covering commands,\n" +
			"enum flags, local profiles, Control-Plane resources, and s3:// URIs.",
		Example: "  # Bash\n" +
			"  source <(snowy completion bash)\n\n" +
			"  # Zsh\n" +
			"  snowy completion zsh > \"${fpath[1]}/_snowy\"\n\n" +
			"  # Fish\n" +
			"  snowy completion fish | source",
		DisableFlagsInUseLine: true,
		ValidArgs:             []string{"bash", "zsh", "fish"},
		Args:                  cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			switch args[0] {
			case "bash":
				return cmd.Root().GenBashCompletionV2(out, true)
			case "zsh":
				return cmd.Root().GenZshCompletion(out)
			case "fish":
				return cmd.Root().GenFishCompletion(out, true)
			default:
				return usageErrorf("unsupported shell %q: expected bash, zsh, or fish", args[0])
			}
		},
	}
}
