package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/build"
	"github.com/bgalush/snowys3/internal/maintenance"
	"github.com/bgalush/snowys3/internal/restore"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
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

// ExecuteContext runs the SnowyS3 CLI under ctx and returns the process exit code.
func ExecuteContext(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) int {
	root := NewRootCmd(in, out, errOut)
	root.SetArgs(args)
	if err := root.ExecuteContext(ctx); err != nil {
		_, _ = fmt.Fprintf(errOut, "Error: %v\n", err)
		return 1
	}
	return 0
}

// NewRootCmd constructs the Cobra command tree without global os.Args or os.Exit side effects.
func NewRootCmd(in io.Reader, out, errOut io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:           "snowy",
		Short:         "SnowyS3 S3-compatible object storage server and CLI",
		Version:       formatVersionLine(),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetVersionTemplate("{{.Version}}\n")
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(errOut)

	root.AddCommand(
		newVersionCmd(),
		newServeCmd(),
		newRestoreCmd(),
		newRotateKeyCmd(),
		newAuditCmd(),
		newCompletionCmd(),
		newS3Cmd(),
	)
	root.AddCommand(newClientCommands()...)
	return root
}

func formatVersionLine() string {
	return fmt.Sprintf("snowy %s (%s, %s)", build.Version, build.Commit, build.Date)
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), formatVersionLine())
		},
	}
}

func newServeCmd() *cobra.Command {
	var flags serveFlagValues

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the SnowyS3 server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := ResolveServeConfig(cmd.Flags(), &flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			if len(cfg.UnimplementedOverrides) > 0 {
				return fmt.Errorf("configured server option(s) are not implemented yet: %s", strings.Join(cfg.UnimplementedOverrides, ", "))
			}

			dataDir := cfg.DataDir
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

			ln, err := net.Listen("tcp", cfg.ListenAddr)
			if err != nil {
				_ = srv.Close()
				return err
			}

			stopSIGHUP := startSIGHUPReopen(ctx, srv.ReopenAudit, srv.Logger)
			defer stopSIGHUP()

			scheme := "http"
			if srv.TLSEnabled() {
				scheme = "https"
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "SnowyS3 listening on %s://%s (control plane: %s://%s/snowy)\n", scheme, ln.Addr(), scheme, ln.Addr())
			return srv.ServeListener(ctx, ln)
		},
	}

	flags.bind(cmd.Flags())
	return cmd
}

func buildServeServerConfig(cfg ServeConfig, dataDir string, out, errOut io.Writer) server.Config {
	return server.Config{
		DataDir:                   dataDir,
		DBDir:                     cfg.DBDir,
		CASDir:                    cfg.CASDir,
		BucketsDir:                cfg.BucketsDir,
		BackupDir:                 cfg.BackupDir,
		ListenAddr:                cfg.ListenAddr,
		PublicURL:                 cfg.PublicURL,
		S3Domain:                  cfg.S3Domain,
		WebsiteDomain:             cfg.WebsiteDomain,
		WebsiteCustomDomains:      cfg.WebsiteCustomDomains,
		SecretKey:                 cfg.SecretKey,
		PreviousSecretKeys:        cfg.PreviousSecretKeys,
		BootstrapAdminUsername:    cfg.BootstrapAdminUsername,
		BootstrapAdminPassword:    cfg.BootstrapAdminPassword,
		BootstrapStderr:           errOut,
		AllowedHosts:              cfg.AllowedHosts,
		TrustedProxies:            cfg.TrustedProxies,
		TLSCert:                   cfg.TLSCert,
		TLSKey:                    cfg.TLSKey,
		MetricsPublic:             cfg.MetricsPublic,
		Dev:                       cfg.Dev,
		WorkerConcurrency:         cfg.WorkerConcurrency,
		DefaultBucketType:         storage.StorageType(cfg.DefaultBucketType),
		AllowMemberBucketCreate:   cfg.AllowMemberBucketCreate,
		DefaultBlockPublicAccess:  cfg.DefaultBlockPublicAccess,
		MemoryMaxBytes:            cfg.MemoryMaxBytes,
		DiskMaxBytes:              cfg.DiskMaxBytes,
		DiskMinFreeBytes:          cfg.DiskMinFreeBytes,
		DefaultBucketMaxBytes:     cfg.DefaultBucketMaxBytes,
		DefaultBucketMaxObjects:   cfg.DefaultBucketMaxObjects,
		MultipartTTL:              cfg.MultipartTTL,
		ScrubberInterval:          cfg.ScrubberInterval,
		ScrubberBudgetBytesPerSec: maintenance.BytesPerSecond(cfg.ScrubberBudget.Bytes, cfg.ScrubberBudget.Per),
		BackupInterval:            cfg.BackupInterval,
		BackupRetention:           cfg.BackupRetention,
		LifecycleInterval:         cfg.LifecycleInterval,
		Watch:                     cfg.Watch,
		LogLevel:                  cfg.LogLevel,
		LogFormat:                 cfg.LogFormat,
		LogWriter:                 errOut,
		AuditLevel:                cfg.AuditLevel,
		AuditMode:                 cfg.AuditMode,
		AuditLogPath:              cfg.AuditLogPath,
		AuditStdout:               cfg.AuditStdout,
		AuditLogMaxSize:           &cfg.AuditLogMaxSize,
		AuditLogMaxBackups:        &cfg.AuditLogMaxBackups,
		AuditLogMaxAge:            &cfg.AuditLogMaxAge,
		AuditLogCompress:          &cfg.AuditLogCompress,
		AuditRedactPII:            cfg.AuditRedactPII,
		AuditStdoutWriter:         out,
		WebhookAllowedCIDRs:       cfg.WebhookAllowedCIDRs,
		WebhookAllowHTTP:          &cfg.WebhookAllowHTTP,
		WebhookTimeout:            cfg.WebhookTimeout,
		WebhookQueueSize:          cfg.WebhookQueueSize,
		WebhookConcurrency:        cfg.WebhookConcurrency,
		AuditWebhookURL:           cfg.AuditWebhookURL,
		AuditWebhookSecret:        cfg.AuditWebhookSecret,
		AuditWebhookToken:         cfg.AuditWebhookToken,
		AuditWebhookBatchSize:     cfg.AuditWebhookBatchSize,
		AuditWebhookFlushInterval: cfg.AuditWebhookFlushInterval,
	}
}

func newRestoreCmd() *cobra.Command {
	var flags restoreFlagValues

	cmd := &cobra.Command{
		Use:   "restore <snapshot-file>",
		Short: "Restore SQLite metadata from an offline snapshot and reconcile storage",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := ResolveRestoreConfig(cmd.Flags(), &flags, args[0], lookupEnv(cmd))
			if err != nil {
				return err
			}

			info, err := os.Stat(cfg.SnapshotFile)
			if err != nil {
				return fmt.Errorf("stat snapshot %s: %w", cfg.SnapshotFile, err)
			}
			if info.IsDir() {
				return fmt.Errorf("snapshot path %s is a directory", cfg.SnapshotFile)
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

			var auditDisp *audit.Dispatcher
			if cfg.AuditLevel != string(audit.LevelOff) {
				var sinks []audit.Sink
				if cfg.AuditLogPath != "" {
					fileSink, sinkErr := audit.NewRotatingFileSink(audit.DefaultFileSinkOptions(cfg.AuditLogPath))
					if sinkErr != nil {
						return fmt.Errorf("init audit file sink: %w", sinkErr)
					}
					sinks = append(sinks, fileSink)
					if cfg.AuditStdout {
						sinks = append(sinks, audit.NewStdoutSink(cmd.OutOrStdout()))
					}
				} else {
					sinks = append(sinks, audit.NewStdoutSink(cmd.OutOrStdout()))
				}
				auditDisp, err = audit.NewDispatcher(audit.Config{
					Level:  audit.Level(cfg.AuditLevel),
					Mode:   audit.ModeBestEffort,
					Sinks:  sinks,
					Logger: logger,
				})
				if err != nil {
					for _, s := range sinks {
						_ = s.Close()
					}
					return err
				}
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
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), summary.String())
			return nil
		},
	}

	flags.bind(cmd.Flags())
	return cmd
}

func newCompletionCmd() *cobra.Command {
	return &cobra.Command{
		Use:                   "completion [bash|zsh|fish]",
		Short:                 "Generate shell completion script",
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
				return fmt.Errorf("unsupported shell %q: expected bash, zsh, or fish", args[0])
			}
		},
	}
}
