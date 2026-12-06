package bootstrap

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/middleware"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/commands"
	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/jobs"
	"github.com/bgalush/snowys3/routes"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/workflows"
)

var defaultTrustedProxies = []string{"127.0.0.1/8", "::1/128"}

// DefaultTrustedProxies returns a fresh copy of SnowyS3's loopback proxy trust list.
func DefaultTrustedProxies() []string {
	return slices.Clone(defaultTrustedProxies)
}

type Config struct {
	DataDir           string
	DBDir             string
	CASDir            string
	BucketsDir        string
	BackupDir         string
	ListenAddr        string
	PublicURL         string
	S3Domain          string
	SecretKey         string
	AllowedHosts      []string
	TrustedProxies    []string
	Dev               bool
	WorkerConcurrency int
	Logger            *slog.Logger
}

func Options() laravel.Options {
	return buildOptions(
		[]string{"localhost", "127.0.0.1", "::1"},
		DefaultTrustedProxies(),
		services.Options{},
	)
}

func buildOptions(allowedHosts, trustedProxies []string, svcOpts services.Options) laravel.Options {
	if len(allowedHosts) == 0 {
		allowedHosts = []string{"localhost", "127.0.0.1", "::1"}
	}

	return laravel.Options{
		Env:        config.NewEnv(nil),
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
		Jobs:       jobs.All,
		Workflows:  workflows.All,
		Schedule:   commands.Schedule,
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Proxies = slices.Clone(trustedProxies)
			m.Replace(middleware.TrustHosts{Hosts: slices.Clone(allowedHosts)})
		},
		Routes: laravel.Routes{
			APIPrefix: "/snowy/api",
			Web:       routes.Web,
			API:       routes.API,
		},
		Services: laravel.BuildServices(services.NewWithOptions(svcOpts)),
	}
}

func New(cfg Config) (*laravel.App, error) {
	if cfg.DataDir == "" && cfg.DBDir == "" {
		return nil, errors.New("DataDir is required")
	}

	dirs, err := layout.Resolve(layout.Options{
		DataDir:    cfg.DataDir,
		DBDir:      cfg.DBDir,
		CASDir:     cfg.CASDir,
		BucketsDir: cfg.BucketsDir,
		BackupDir:  cfg.BackupDir,
	})
	if err != nil {
		return nil, err
	}

	if err := dirs.Ensure(); err != nil {
		return nil, err
	}
	if err := preparePrivateSQLiteFiles(dirs.DBPath()); err != nil {
		return nil, err
	}

	secretKey, persistentKey, err := resolveSecretKey(cfg.SecretKey)
	if err != nil {
		return nil, err
	}

	proxies := cfg.TrustedProxies
	if proxies == nil {
		proxies = DefaultTrustedProxies()
	}
	if _, err := web.ParseProxies(proxies...); err != nil {
		return nil, fmt.Errorf("invalid trusted proxies: %w", err)
	}

	allowedHosts, appURL, wildcardWithoutExternalHost, err := resolveHostsAndURL(cfg)
	if err != nil {
		return nil, err
	}
	if !cfg.Dev && wildcardWithoutExternalHost {
		logger := cfg.Logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.Warn("listening on wildcard address in production without --public-url or --allowed-hosts; non-loopback Control-Plane Host headers will be rejected with 400")
	}

	lcfg := config.Default()
	lcfg.App.Name = "SnowyS3"
	if cfg.Dev {
		lcfg.App.Env = config.Local
	} else {
		lcfg.App.Env = config.Production
	}
	lcfg.App.Debug = cfg.Dev
	lcfg.App.Key = secretKey
	lcfg.App.URL = appURL
	lcfg.App.BasePath = dirs.DataDir
	lcfg.Database.URL = "sqlite://" + filepath.ToSlash(dirs.DBPath())
	lcfg.Database.MaxConnections = max(16, cfg.WorkerConcurrency+12)
	lcfg.Queue.Default = "database"
	lcfg.Workflow.Store = "database"
	lcfg.Cache.Store = "memory"
	lcfg.Session.Driver = "memory"

	svcOpts := services.Options{
		Dirs:                   dirs,
		HasPersistentSecretKey: persistentKey,
		WriterGate:             sqlitex.NewWriterGate(),
	}

	opts := buildOptions(allowedHosts, proxies, svcOpts)
	opts.Config = lcfg
	opts.Logger = cfg.Logger

	app, err := laravel.New(opts)
	if err != nil {
		return nil, err
	}
	return app, nil
}

func resolveSecretKey(raw string) (string, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return crypt.GenerateKey(crypt.AES256CBC), false, nil
	}

	if strings.HasPrefix(trimmed, "base64:") {
		if _, err := crypt.New(trimmed, crypt.AES256CBC); err != nil {
			return "", false, fmt.Errorf("invalid secret key: %w", err)
		}
		return trimmed, true, nil
	}

	if hexPart, ok := strings.CutPrefix(trimmed, "hex:"); ok {
		decoded, err := hex.DecodeString(hexPart)
		if err != nil || len(decoded) != crypt.AES256CBC.KeySize() {
			return "", false, errors.New("invalid secret key: hex: key must decode to 32 bytes (64 hex characters)")
		}
		return "base64:" + base64.StdEncoding.EncodeToString(decoded), true, nil
	}

	if len(trimmed) == crypt.AES256CBC.KeySize()*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == crypt.AES256CBC.KeySize() {
			return "base64:" + base64.StdEncoding.EncodeToString(decoded), true, nil
		}
	}

	if len(trimmed) == crypt.AES256CBC.KeySize() {
		return trimmed, true, nil
	}

	return "", false, errors.New("invalid secret key: must be a base64:-encoded 32-byte key, 64-char hex key, or 32 raw bytes")
}

func resolveHostsAndURL(cfg Config) ([]string, string, bool, error) {
	hosts := make([]string, 0, 6+len(cfg.AllowedHosts))
	addHost := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
		if h == "" || slices.Contains(hosts, h) {
			return
		}
		hosts = append(hosts, h)
	}

	addHost("localhost")
	addHost("127.0.0.1")
	addHost("::1")

	wildcardListen := false
	appURL := "http://127.0.0.1:9000"
	if cfg.ListenAddr != "" {
		if host, port, err := net.SplitHostPort(cfg.ListenAddr); err == nil {
			normHost := strings.ToLower(strings.TrimSpace(host))
			if normHost != "" && normHost != "0.0.0.0" && normHost != "::" && normHost != "*" {
				addHost(normHost)
				appURL = "http://" + net.JoinHostPort(normHost, port)
			} else {
				wildcardListen = true
				if port != "" {
					appURL = "http://localhost:" + port
				}
			}
		} else if !strings.Contains(cfg.ListenAddr, ":") {
			addHost(cfg.ListenAddr)
		}
	}

	s3Domain := strings.ToLower(strings.Trim(strings.TrimSpace(cfg.S3Domain), "."))
	if s3Domain != "" {
		addHost(s3Domain)
	}

	if cfg.PublicURL != "" {
		parsed, err := url.Parse(strings.TrimSpace(cfg.PublicURL))
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
			return nil, "", false, fmt.Errorf("invalid public URL %q: must be an http:// or https:// URL with a hostname", cfg.PublicURL)
		}
		pubHost := strings.ToLower(parsed.Hostname())
		if s3Domain != "" && strings.HasSuffix(pubHost, "."+s3Domain) {
			return nil, "", false, fmt.Errorf("public-url host %q cannot be a subdomain of s3-domain %q (conflicts with virtual-hosted S3 bucket routing)", parsed.Hostname(), s3Domain)
		}
		addHost(pubHost)
		appURL = strings.TrimRight(parsed.String(), "/")
	}

	for _, h := range cfg.AllowedHosts {
		addHost(h)
	}

	wildcardWithoutExternalHost := wildcardListen && cfg.PublicURL == "" && s3Domain == "" && len(cfg.AllowedHosts) == 0
	return hosts, appURL, wildcardWithoutExternalHost, nil
}

func preparePrivateSQLiteFiles(dbPath string) error {
	if err := layout.EnsurePrivateFile(dbPath); err != nil {
		return err
	}
	return tightenSQLiteSidecars(dbPath)
}

func tightenSQLiteSidecars(dbPath string) error {
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := layout.TightenFileIfExists(path); err != nil {
			return err
		}
	}
	return nil
}

func Migrate(ctx context.Context, app *laravel.App) error {
	if err := app.Call(ctx, silentConsole(), "migrate", "--force"); err != nil {
		return err
	}

	if svc := services.From(app.Context(ctx)); svc != nil && svc.Dirs.DBDir != "" {
		return tightenSQLiteSidecars(svc.Dirs.DBPath())
	}
	return nil
}

func RunWorker(ctx context.Context, app *laravel.App, concurrency int) error {
	if concurrency < 1 {
		concurrency = 1
	}
	return app.Call(
		ctx,
		silentConsole(),
		"queue:work",
		"--concurrency="+strconv.Itoa(concurrency),
		"--sleep=1",
	)
}

func RunScheduler(ctx context.Context, app *laravel.App) error {
	return app.Call(ctx, silentConsole(), "schedule:work")
}

func silentConsole() *console.Console {
	return console.New(nil, io.Discard, io.Discard)
}
