package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/middleware"

	"github.com/bgalush/snowys3/commands"
	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/jobs"
	"github.com/bgalush/snowys3/routes"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/workflows"
)

type Config struct {
	DataDir      string
	SecretKey    string
	AllowedHosts []string
	Dev          bool
	Logger       *slog.Logger
}

func Options() laravel.Options {
	return optionsWithHosts([]string{"*"})
}

func optionsWithHosts(allowedHosts []string) laravel.Options {
	if len(allowedHosts) == 0 {
		allowedHosts = []string{"*"}
	}

	return laravel.Options{
		Env:        config.NewEnv(nil),
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
		Jobs:       jobs.All,
		Workflows:  workflows.All,
		Schedule:   commands.Schedule,
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Replace(middleware.TrustHosts{Hosts: allowedHosts})
		},
		Routes: laravel.Routes{
			APIPrefix: "/snowy/api",
			Web:       routes.Web,
			API:       routes.API,
		},
		Services: laravel.BuildServices(services.New),
	}
}

func New(cfg Config) (*laravel.App, error) {
	if cfg.DataDir == "" {
		return nil, errors.New("DataDir is required")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	secretKey := cfg.SecretKey
	if secretKey == "" {
		secretKey = crypt.GenerateKey(crypt.AES256CBC)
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
	lcfg.App.BasePath = cfg.DataDir
	lcfg.Database.URL = "sqlite://" + filepath.ToSlash(filepath.Join(cfg.DataDir, "snowy.sqlite"))
	lcfg.Queue.Default = "database"
	lcfg.Workflow.Store = "database"
	lcfg.Cache.Store = "memory"
	lcfg.Session.Driver = "memory"

	opts := optionsWithHosts(cfg.AllowedHosts)
	opts.Config = lcfg
	opts.Logger = cfg.Logger

	return laravel.New(opts)
}

func Migrate(ctx context.Context, app *laravel.App) error {
	return app.Call(ctx, silentConsole(), "migrate", "--force")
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
