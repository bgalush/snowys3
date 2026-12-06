package services

import (
	"context"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"github.com/bgalush/snowys3/internal/build"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

type Options struct {
	Dirs                   layout.Dirs
	HasPersistentSecretKey bool
	WriterGate             *sqlitex.WriterGate
}

type Services struct {
	DataDir                string
	Dirs                   layout.Dirs
	Version                string
	HasPersistentSecretKey bool
	WriterGate             *sqlitex.WriterGate
}

func New(env *config.Env, app *laravel.App) Services {
	return NewWithOptions(Options{})(env, app)
}

func NewWithOptions(opts Options) func(*config.Env, *laravel.App) Services {
	return func(_ *config.Env, app *laravel.App) Services {
		dirs := opts.Dirs
		if dirs.DataDir == "" {
			if resolved, err := layout.Resolve(layout.Options{DataDir: app.Config().App.BasePath}); err == nil {
				dirs = resolved
			} else {
				dirs.DataDir = app.Config().App.BasePath
			}
		}

		gate := opts.WriterGate
		if gate == nil {
			gate = sqlitex.NewWriterGate()
		}

		return Services{
			DataDir:                dirs.DataDir,
			Dirs:                   dirs,
			Version:                build.Version,
			HasPersistentSecretKey: opts.HasPersistentSecretKey,
			WriterGate:             gate,
		}
	}
}

func From(ctx context.Context) *Services {
	return laravel.ServicesOf[*Services](ctx)
}
