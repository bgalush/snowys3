package services

import (
	"context"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"github.com/bgalush/snowys3/internal/build"
)

type Services struct {
	DataDir string
	Version string
}

func New(_ *config.Env, app *laravel.App) Services {
	return Services{
		DataDir: app.Config().App.BasePath,
		Version: build.Version,
	}
}

func From(ctx context.Context) *Services {
	return laravel.ServicesOf[*Services](ctx)
}
