package migrations

import (
	"context"

	"go.laravel.com/cache"
	"go.laravel.com/queue"
	"go.laravel.com/workflow"
)

func createFrameworkTables(ctx context.Context) error {
	if err := cache.CreateTables(ctx); err != nil {
		return err
	}
	if err := queue.CreateTables(ctx); err != nil {
		return err
	}
	return workflow.CreateTables(ctx)
}
