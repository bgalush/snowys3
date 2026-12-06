package jobs

import (
	"context"
	"fmt"

	"github.com/bgalush/snowys3/actions"
)

// CreateSQLiteBackup produces an online SQLite snapshot via VACUUM INTO when backups are enabled.
type CreateSQLiteBackup struct{}

func (CreateSQLiteBackup) Handle(ctx context.Context) error {
	if _, _, err := actions.CreateScheduledBackup(ctx); err != nil {
		return fmt.Errorf("create sqlite backup: %w", err)
	}
	return nil
}
