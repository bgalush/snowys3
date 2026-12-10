package actions

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/backups"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

// BackupManagerProvider can be implemented by *services.Services so backup actions
// and scheduled jobs can obtain the configured backups.Manager.
type BackupManagerProvider interface {
	BackupManager() *backups.Manager
}

// ScheduledBackupsGuard can optionally be implemented by *services.Services so
// scheduled backup jobs skip execution when periodic backups are disabled (interval == 0).
type ScheduledBackupsGuard interface {
	ScheduledBackupsEnabled() bool
}

// ListBackups returns all valid SQLite snapshots sorted newest-first (admin-only).
func ListBackups(ctx context.Context) ([]backups.BackupInfo, error) {
	if err := authorizeBackupsAdmin(ctx); err != nil {
		return nil, err
	}
	mgr, err := requireBackupManager(ctx)
	if err != nil {
		return nil, err
	}

	list, err := mgr.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list backups: %w", err)
	}
	return list, nil
}

// ListBackupsPage returns a cursor-paginated page of SQLite backup snapshots sorted newest-first (admin-only).
func ListBackupsPage(ctx context.Context, q PageQuery) (Page[backups.BackupInfo], error) {
	all, err := ListBackups(ctx)
	if err != nil {
		return Page[backups.BackupInfo]{}, err
	}

	page, err := parsePageQuery(q, "backups")
	if err != nil {
		return Page[backups.BackupInfo]{}, err
	}
	if page.HasCursor {
		if err := validateBackupCursor(page.Cursor); err != nil {
			return Page[backups.BackupInfo]{}, err
		}
	}

	return paginateByKeyOrFallback(
		all,
		page.Limit,
		page.HasCursor,
		func(b backups.BackupInfo) bool { return b.Name == page.Cursor.K },
		func(b backups.BackupInfo) bool {
			ts := b.CreatedAt.UTC().UnixNano()
			if ts != page.Cursor.T {
				return ts < page.Cursor.T
			}
			seq := int64(backups.ParseSnapshotSeq(b.Name))
			if seq != page.Cursor.I {
				return seq < page.Cursor.I
			}
			return b.Name < page.Cursor.K
		},
		func(b backups.BackupInfo) pageCursor {
			return pageCursor{
				R: "backups",
				K: b.Name,
				I: int64(backups.ParseSnapshotSeq(b.Name)),
				T: b.CreatedAt.UTC().UnixNano(),
			}
		},
	), nil
}

// CreateBackup creates a new online SQLite snapshot via VACUUM INTO (admin-only).
func CreateBackup(ctx context.Context) (backups.BackupInfo, error) {
	if err := authorizeBackupsAdmin(ctx); err != nil {
		return backups.BackupInfo{}, err
	}
	if err := enforceExpensiveActionRateLimit(ctx, "backup_create", adminBackupActorLimit, adminBackupGlobalLimit); err != nil {
		return backups.BackupInfo{}, err
	}
	mgr, err := requireBackupManager(ctx)
	if err != nil {
		return backups.BackupInfo{}, err
	}

	info, err := mgr.Create(ctx)
	if err != nil {
		return backups.BackupInfo{}, mapBackupError(err)
	}
	return info, nil
}

// OpenBackup opens a validated backup snapshot for streaming download (admin-only).
func OpenBackup(ctx context.Context, name string) (*os.File, backups.BackupInfo, error) {
	if err := authorizeBackupsAdmin(ctx); err != nil {
		return nil, backups.BackupInfo{}, err
	}
	mgr, err := requireBackupManager(ctx)
	if err != nil {
		return nil, backups.BackupInfo{}, err
	}

	f, info, err := mgr.Open(name)
	if err != nil {
		return nil, backups.BackupInfo{}, mapBackupError(err)
	}
	return f, info, nil
}

// DeleteBackup removes a validated backup snapshot from BackupDir (admin-only).
func DeleteBackup(ctx context.Context, name string) error {
	if err := authorizeBackupsAdmin(ctx); err != nil {
		return err
	}
	mgr, err := requireBackupManager(ctx)
	if err != nil {
		return err
	}

	if err := mgr.Delete(name); err != nil {
		return mapBackupError(err)
	}
	return nil
}

// CreateScheduledBackup creates an online SQLite snapshot for background scheduled execution.
// It returns created=false with a nil error when backups are not configured or scheduled backups are disabled.
func CreateScheduledBackup(ctx context.Context) (backups.BackupInfo, bool, error) {
	if svc := services.From(ctx); svc != nil {
		if guard, ok := any(svc).(ScheduledBackupsGuard); ok && !guard.ScheduledBackupsEnabled() {
			return backups.BackupInfo{}, false, nil
		}
	}

	mgr := resolveBackupManager(ctx)
	if mgr == nil {
		return backups.BackupInfo{}, false, nil
	}

	info, err := mgr.Create(ctx)
	if err != nil {
		return backups.BackupInfo{}, false, err
	}
	return info, true, nil
}

func authorizeBackupsAdmin(ctx context.Context) error {
	if models.CurrentUser(ctx) == nil {
		return auth.ErrUnauthenticated
	}
	return auth.Authorize(ctx, func(_ context.Context, user *models.User) error {
		return auth.Allow(user.Role == models.RoleAdmin)
	})
}

func requireBackupManager(ctx context.Context) (*backups.Manager, error) {
	mgr := resolveBackupManager(ctx)
	if mgr == nil {
		return nil, web.Errorf(http.StatusServiceUnavailable, "Backups are not configured.")
	}
	return mgr, nil
}

func resolveBackupManager(ctx context.Context) *backups.Manager {
	if mgr := backups.ManagerFromContext(ctx); mgr != nil {
		return mgr
	}
	if svc := services.From(ctx); svc != nil {
		if provider, ok := any(svc).(BackupManagerProvider); ok {
			return provider.BackupManager()
		}
	}
	return nil
}

func mapBackupError(err error) error {
	switch {
	case errors.Is(err, backups.ErrInvalidBackupName):
		return web.Errorf(http.StatusBadRequest, "Invalid backup filename.")
	case errors.Is(err, backups.ErrBackupNotFound):
		return notFoundErr("Backup not found.")
	case errors.Is(err, storage.ErrInsufficientStorage):
		return web.Errorf(http.StatusInsufficientStorage, "Insufficient storage space available for backup.")
	default:
		return err
	}
}
