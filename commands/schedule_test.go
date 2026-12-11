package commands_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"go.laravel.com/schedule"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/commands"
	snowycfg "github.com/bgalush/snowys3/internal/config"
)

func buildTestSchedule(t *testing.T, maint snowycfg.MaintenanceConfig) *schedule.Schedule {
	t.Helper()
	app, err := bootstrap.New(bootstrap.Config{
		Storage:     snowycfg.StorageConfig{DataDir: t.TempDir()},
		Dev:         true,
		Maintenance: maint,
	})
	if err != nil {
		t.Fatalf("bootstrap.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	sched := schedule.New(schedule.Config{})
	commands.Schedule(app.Context(context.Background()), sched)
	if err := sched.Check(); err != nil {
		t.Fatalf("sched.Check: %v", err)
	}
	return sched
}

func findScheduledCron(sched *schedule.Schedule, name string) (string, bool) {
	for _, task := range sched.Tasks() {
		if task.Name == name {
			return task.Expression, true
		}
	}
	return "", false
}

func taskNames(s *schedule.Schedule) []string {
	tasks := s.Tasks()
	out := make([]string, len(tasks))
	for i, task := range tasks {
		out[i] = task.Name
	}
	return out
}

func TestScheduleDisablesOptionalTasksWhenIntervalsZero(t *testing.T) {
	t.Parallel()
	sched := buildTestSchedule(t, snowycfg.MaintenanceConfig{})
	names := taskNames(sched)

	for _, want := range []string{
		"jobs.ReapExpiredMultipartUploads",
		"jobs.ReapExpiredS3Credentials",
		"jobs.SweepStorageOrphans",
	} {
		if !slices.Contains(names, want) {
			t.Errorf("expected task %q in schedule, got %v", want, names)
		}
	}
	for _, forbidden := range []string{
		"jobs.ScrubStorageIntegrity",
		"jobs.CreateSQLiteBackup",
		"jobs.EvaluateBucketLifecycle",
	} {
		if slices.Contains(names, forbidden) {
			t.Errorf("expected disabled task %q absent from schedule, got %v", forbidden, names)
		}
	}
}

func TestScheduleMapsConfiguredIntervalsToCronExpressions(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		maint    snowycfg.MaintenanceConfig
		wantCron map[string]string
	}{
		{
			name: "daily defaults and hourly lifecycle",
			maint: snowycfg.MaintenanceConfig{
				ScrubberInterval:  24 * time.Hour,
				BackupInterval:    24 * time.Hour,
				LifecycleInterval: time.Hour,
			},
			wantCron: map[string]string{
				"jobs.ScrubStorageIntegrity":   "0 0 * * *",
				"jobs.CreateSQLiteBackup":      "0 0 * * *",
				"jobs.EvaluateBucketLifecycle": "0 * * * *",
			},
		},
		{
			name: "divisor minutes and hours",
			maint: snowycfg.MaintenanceConfig{
				ScrubberInterval:  15 * time.Minute,
				BackupInterval:    6 * time.Hour,
				LifecycleInterval: 30 * time.Minute,
			},
			wantCron: map[string]string{
				"jobs.ScrubStorageIntegrity":   "*/15 * * * *",
				"jobs.CreateSQLiteBackup":      "0 */6 * * *",
				"jobs.EvaluateBucketLifecycle": "*/30 * * * *",
			},
		},
		{
			name: "weekly and sub-minute",
			maint: snowycfg.MaintenanceConfig{
				ScrubberInterval: 30 * time.Second,
				BackupInterval:   7 * 24 * time.Hour,
			},
			wantCron: map[string]string{
				"jobs.ScrubStorageIntegrity": "* * * * *",
				"jobs.CreateSQLiteBackup":    "0 0 * * 0",
			},
		},
		{
			name: "non-divisor arbitrary intervals",
			maint: snowycfg.MaintenanceConfig{
				ScrubberInterval: 45 * time.Minute,
				BackupInterval:   36 * time.Hour,
			},
			wantCron: map[string]string{
				"jobs.ScrubStorageIntegrity": "* * * * *",
				"jobs.CreateSQLiteBackup":    "0 * * * *",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sched := buildTestSchedule(t, tc.maint)
			for name, wantExpr := range tc.wantCron {
				gotExpr, ok := findScheduledCron(sched, name)
				if !ok {
					t.Fatalf("missing scheduled task %q in %v", name, taskNames(sched))
				}
				if gotExpr != wantExpr {
					t.Errorf("task %q expression = %q, want %q", name, gotExpr, wantExpr)
				}
			}
		})
	}
}
