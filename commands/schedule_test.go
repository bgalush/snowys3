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
	"github.com/bgalush/snowys3/jobs"
)

func TestScheduleHonorsConfiguredAndDisabledIntervals(t *testing.T) {
	t.Parallel()
	t.Run("disabled when intervals are zero", func(t *testing.T) {
		app, err := bootstrap.New(bootstrap.Config{
			Storage: snowycfg.StorageConfig{DataDir: t.TempDir()},
			Dev:     true,
		})
		if err != nil {
			t.Fatalf("bootstrap.New: %v", err)
		}
		defer func() { _ = app.Close() }()

		sched := schedule.New(schedule.Config{})
		commands.Schedule(app.Context(context.Background()), sched)
		if err := sched.Check(); err != nil {
			t.Fatalf("sched.Check: %v", err)
		}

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
				t.Errorf("expected disabled task %q to be absent from schedule, got %v", forbidden, names)
			}
		}
	})

	t.Run("enabled intervals map to valid schedules", func(t *testing.T) {
		cases := []struct {
			name      string
			scrubber  time.Duration
			backup    time.Duration
			lifecycle time.Duration
			wantCron  map[string]string
		}{
			{
				name:      "daily defaults and hourly lifecycle",
				scrubber:  24 * time.Hour,
				backup:    24 * time.Hour,
				lifecycle: time.Hour,
				wantCron: map[string]string{
					"jobs.ScrubStorageIntegrity":   "0 0 * * *",
					"jobs.CreateSQLiteBackup":      "0 0 * * *",
					"jobs.EvaluateBucketLifecycle": "0 * * * *",
				},
			},
			{
				name:      "divisor minutes and hours",
				scrubber:  15 * time.Minute,
				backup:    6 * time.Hour,
				lifecycle: 30 * time.Minute,
				wantCron: map[string]string{
					"jobs.ScrubStorageIntegrity":   "*/15 * * * *",
					"jobs.CreateSQLiteBackup":      "0 */6 * * *",
					"jobs.EvaluateBucketLifecycle": "*/30 * * * *",
				},
			},
			{
				name:     "weekly and sub-minute",
				scrubber: 30 * time.Second,
				backup:   7 * 24 * time.Hour,
				wantCron: map[string]string{
					"jobs.ScrubStorageIntegrity": "* * * * *",
					"jobs.CreateSQLiteBackup":    "0 0 * * 0",
				},
			},
			{
				name:     "non-divisor arbitrary intervals",
				scrubber: 45 * time.Minute,
				backup:   36 * time.Hour,
				wantCron: map[string]string{
					"jobs.ScrubStorageIntegrity": "* * * * *",
					"jobs.CreateSQLiteBackup":    "0 * * * *",
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				app, err := bootstrap.New(bootstrap.Config{
					Storage: snowycfg.StorageConfig{DataDir: t.TempDir()},
					Dev:     true,
					Maintenance: snowycfg.MaintenanceConfig{
						ScrubberInterval:  tc.scrubber,
						BackupInterval:    tc.backup,
						LifecycleInterval: tc.lifecycle,
					},
				})
				if err != nil {
					t.Fatalf("bootstrap.New: %v", err)
				}
				defer func() { _ = app.Close() }()

				sched := schedule.New(schedule.Config{})
				commands.Schedule(app.Context(context.Background()), sched)
				if err := sched.Check(); err != nil {
					t.Fatalf("sched.Check: %v", err)
				}

				byName := make(map[string]schedule.TaskInfo)
				for _, task := range sched.Tasks() {
					byName[task.Name] = task
				}
				for name, wantExpr := range tc.wantCron {
					info, ok := byName[name]
					if !ok {
						t.Fatalf("missing scheduled task %q in %v", name, taskNames(sched))
					}
					if info.Expression != wantExpr {
						t.Errorf("task %q expression = %q, want %q", name, info.Expression, wantExpr)
					}
				}
			})
		}
	})

	t.Run("scheduled backup job is a no-op when BackupInterval is zero", func(t *testing.T) {
		app, err := bootstrap.New(bootstrap.Config{
			Storage: snowycfg.StorageConfig{DataDir: t.TempDir()},
			Dev:     true,
		})
		if err != nil {
			t.Fatalf("bootstrap.New: %v", err)
		}
		defer func() { _ = app.Close() }()

		ctx := app.Context(context.Background())
		if err := bootstrap.Migrate(ctx, app); err != nil {
			t.Fatalf("bootstrap.Migrate: %v", err)
		}
		if err := (jobs.CreateSQLiteBackup{}).Handle(ctx); err != nil {
			t.Fatalf("CreateSQLiteBackup.Handle: %v", err)
		}
	})
}

func taskNames(s *schedule.Schedule) []string {
	tasks := s.Tasks()
	out := make([]string, len(tasks))
	for i, task := range tasks {
		out[i] = task.Name
	}
	return out
}
