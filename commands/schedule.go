package commands

import (
	"context"
	"fmt"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/schedule"

	"github.com/bgalush/snowys3/jobs"
	"github.com/bgalush/snowys3/services"
)

func Schedule(ctx context.Context, s *schedule.Schedule) {
	s.Job(jobs.ReapExpiredMultipartUploads{}).EveryFiveMinutes()
	s.Job(jobs.ReapExpiredS3Credentials{}).EveryFiveMinutes()
	s.Job(jobs.SweepStorageOrphans{}).Hourly()

	svc := services.From(ctx)
	if svc == nil {
		return
	}

	if svc.Maintenance.ScrubberInterval > 0 {
		scheduleInterval(s.Job(jobs.ScrubStorageIntegrity{}), svc.Maintenance.ScrubberInterval)
	}
	if svc.Maintenance.BackupInterval > 0 {
		scheduleInterval(s.Job(jobs.CreateSQLiteBackup{}), svc.Maintenance.BackupInterval)
	}
	if svc.Maintenance.LifecycleInterval > 0 {
		scheduleInterval(s.Job(jobs.EvaluateBucketLifecycle{}), svc.Maintenance.LifecycleInterval)
	}
}

func scheduleInterval(task *schedule.Task, interval time.Duration) {
	if interval < time.Minute {
		scheduleSubMinute(task, interval)
		return
	}

	if interval < time.Hour && interval%time.Minute == 0 {
		if mins := int(interval / time.Minute); 60%mins == 0 {
			if mins == 1 {
				task.EveryMinute()
			} else {
				task.Cron(fmt.Sprintf("*/%d * * * *", mins))
			}
			return
		}
	}

	if interval < 24*time.Hour && interval%time.Hour == 0 {
		if hours := int(interval / time.Hour); 24%hours == 0 {
			if hours == 1 {
				task.Hourly()
			} else {
				task.Cron(fmt.Sprintf("0 */%d * * *", hours))
			}
			return
		}
	}

	if interval == 24*time.Hour {
		task.Daily()
		return
	}
	if interval == 7*24*time.Hour {
		task.Weekly()
		return
	}

	stepSecs := int64(interval.Truncate(time.Minute) / time.Second)
	if stepSecs < 60 {
		stepSecs = 60
	}
	if interval%time.Hour == 0 {
		task.Hourly().When(intervalGate(stepSecs))
		return
	}
	task.EveryMinute().When(intervalGate(stepSecs))
}

func scheduleSubMinute(task *schedule.Task, interval time.Duration) {
	switch {
	case interval <= time.Second:
		task.EverySecond()
	case interval <= 2*time.Second:
		task.EveryTwoSeconds()
	case interval <= 5*time.Second:
		task.EveryFiveSeconds()
	case interval <= 10*time.Second:
		task.EveryTenSeconds()
	case interval <= 15*time.Second:
		task.EveryFifteenSeconds()
	case interval <= 20*time.Second:
		task.EveryTwentySeconds()
	case interval <= 30*time.Second:
		task.EveryThirtySeconds()
	default:
		task.EveryMinute()
	}
}

func intervalGate(stepSecs int64) func(context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		now := date.Now(ctx).UTC().Truncate(time.Minute).Unix()
		return now%stepSecs == 0, nil
	}
}
