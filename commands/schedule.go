package commands

import (
	"context"

	"go.laravel.com/schedule"

	"github.com/bgalush/snowys3/jobs"
)

func Schedule(_ context.Context, s *schedule.Schedule) {
	s.Job(jobs.ReapExpiredMultipartUploads{}).EveryFiveMinutes()
	s.Job(jobs.ReapExpiredS3Credentials{}).EveryFiveMinutes()
}
