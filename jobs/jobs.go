package jobs

var All = []any{
	ReapExpiredMultipartUploads{},
	ReapExpiredS3Credentials{},
	SweepStorageOrphans{},
	ScrubStorageIntegrity{},
	CreateSQLiteBackup{},
	EvaluateBucketLifecycle{},
}
