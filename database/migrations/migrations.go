package migrations

import "go.laravel.com/db"

// SchemaVersion is the SQLite PRAGMA user_version integer stamped by the latest
// canonical SnowyS3 migration. Startup and offline restore validate against it.
const SchemaVersion = 1

var All = []db.Migration{
	{Name: "0001_v1_baseline", Run: v1Baseline},
}
