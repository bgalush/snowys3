package bucketlifecycle

import (
	"go.laravel.com/validation"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
)

// Store handles POST /snowy/api/v1/buckets/{bucket}/lifecycle/run (with optional ?dry_run=true|false).
func Store(r *web.Request) *web.Response {
	dryRun, err := parseDryRunParam(r)
	if err != nil {
		return web.Fail(err)
	}

	res, err := actions.RunBucketLifecycle(r, r.PathValue("bucket"), dryRun)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(res)
}

func parseDryRunParam(r *web.Request) (bool, error) {
	vals, ok := r.URL.Query()["dry_run"]
	if !ok {
		return false, nil
	}
	if len(vals) != 1 {
		return false, invalidDryRunQueryError()
	}
	switch vals[0] {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, invalidDryRunQueryError()
	}
}

func invalidDryRunQueryError() error {
	return &web.InputError{
		Fields: validation.Errors{{
			Field:    "dry_run",
			Messages: []string{"The dry_run query parameter must be true or false."},
		}},
	}
}
