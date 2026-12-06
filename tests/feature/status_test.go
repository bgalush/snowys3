package feature_test

import (
	"testing"

	laravel "go.laravel.com"

	"github.com/bgalush/snowys3/internal/build"
	"github.com/bgalush/snowys3/tests"
)

func TestStatusEndpoint(t *testing.T) {
	client := tests.New(t)

	client.GetJSON("/snowy/api/v1/status").
		AssertOK().
		AssertJSON(map[string]any{
			"status":          "ok",
			"version":         build.Version,
			"laravel_version": laravel.Version,
		})
}

func TestLandingPage(t *testing.T) {
	client := tests.New(t)

	client.Get("/snowy").
		AssertOK().
		AssertSee("SnowyS3")
}
