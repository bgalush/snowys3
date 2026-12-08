package encryption

import (
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
)

// Rotate handles POST /snowy/api/v1/encryption/rotate.
func Rotate(r *web.Request) *web.Response {
	res, err := actions.RotateEncryptionKeys(r)
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(res)
}
