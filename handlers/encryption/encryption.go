package encryption

import (
	"errors"
	"net/http"

	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
)

type rotateErrorResponse struct {
	Message              string  `json:"message"`
	RewrappedBlobs       int64   `json:"rewrapped_blobs"`
	RewrappedCredentials int64   `json:"rewrapped_credentials"`
	SkippedCurrent       int64   `json:"skipped_current"`
	FailedBlobs          int64   `json:"failed_blobs,omitempty"`
	FailedCredentials    int64   `json:"failed_credentials,omitempty"`
	FailedBlobIDs        []int64 `json:"failed_blob_ids,omitempty"`
	FailedCredentialIDs  []int64 `json:"failed_credential_ids,omitempty"`
}

// Rotate handles POST /snowy/api/v1/encryption/rotate.
func Rotate(r *web.Request) *web.Response {
	res, err := actions.RotateEncryptionKeys(r)
	if err != nil {
		var partial *actions.EncryptionRotatePartialError
		if errors.As(err, &partial) {
			return web.JSON(rotateErrorResponse{
				Message:              partial.Message,
				RewrappedBlobs:       partial.Result.RewrappedBlobs,
				RewrappedCredentials: partial.Result.RewrappedCredentials,
				SkippedCurrent:       partial.Result.SkippedCurrent,
				FailedBlobs:          partial.Result.FailedBlobs,
				FailedCredentials:    partial.Result.FailedCredentials,
				FailedBlobIDs:        partial.Result.FailedBlobIDs,
				FailedCredentialIDs:  partial.Result.FailedCredentialIDs,
			}).WithStatus(http.StatusUnprocessableEntity)
		}
		return web.Fail(err)
	}
	return web.JSON(res)
}
