package encryption

import (
	"errors"
	"net/http"

	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
)

type rotateErrorResponse struct {
	Message              string   `json:"message"`
	RewrappedBlobs       int64    `json:"rewrapped_blobs"`
	RewrappedCredentials int64    `json:"rewrapped_credentials"`
	RewrappedWebhooks    int64    `json:"rewrapped_webhooks"`
	SkippedCurrent       int64    `json:"skipped_current"`
	FailedBlobs          int64    `json:"failed_blobs,omitempty"`
	FailedCredentials    int64    `json:"failed_credentials,omitempty"`
	FailedWebhooks       int64    `json:"failed_webhooks,omitempty"`
	FailedBlobIDs        []int64  `json:"failed_blob_ids,omitempty"`
	FailedCredentialIDs  []int64  `json:"failed_credential_ids,omitempty"`
	FailedWebhookNames   []string `json:"failed_webhook_names,omitempty"`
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
				RewrappedWebhooks:    partial.Result.RewrappedWebhooks,
				SkippedCurrent:       partial.Result.SkippedCurrent,
				FailedBlobs:          partial.Result.FailedBlobs,
				FailedCredentials:    partial.Result.FailedCredentials,
				FailedWebhooks:       partial.Result.FailedWebhooks,
				FailedBlobIDs:        partial.Result.FailedBlobIDs,
				FailedCredentialIDs:  partial.Result.FailedCredentialIDs,
				FailedWebhookNames:   partial.Result.FailedWebhookNames,
			}).WithStatus(http.StatusUnprocessableEntity)
		}
		return web.Fail(err)
	}
	return web.JSON(res)
}
