package encryption

import (
	"errors"
	"net/http"

	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/apireq"
)

type rotateRequest struct {
	DryRun bool `json:"dry_run"`
}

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
	DryRun               bool     `json:"dry_run"`
}

// Rotate handles POST /snowy/api/v1/encryption/rotate with optional JSON body {"dry_run": bool}.
func Rotate(r *web.Request) *web.Response {
	if err := actions.AuthorizeEncryptionRotate(r); err != nil {
		return web.Fail(err)
	}
	if err := actions.EnforceEncryptionRotateRateLimit(r); err != nil {
		return web.Fail(err)
	}

	req, err := apireq.DecodeStrictJSON[rotateRequest](r, apireq.DefaultMaxJSONBytes, true)
	if err != nil {
		return web.Fail(err)
	}

	res, err := actions.RotateEncryptionKeys(r, req.DryRun)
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
				DryRun:               partial.Result.DryRun,
			}).WithStatus(http.StatusUnprocessableEntity)
		}
		return web.Fail(err)
	}
	return web.JSON(res)
}
