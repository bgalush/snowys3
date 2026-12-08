package middleware

import (
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/models"
)

// BearerUser authenticates a Control-Plane request from its Authorization: Bearer token.
func BearerUser(r *web.Request) (*models.User, error) {
	user, err := actions.AuthenticateBearerToken(r, r.BearerToken())
	if err == nil && user != nil {
		SetAuditActor(r, user.ID, audit.AuthTypeBearer)
	}
	return user, err
}
