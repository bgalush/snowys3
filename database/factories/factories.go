package factories

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"go.laravel.com/db"
	"go.laravel.com/factory"

	"github.com/bgalush/snowys3/models"
)

// User builds an enabled human member whose password is "password".
var User = factory.New(func(fake *factory.Faker) models.User {
	return models.User{
		Username: "user-" + strings.ToLower(fake.Unique().Alphanumeric(10)),
		Kind:     models.KindHuman,
		Role:     models.RoleMember,
		Password: new(fake.Password()),
	}
})

// Admin builds an enabled human administrator whose password is "password".
var Admin = User.State(AsAdmin)

// ServiceUser builds an enabled service member with no password.
var ServiceUser = User.State(AsService)

// Auditor builds an enabled human auditor whose password is "password".
var Auditor = User.State(AsAuditor)

// DisabledUser builds a disabled human member whose password is "password".
var DisabledUser = User.State(Disabled)

// APIToken builds a personal API token belonging to a generated User.
var APIToken = factory.New(func(fake *factory.Faker) models.APIToken {
	tokenID := fake.Unique().Alphanumeric(24)
	rawToken := "snowy_tok_" + tokenID + "_" + fake.Alphanumeric(32)
	sum := sha256.Sum256([]byte(rawToken))
	return models.APIToken{
		TokenID:   tokenID,
		Name:      "tok-" + strings.ToLower(fake.Unique().Alphanumeric(10)),
		TokenHash: hex.EncodeToString(sum[:]),
	}
}).For("user", User)

// S3Credential builds an S3 credential with Inherit grants belonging to a generated User.
var S3Credential = factory.New(func(fake *factory.Faker) models.S3Credential {
	return models.S3Credential{
		Name:            "key-" + strings.ToLower(fake.Unique().Alphanumeric(10)),
		AccessKeyID:     "SNOWY" + strings.ToUpper(fake.Unique().Alphanumeric(15)),
		SecretAccessKey: "plain:" + fake.Alphanumeric(40),
		Grants:          models.CredentialGrants{Inherit: true},
	}
}).For("user", User)

// BucketGrant builds a bucket grant with read+list permissions belonging to a generated User.
// Callers must supply BucketID via an override or state before inserting.
var BucketGrant = factory.New(func(_ *factory.Faker) models.BucketGrant {
	return models.BucketGrant{
		Permissions: db.NewJSON([]models.GrantPermission{models.PermRead, models.PermList}),
	}
}).For("user", User)

// AsAdmin sets the user's role to admin.
func AsAdmin(_ *factory.Faker, user *models.User) {
	user.Role = models.RoleAdmin
}

// AsAuditor sets the user's role to auditor.
func AsAuditor(_ *factory.Faker, user *models.User) {
	user.Role = models.RoleAuditor
}

// AsService sets the user's kind to service and clears its password.
func AsService(_ *factory.Faker, user *models.User) {
	user.Kind = models.KindService
	user.Password = nil
}

// Disabled marks the user as disabled at the faker's current time.
func Disabled(fake *factory.Faker, user *models.User) {
	user.DisabledAt = new(fake.Now())
}
