package feature_test

import (
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/jobs"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/tests"
)

func TestReapExpiredS3CredentialsJob(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()

	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "alice"
	})

	shortExp := client.Now().Add(1 * time.Hour)
	exactExp := client.Now().Add(2 * time.Hour)
	longExp := client.Now().Add(24 * time.Hour)

	expiredCred := client.Create(factories.S3Credential, func(c *models.S3Credential) {
		c.UserID = alice.ID
		c.Name = "expired-key"
		c.ExpiresAt = &shortExp
	})
	boundaryCred := client.Create(factories.S3Credential, func(c *models.S3Credential) {
		c.UserID = alice.ID
		c.Name = "boundary-key"
		c.ExpiresAt = &exactExp
	})
	activeCred := client.Create(factories.S3Credential, func(c *models.S3Credential) {
		c.UserID = alice.ID
		c.Name = "active-key"
		c.ExpiresAt = &longExp
	})
	permanentCred := client.Create(factories.S3Credential, func(c *models.S3Credential) {
		c.UserID = alice.ID
		c.Name = "permanent-key"
		c.ExpiresAt = nil
	})

	// Advance 2 hours: shortExp (< now) and exactExp (== now) are expired; longExp and nil remain active.
	client.Travel(2 * time.Hour)

	if err := (jobs.ReapExpiredS3Credentials{}).Handle(client.Context()); err != nil {
		t.Fatalf("ReapExpiredS3Credentials.Handle: %v", err)
	}

	client.AssertDatabaseMissing("s3_credentials", db.Values{"access_key_id": expiredCred.AccessKeyID})
	client.AssertDatabaseMissing("s3_credentials", db.Values{"access_key_id": boundaryCred.AccessKeyID})
	client.AssertDatabaseHas("s3_credentials", db.Values{"access_key_id": activeCred.AccessKeyID})
	client.AssertDatabaseHas("s3_credentials", db.Values{"access_key_id": permanentCred.AccessKeyID})

	// Second reaper pass finds 0 expired rows.
	reaped, err := actions.ReapExpiredS3Credentials(client.Context())
	if err != nil || reaped != 0 {
		t.Fatalf("second ReapExpiredS3Credentials = (%d, %v), want (0, nil)", reaped, err)
	}
}
