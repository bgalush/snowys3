package actions

import (
	"context"
	"errors"
	"fmt"

	"go.laravel.com/auth"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

// BucketWebsite is the Control-Plane JSON representation of a bucket's
// Static Website Hosting (?website) configuration.
type BucketWebsite struct {
	Bucket                string                        `json:"bucket"`
	IndexDocument         *storage.WebsiteIndexDocument `json:"index_document,omitempty"`
	ErrorDocument         *storage.WebsiteErrorDocument `json:"error_document,omitempty"`
	RedirectAllRequestsTo *storage.WebsiteRedirectAll   `json:"redirect_all_requests_to,omitempty"`
	RoutingRules          []storage.WebsiteRoutingRule  `json:"routing_rules,omitempty"`
}

// GetBucketWebsite returns the Static Website Hosting configuration for bucketName.
// Admins, auditors, and the bucket owner may read it; returns 404 when the bucket or
// configuration does not exist.
func GetBucketWebsite(ctx context.Context, bucketName string) (BucketWebsite, error) {
	if models.CurrentUser(ctx) == nil {
		return BucketWebsite{}, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return BucketWebsite{}, err
	}

	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return BucketWebsite{}, err
	}
	if err := auth.Authorize(ctx, models.ViewBucketWebsite(&bkt)); err != nil {
		return BucketWebsite{}, err
	}

	cfg, err := svc.Store.GetBucketWebsite(ctx, bkt.Name)
	if err != nil {
		if errors.Is(err, storage.ErrNoSuchWebsiteConfiguration) {
			return BucketWebsite{}, notFoundErr("Website configuration not found.")
		}
		return BucketWebsite{}, mapBucketStorageError(err)
	}
	return websiteConfigToView(bkt.Name, cfg), nil
}

// PutBucketWebsite creates or replaces the Static Website Hosting configuration
// for bucketName (admin or bucket owner only).
func PutBucketWebsite(ctx context.Context, bucketName string, cfg storage.WebsiteConfig) (BucketWebsite, error) {
	if models.CurrentUser(ctx) == nil {
		return BucketWebsite{}, auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return BucketWebsite{}, err
	}

	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return BucketWebsite{}, err
	}
	if err := auth.Authorize(ctx, models.ManageBucketWebsite(&bkt)); err != nil {
		return BucketWebsite{}, err
	}

	if err := storage.ValidateWebsiteConfig(cfg); err != nil {
		return BucketWebsite{}, invalidField("website", err.Error())
	}

	if err := svc.Store.PutBucketWebsite(ctx, bkt.Name, cfg); err != nil {
		if errors.Is(err, storage.ErrInvalidArgument) {
			return BucketWebsite{}, invalidField("website", err.Error())
		}
		return BucketWebsite{}, fmt.Errorf("put website config for %q: %w", bkt.Name, mapBucketStorageError(err))
	}
	return websiteConfigToView(bkt.Name, cfg), nil
}

// DeleteBucketWebsite clears the Static Website Hosting configuration for
// bucketName idempotently (admin or bucket owner only).
func DeleteBucketWebsite(ctx context.Context, bucketName string) error {
	if models.CurrentUser(ctx) == nil {
		return auth.ErrUnauthenticated
	}
	svc, err := requireStorageServices(ctx)
	if err != nil {
		return err
	}

	bkt, err := findBucketByName(ctx, bucketName)
	if err != nil {
		return err
	}
	if err := auth.Authorize(ctx, models.ManageBucketWebsite(&bkt)); err != nil {
		return err
	}

	if err := svc.Store.DeleteBucketWebsite(ctx, bkt.Name); err != nil {
		return mapBucketStorageError(err)
	}
	return nil
}

func websiteConfigToView(bucket string, cfg storage.WebsiteConfig) BucketWebsite {
	cp := cfg.Clone()
	return BucketWebsite{
		Bucket:                bucket,
		IndexDocument:         cp.IndexDocument,
		ErrorDocument:         cp.ErrorDocument,
		RedirectAllRequestsTo: cp.RedirectAllRequestsTo,
		RoutingRules:          cp.RoutingRules,
	}
}
