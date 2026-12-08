package s3

import (
	"github.com/bgalush/snowys3/internal/lifecycle"
	"github.com/bgalush/snowys3/internal/storage"
)

// setExpirationHeader evaluates bkt's lifecycle configuration for obj and sets
// the x-amz-expiration response header when a current-object Expiration rule matches.
//
// On versioned buckets, noncurrent versions and delete markers never emit
// x-amz-expiration. When knownTagsProvided is true, knownTags are used directly
// without any store query; otherwise tags are loaded lazily via a read-only
// Store.GetObjectTagging call ONLY when obj.TagCount > 0 and an enabled Expiration
// rule with tag filters passes prefix and size checks.
func (rc *requestContext) setExpirationHeader(bkt storage.Bucket, obj storage.Object, knownTags map[string]string, knownTagsProvided bool) {
	if bkt.LifecycleJSON == "" || !obj.IsLatest || obj.IsDeleteMarker {
		return
	}
	lastMod := obj.UpdatedAt
	if lastMod.IsZero() {
		lastMod = obj.CreatedAt
	}

	var getTags func() (map[string]string, error)
	if knownTagsProvided {
		getTags = func() (map[string]string, error) {
			return knownTags, nil
		}
	} else if obj.TagCount > 0 {
		getTags = func() (map[string]string, error) {
			out, err := rc.svc.Store.GetObjectTagging(rc.ctx(), storage.GetObjectTaggingInput{
				Bucket:    bkt.Name,
				Key:       obj.Key,
				VersionID: obj.VersionID,
			})
			if err != nil {
				return nil, err
			}
			return out.Tags, nil
		}
	}

	hdr, err := lifecycle.EvaluateExpirationHeader(bkt.LifecycleJSON, obj.Key, obj.Size, lastMod, getTags)
	if err != nil {
		if rc.h.cfg.Logger != nil {
			rc.h.cfg.Logger.WarnContext(rc.ctx(), "failed to evaluate lifecycle expiration header",
				"request_id", rc.reqID,
				"bucket", bkt.Name,
				"key", obj.Key,
				"error", err,
			)
		}
		return
	}
	if hdr != "" {
		rc.w.Header().Set("x-amz-expiration", hdr)
	}
}
