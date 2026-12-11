package bucketvectors

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/validation"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/apireq"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/vectors"
	"github.com/bgalush/snowys3/middleware"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

const (
	maxIndexBodyBytes int64 = 256 << 10
	maxQueryBodyBytes int64 = 1 << 20
	maxPutBodyBytes   int64 = 32 << 20
)

// ListIndexes handles GET /snowy/api/v1/buckets/{bucket}/vectors/indexes.
func ListIndexes(r *web.Request) *web.Response {
	svc, ref, err := authorizeBucketView(r)
	if err != nil {
		return web.Fail(err)
	}

	limit, cursor, err := parseListPageParams(r)
	if err != nil {
		return web.Fail(err)
	}

	res, err := svc.Vectors.ListIndexes(r, ref, vectors.ListIndexesInput{
		Limit:  limit,
		Cursor: cursor,
	})
	if err != nil {
		return web.Fail(mapVectorError(err, false))
	}
	if res.Items == nil {
		res.Items = []vectors.Index{}
	}
	return web.JSON(res)
}

// CreateIndex handles POST /snowy/api/v1/buckets/{bucket}/vectors/indexes.
func CreateIndex(r *web.Request) *web.Response {
	svc, ref, err := authorizeBucketGrant(r, models.PermManage)
	if err != nil {
		return web.Fail(err)
	}

	in, err := apireq.DecodeStrictJSON[vectors.CreateIndexInput](r, maxIndexBodyBytes, false)
	if err != nil {
		return web.Fail(err)
	}
	if vectors.ValidateIndexName(in.Name) {
		middleware.SetAuditResource(r, "vector_index", ref.Name+"/"+in.Name)
	}

	idx, err := svc.Vectors.CreateIndex(r, ref, in)
	if err != nil {
		return web.Fail(mapVectorError(err, false))
	}
	if idx.NonFilterableMetadataKeys == nil {
		idx.NonFilterableMetadataKeys = []string{}
	}
	return web.Created(idx)
}

// ShowIndex handles GET /snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}.
func ShowIndex(r *web.Request) *web.Response {
	svc, ref, err := authorizeBucketView(r)
	if err != nil {
		return web.Fail(err)
	}

	idx, err := svc.Vectors.GetIndex(r, ref, r.PathValue("index"))
	if err != nil {
		return web.Fail(mapVectorError(err, false))
	}
	if idx.NonFilterableMetadataKeys == nil {
		idx.NonFilterableMetadataKeys = []string{}
	}
	return web.JSON(idx)
}

// DestroyIndex handles DELETE /snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}.
func DestroyIndex(r *web.Request) *web.Response {
	svc, ref, err := authorizeBucketGrant(r, models.PermManage)
	if err != nil {
		return web.Fail(err)
	}

	if err := svc.Vectors.DeleteIndex(r, ref, r.PathValue("index")); err != nil {
		return web.Fail(mapVectorError(err, false))
	}
	return web.NoContent()
}

func authorizeBucketView(r *web.Request) (*services.Services, vectors.BucketRef, error) {
	if err := auth.Authenticated(r); err != nil {
		return nil, vectors.BucketRef{}, err
	}
	svc, bkt, err := lookupBucket(r)
	if err != nil {
		return nil, vectors.BucketRef{}, err
	}
	if err := auth.Authorize(r, models.ViewBucket(&bkt)); err != nil {
		return nil, vectors.BucketRef{}, err
	}
	return svc, bucketRef(bkt), nil
}

func authorizeBucketGrant(r *web.Request, perm models.GrantPermission) (*services.Services, vectors.BucketRef, error) {
	if err := auth.Authenticated(r); err != nil {
		return nil, vectors.BucketRef{}, err
	}
	svc, bkt, err := lookupBucket(r)
	if err != nil {
		return nil, vectors.BucketRef{}, err
	}
	if err := auth.Authorize(r, requireBucketGrant(&bkt, perm)); err != nil {
		return nil, vectors.BucketRef{}, err
	}
	return svc, bucketRef(bkt), nil
}

func requireBucketGrant(bucket *storage.Bucket, perm models.GrantPermission) auth.Ability[models.User] {
	return func(ctx context.Context, user *models.User) error {
		perms, err := s3auth.EffectiveOwnerPermissions(ctx, user, bucket)
		if err != nil {
			return err
		}
		return auth.Allow(perms[perm])
	}
}

func lookupBucket(r *web.Request) (*services.Services, storage.Bucket, error) {
	svc := services.From(r)
	if svc == nil || svc.Store == nil || svc.Vectors == nil {
		return nil, storage.Bucket{}, errors.New("vector storage service is not configured")
	}
	bkt, err := svc.Store.GetBucket(r, r.PathValue("bucket"))
	if err != nil {
		if errors.Is(err, storage.ErrNoSuchBucket) || errors.Is(err, storage.ErrInvalidBucketName) {
			return nil, storage.Bucket{}, web.Errorf(http.StatusNotFound, "Bucket not found.")
		}
		return nil, storage.Bucket{}, err
	}
	return svc, bkt, nil
}

func bucketRef(bkt storage.Bucket) vectors.BucketRef {
	return vectors.BucketRef{
		ID:          bkt.ID,
		Name:        bkt.Name,
		StorageType: bkt.StorageType,
	}
}

func parseListPageParams(r *web.Request) (int, string, error) {
	q := r.URL.Query()

	var limit int
	if vals, ok := q["limit"]; ok {
		if len(vals) > 1 {
			return 0, "", invalidQueryField("limit", "The limit query parameter must not be repeated.")
		}
		rawLimit := strings.TrimSpace(vals[0])
		n, err := strconv.Atoi(rawLimit)
		if rawLimit == "" || err != nil || n < 1 || n > vectors.MaxPageLimit {
			return 0, "", invalidQueryField("limit", fmt.Sprintf("The limit query parameter must be an integer between 1 and %d.", vectors.MaxPageLimit))
		}
		limit = n
	}

	var cursor string
	if vals, ok := q["cursor"]; ok {
		if len(vals) > 1 {
			return 0, "", invalidQueryField("cursor", "The cursor query parameter must not be repeated.")
		}
		rawCursor := strings.TrimSpace(vals[0])
		if rawCursor == "" {
			return 0, "", invalidQueryField("cursor", "The cursor query parameter is invalid.")
		}
		cursor = rawCursor
	}

	return limit, cursor, nil
}

func invalidQueryField(field, msg string) error {
	return &web.InputError{
		Fields: validation.Errors{{
			Field:    field,
			Messages: []string{msg},
		}},
	}
}

func mapVectorError(err error, remapVectorsToItems bool) error {
	switch {
	case errors.Is(err, vectors.ErrIndexNotFound):
		return web.Errorf(http.StatusNotFound, "Vector index not found.")
	case errors.Is(err, vectors.ErrIndexAlreadyExists):
		return web.Errorf(http.StatusConflict, "Vector index already exists.")
	case errors.Is(err, storage.ErrQuotaExceeded):
		return web.Errorf(http.StatusForbidden, "Storage quota exceeded.")
	case errors.Is(err, storage.ErrInsufficientStorage):
		return web.Errorf(http.StatusInsufficientStorage, "Insufficient storage space available.")
	}

	var ve *vectors.ValidationError
	if errors.As(err, &ve) {
		return validationErrorToInputError(ve, remapVectorsToItems)
	}
	if errors.Is(err, vectors.ErrValidation) {
		return invalidQueryField("request", err.Error())
	}
	return err
}

func validationErrorToInputError(ve *vectors.ValidationError, remapVectorsToItems bool) error {
	if ve == nil || len(ve.FieldErrors) == 0 {
		msg := "Validation failed."
		if ve != nil && ve.Message != "" {
			msg = ve.Message
		}
		return invalidQueryField("request", msg)
	}

	keys := make([]string, 0, len(ve.FieldErrors))
	for k := range ve.FieldErrors {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	fields := make(validation.Errors, 0, len(keys))
	for _, k := range keys {
		fieldName := k
		if remapVectorsToItems {
			if fieldName == "vectors" {
				fieldName = "items"
			} else if rest, ok := strings.CutPrefix(fieldName, "vectors["); ok {
				fieldName = "items[" + rest
			}
		}
		fields = append(fields, validation.FieldError{
			Field:    fieldName,
			Messages: []string{ve.FieldErrors[k]},
		})
	}
	return &web.InputError{Fields: fields}
}
