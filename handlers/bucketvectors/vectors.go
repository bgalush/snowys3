package bucketvectors

import (
	"encoding/json"

	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/apireq"
	"github.com/bgalush/snowys3/internal/vectors"
	"github.com/bgalush/snowys3/models"
)

// PutVectorsRequest is the JSON request body for POST .../put.
type PutVectorsRequest struct {
	Items []vectors.VectorInput `json:"items"`
}

// PutVectorsResponse is the JSON response body for POST .../put.
type PutVectorsResponse struct {
	Upserted int `json:"upserted"`
}

// GetVectorsResponse is the JSON response body for POST .../get.
type GetVectorsResponse struct {
	Items []vectors.VectorItem `json:"items"`
}

// DeleteVectorsRequest is the JSON request body for POST .../delete.
type DeleteVectorsRequest struct {
	Keys []string `json:"keys"`
}

// DeleteVectorsResponse is the JSON response body for POST .../delete.
type DeleteVectorsResponse struct {
	Deleted int `json:"deleted"`
}

// QueryVectorsResponse is the JSON response body for POST .../query.
type QueryVectorsResponse struct {
	Items []vectors.QueryHit `json:"items"`
}

type queryVectorsRequest struct {
	Vector         []float32       `json:"vector"`
	TopK           *int            `json:"top_k,omitempty"`
	Filter         json.RawMessage `json:"filter,omitempty"`
	MaxDistance    *float64        `json:"max_distance,omitempty"`
	ReturnDistance *bool           `json:"return_distance,omitempty"`
	ReturnMetadata *bool           `json:"return_metadata,omitempty"`
	ReturnVector   bool            `json:"return_vector,omitempty"`
}

// Put handles POST /snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/put.
func Put(r *web.Request) *web.Response {
	svc, ref, err := authorizeBucketGrant(r, models.PermWrite)
	if err != nil {
		return web.Fail(err)
	}

	req, err := apireq.DecodeStrictJSON[PutVectorsRequest](r, maxPutBodyBytes, false)
	if err != nil {
		return web.Fail(err)
	}

	upserted, err := svc.Vectors.PutVectors(r, ref, r.PathValue("index"), req.Items)
	if err != nil {
		return web.Fail(mapVectorError(err, true))
	}
	return web.JSON(PutVectorsResponse{Upserted: upserted})
}

// Get handles POST /snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/get.
func Get(r *web.Request) *web.Response {
	svc, ref, err := authorizeBucketGrant(r, models.PermRead)
	if err != nil {
		return web.Fail(err)
	}

	in, err := apireq.DecodeStrictJSON[vectors.GetVectorsInput](r, maxIndexBodyBytes, false)
	if err != nil {
		return web.Fail(err)
	}

	items, err := svc.Vectors.GetVectors(r, ref, r.PathValue("index"), in)
	if err != nil {
		return web.Fail(mapVectorError(err, false))
	}
	if items == nil {
		items = []vectors.VectorItem{}
	}
	return web.JSON(GetVectorsResponse{Items: items})
}

// ListItems handles GET /snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/items.
func ListItems(r *web.Request) *web.Response {
	svc, ref, err := authorizeBucketGrant(r, models.PermList)
	if err != nil {
		return web.Fail(err)
	}

	in, err := parseListItemsParams(r)
	if err != nil {
		return web.Fail(err)
	}

	res, err := svc.Vectors.ListItems(r, ref, r.PathValue("index"), in)
	if err != nil {
		return web.Fail(mapVectorError(err, false))
	}
	if res.Items == nil {
		res.Items = []vectors.VectorItem{}
	}
	return web.JSON(res)
}

// Delete handles POST /snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/delete.
func Delete(r *web.Request) *web.Response {
	svc, ref, err := authorizeBucketGrant(r, models.PermDelete)
	if err != nil {
		return web.Fail(err)
	}

	req, err := apireq.DecodeStrictJSON[DeleteVectorsRequest](r, maxIndexBodyBytes, false)
	if err != nil {
		return web.Fail(err)
	}

	deleted, err := svc.Vectors.DeleteVectors(r, ref, r.PathValue("index"), req.Keys)
	if err != nil {
		return web.Fail(mapVectorError(err, false))
	}
	return web.JSON(DeleteVectorsResponse{Deleted: deleted})
}

// Query handles POST /snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/query.
func Query(r *web.Request) *web.Response {
	svc, ref, err := authorizeBucketGrant(r, models.PermRead)
	if err != nil {
		return web.Fail(err)
	}

	req, err := apireq.DecodeStrictJSON[queryVectorsRequest](r, maxQueryBodyBytes, false)
	if err != nil {
		return web.Fail(err)
	}

	in := vectors.QueryInput{
		Vector:         req.Vector,
		Filter:         req.Filter,
		MaxDistance:    req.MaxDistance,
		ReturnDistance: req.ReturnDistance,
		ReturnMetadata: req.ReturnMetadata,
		ReturnVector:   req.ReturnVector,
	}
	if req.TopK != nil {
		if *req.TopK == 0 {
			in.TopK = -1
		} else {
			in.TopK = *req.TopK
		}
	}

	hits, err := svc.Vectors.QueryVectors(r, ref, r.PathValue("index"), in)
	if err != nil {
		return web.Fail(mapVectorError(err, false))
	}
	if hits == nil {
		hits = []vectors.QueryHit{}
	}
	return web.JSON(QueryVectorsResponse{Items: hits})
}

func parseListItemsParams(r *web.Request) (vectors.ListItemsInput, error) {
	limit, cursor, err := parseListPageParams(r)
	if err != nil {
		return vectors.ListItemsInput{}, err
	}

	q := r.URL.Query()
	var prefix string
	if vals, ok := q["prefix"]; ok {
		if len(vals) > 1 {
			return vectors.ListItemsInput{}, invalidQueryField("prefix", "The prefix query parameter must not be repeated.")
		}
		prefix = vals[0]
	}

	var returnMetadata *bool
	if vals, ok := q["return_metadata"]; ok {
		if len(vals) > 1 {
			return vectors.ListItemsInput{}, invalidQueryField("return_metadata", "The return_metadata query parameter must not be repeated.")
		}
		switch vals[0] {
		case "true":
			returnMetadata = new(true)
		case "false":
			returnMetadata = new(false)
		default:
			return vectors.ListItemsInput{}, invalidQueryField("return_metadata", "The return_metadata query parameter must be true or false.")
		}
	}

	return vectors.ListItemsInput{
		Limit:          limit,
		Cursor:         cursor,
		Prefix:         prefix,
		ReturnMetadata: returnMetadata,
	}, nil
}
