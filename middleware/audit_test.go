package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/audit"
)

func TestClassifyBucketVectorAuditMetadata(t *testing.T) {
	t.Parallel()

	cases := []struct {
		method       string
		path         string
		bucket       string
		index        string
		wantCategory audit.Category
		wantAction   string
		wantResType  string
		wantResID    string
	}{
		{
			method:       http.MethodGet,
			path:         "/snowy/api/v1/buckets/docs/vectors/indexes",
			bucket:       "docs",
			wantCategory: audit.CategoryControl,
			wantAction:   "ControlPlane.ListVectorIndexes",
			wantResType:  "vector_index",
			wantResID:    "docs",
		},
		{
			method:       http.MethodPost,
			path:         "/snowy/api/v1/buckets/docs/vectors/indexes",
			bucket:       "docs",
			wantCategory: audit.CategoryControl,
			wantAction:   "ControlPlane.CreateVectorIndex",
			wantResType:  "vector_index",
			wantResID:    "docs",
		},
		{
			method:       http.MethodGet,
			path:         "/snowy/api/v1/buckets/docs/vectors/indexes/default",
			bucket:       "docs",
			index:        "default",
			wantCategory: audit.CategoryControl,
			wantAction:   "ControlPlane.GetVectorIndex",
			wantResType:  "vector_index",
			wantResID:    "docs/default",
		},
		{
			method:       http.MethodDelete,
			path:         "/snowy/api/v1/buckets/docs/vectors/indexes/default",
			bucket:       "docs",
			index:        "default",
			wantCategory: audit.CategoryControl,
			wantAction:   "ControlPlane.DeleteVectorIndex",
			wantResType:  "vector_index",
			wantResID:    "docs/default",
		},
		{
			method:       http.MethodPost,
			path:         "/snowy/api/v1/buckets/docs/vectors/indexes/default/put",
			bucket:       "docs",
			index:        "default",
			wantCategory: audit.CategoryDataMutation,
			wantAction:   "ControlPlane.PutVectors",
			wantResType:  "vector_index",
			wantResID:    "docs/default",
		},
		{
			method:       http.MethodPost,
			path:         "/snowy/api/v1/buckets/docs/vectors/indexes/default/delete",
			bucket:       "docs",
			index:        "default",
			wantCategory: audit.CategoryDataMutation,
			wantAction:   "ControlPlane.DeleteVectors",
			wantResType:  "vector_index",
			wantResID:    "docs/default",
		},
		{
			method:       http.MethodPost,
			path:         "/snowy/api/v1/buckets/docs/vectors/indexes/default/get",
			bucket:       "docs",
			index:        "default",
			wantCategory: audit.CategoryDataRead,
			wantAction:   "ControlPlane.GetVectors",
			wantResType:  "vector_index",
			wantResID:    "docs/default",
		},
		{
			method:       http.MethodGet,
			path:         "/snowy/api/v1/buckets/docs/vectors/indexes/default/items",
			bucket:       "docs",
			index:        "default",
			wantCategory: audit.CategoryDataRead,
			wantAction:   "ControlPlane.ListVectorItems",
			wantResType:  "vector_index",
			wantResID:    "docs/default",
		},
		{
			method:       http.MethodHead,
			path:         "/snowy/api/v1/buckets/docs/vectors/indexes/default/items",
			bucket:       "docs",
			index:        "default",
			wantCategory: audit.CategoryDataRead,
			wantAction:   "ControlPlane.ListVectorItems",
			wantResType:  "vector_index",
			wantResID:    "docs/default",
		},
		{
			method:       http.MethodPost,
			path:         "/snowy/api/v1/buckets/docs/vectors/indexes/default/query",
			bucket:       "docs",
			index:        "default",
			wantCategory: audit.CategoryDataRead,
			wantAction:   "ControlPlane.QueryVectors",
			wantResType:  "vector_index",
			wantResID:    "docs/default",
		},
	}

	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			t.Parallel()
			if got := classifyControlPlaneCategory(tc.method, tc.path); got != tc.wantCategory {
				t.Errorf("category = %q, want %q", got, tc.wantCategory)
			}
			if got := classifyControlPlaneAction(tc.method, tc.path); got != tc.wantAction {
				t.Errorf("action = %q, want %q", got, tc.wantAction)
			}

			httpReq := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.bucket != "" {
				httpReq.SetPathValue("bucket", tc.bucket)
			}
			if tc.index != "" {
				httpReq.SetPathValue("index", tc.index)
			}
			resType, resID := inferControlPlaneResource(&web.Request{Request: httpReq})
			if resType != tc.wantResType || resID != tc.wantResID {
				t.Errorf("resource = (%q, %q), want (%q, %q)", resType, resID, tc.wantResType, tc.wantResID)
			}
		})
	}

	if got := controlPlaneErrorCode(http.StatusInsufficientStorage); got != "InsufficientStorage" {
		t.Errorf("controlPlaneErrorCode(507) = %q, want InsufficientStorage", got)
	}
}
