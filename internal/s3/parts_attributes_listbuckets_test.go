package s3_test

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

func createTestMultipartObject(t *testing.T, env *testEnv, cred testCred, bucket, key string, parts [][]byte, checksumAlg, checksumType string) (etag string, partChecksums []string) {
	t.Helper()
	initHdrs := map[string]string{}
	if checksumAlg != "" {
		initHdrs["x-amz-checksum-algorithm"] = checksumAlg
	}
	if checksumType != "" {
		initHdrs["x-amz-checksum-type"] = checksumType
	}
	initRec := env.do(env.newSignedReq(http.MethodPost, "/"+bucket+"/"+key+"?uploads", "", nil, cred, "", initHdrs))
	if initRec.Code != http.StatusOK {
		t.Fatalf("CreateMultipartUpload %s/%s = %d %s", bucket, key, initRec.Code, initRec.Body.String())
	}
	var initRes s3.InitiateMultipartUploadResult
	if err := xml.Unmarshal(initRec.Body.Bytes(), &initRes); err != nil {
		t.Fatalf("unmarshal InitiateMultipartUploadResult: %v", err)
	}

	var completeBuf strings.Builder
	completeBuf.WriteString("<CompleteMultipartUpload>")
	partChecksums = make([]string, len(parts))
	for i, data := range parts {
		partNum := i + 1
		upHdrs := map[string]string{}
		if checksumAlg != "" {
			upHdrs["x-amz-checksum-algorithm"] = checksumAlg
		}
		target := fmt.Sprintf("/%s/%s?partNumber=%d&uploadId=%s", bucket, key, partNum, url.QueryEscape(initRes.UploadID))
		upRec := env.do(env.newSignedReq(http.MethodPut, target, "", data, cred, "", upHdrs))
		if upRec.Code != http.StatusOK {
			t.Fatalf("UploadPart %d = %d %s", partNum, upRec.Code, upRec.Body.String())
		}
		partETag := upRec.Header().Get("ETag")
		if checksumAlg != "" {
			alg, _ := storage.ParseChecksumAlgorithm(checksumAlg)
			partChecksums[i] = upRec.Header().Get(s3.ChecksumHeaderName(alg))
		}
		fmt.Fprintf(&completeBuf, "<Part><PartNumber>%d</PartNumber><ETag>%s</ETag></Part>", partNum, partETag)
	}
	completeBuf.WriteString("</CompleteMultipartUpload>")

	compRec := env.do(env.newSignedReq(http.MethodPost, "/"+bucket+"/"+key+"?uploadId="+url.QueryEscape(initRes.UploadID), "", []byte(completeBuf.String()), cred, "", nil))
	if compRec.Code != http.StatusOK {
		t.Fatalf("CompleteMultipartUpload = %d %s", compRec.Code, compRec.Body.String())
	}
	var compRes s3.CompleteMultipartUploadResult
	if err := xml.Unmarshal(compRec.Body.Bytes(), &compRes); err != nil {
		t.Fatalf("unmarshal CompleteMultipartUploadResult: %v", err)
	}
	return compRes.ETag, partChecksums
}

func TestSubresourceRoutingForAttributesAndPartNumber(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{})
	admin := env.createUser("route-admin", models.RoleAdmin)
	cred := env.createCred(admin, "admin-key", "AKIA5CROUTE00000001", "secret-route-5c-0001", models.CredentialGrants{Inherit: true})

	if rec := env.do(env.newSignedReq(http.MethodPut, "/route-bkt", "", nil, cred, "", nil)); rec.Code != http.StatusOK {
		t.Fatalf("CreateBucket = %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(env.newSignedReq(http.MethodPut, "/route-bkt/obj.txt", "", []byte("hello"), cred, "", nil)); rec.Code != http.StatusOK {
		t.Fatalf("PutObject = %d %s", rec.Code, rec.Body.String())
	}

	cases := []struct {
		name       string
		method     string
		target     string
		wantStatus int
		wantCode   string
	}{
		{"PUT partNumber without uploadId", http.MethodPut, "/route-bkt/obj.txt?partNumber=1", http.StatusBadRequest, "InvalidArgument"},
		{"PUT partNumber with versionId without uploadId", http.MethodPut, "/route-bkt/obj.txt?partNumber=1&versionId=null", http.StatusBadRequest, "InvalidArgument"},
		{"DELETE partNumber", http.MethodDelete, "/route-bkt/obj.txt?partNumber=1", http.StatusMethodNotAllowed, "MethodNotAllowed"},
		{"POST partNumber", http.MethodPost, "/route-bkt/obj.txt?partNumber=1", http.StatusMethodNotAllowed, "MethodNotAllowed"},
		{"bucket-level partNumber", http.MethodGet, "/route-bkt?partNumber=1", http.StatusNotImplemented, "NotImplemented"},
		{"service-level partNumber", http.MethodGet, "/?partNumber=1", http.StatusNotImplemented, "NotImplemented"},
		{"conflicting partNumber and attributes", http.MethodGet, "/route-bkt/obj.txt?partNumber=1&attributes", http.StatusBadRequest, "InvalidArgument"},
		{"conflicting partNumber and tagging", http.MethodGet, "/route-bkt/obj.txt?partNumber=1&tagging", http.StatusBadRequest, "InvalidArgument"},
		{"POST attributes rejected", http.MethodPost, "/route-bkt/obj.txt?attributes", http.StatusMethodNotAllowed, "MethodNotAllowed"},
		{"PUT attributes rejected", http.MethodPut, "/route-bkt/obj.txt?attributes", http.StatusMethodNotAllowed, "MethodNotAllowed"},
		{"DELETE attributes rejected", http.MethodDelete, "/route-bkt/obj.txt?attributes", http.StatusMethodNotAllowed, "MethodNotAllowed"},
		{"HEAD attributes rejected", http.MethodHead, "/route-bkt/obj.txt?attributes", http.StatusMethodNotAllowed, ""},
		{"bucket-level attributes", http.MethodGet, "/route-bkt?attributes", http.StatusNotImplemented, "NotImplemented"},
		{"service-level attributes", http.MethodGet, "/?attributes", http.StatusNotImplemented, "NotImplemented"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := env.do(env.newSignedReq(tc.method, tc.target, "", nil, cred, "", nil))
			if rec.Code != tc.wantStatus {
				t.Fatalf("%s %s = %d %s, want %d", tc.method, tc.target, rec.Code, rec.Body.String(), tc.wantStatus)
			}
			if tc.wantCode != "" {
				if got := decodeErrorXML(t, rec.Body.Bytes()).Code; got != tc.wantCode {
					t.Fatalf("%s %s error code = %q, want %q", tc.method, tc.target, got, tc.wantCode)
				}
			}
		})
	}
}

func TestCompletedObjectPartNumberUnitEdgeCases(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{})
	admin := env.createUser("part-admin", models.RoleAdmin)
	cred := env.createCred(admin, "admin-key", "AKIA5CPART000000001", "secret-part-5c-0001", models.CredentialGrants{Inherit: true})

	if rec := env.do(env.newSignedReq(http.MethodPut, "/part-bkt", "", nil, cred, "", nil)); rec.Code != http.StatusOK {
		t.Fatalf("CreateBucket = %d %s", rec.Code, rec.Body.String())
	}

	// Single-part non-empty and 0-byte objects.
	singleData := []byte("single-part-payload")
	if rec := env.do(env.newSignedReq(http.MethodPut, "/part-bkt/single.txt", "", singleData, cred, "", map[string]string{
		"x-amz-checksum-algorithm": "CRC32C",
	})); rec.Code != http.StatusOK {
		t.Fatalf("PutObject single = %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(env.newSignedReq(http.MethodPut, "/part-bkt/empty.txt", "", nil, cred, "", nil)); rec.Code != http.StatusOK {
		t.Fatalf("PutObject empty = %d %s", rec.Code, rec.Body.String())
	}

	// 1-part 0-byte multipart upload edge case.
	createTestMultipartObject(t, env, cred, "part-bkt", "mp-zero.bin", [][]byte{{}}, "", "")

	// 2-part multipart upload with CRC32C COMPOSITE checksum (part 1 >= 5 MiB, part 2 small).
	part1 := bytes.Repeat([]byte("A"), 5<<20)
	part2 := []byte("part-two-tail")
	_, partCS := createTestMultipartObject(t, env, cred, "part-bkt", "mp-two.bin", [][]byte{part1, part2}, "CRC32C", "COMPOSITE")

	t.Run("invalid partNumber and Range conflict", func(t *testing.T) {
		badTargets := []string{
			"/part-bkt/single.txt?partNumber=",
			"/part-bkt/single.txt?partNumber=0",
			"/part-bkt/single.txt?partNumber=-1",
			"/part-bkt/single.txt?partNumber=10001",
			"/part-bkt/single.txt?partNumber=abc",
			"/part-bkt/single.txt?partNumber=1&partNumber=2",
		}
		for _, target := range badTargets {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				rec := env.do(env.newSignedReq(method, target, "", nil, cred, "", nil))
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("%s %s = %d %s, want 400", method, target, rec.Code, rec.Body.String())
				}
				if method == http.MethodGet && decodeErrorXML(t, rec.Body.Bytes()).Code != "InvalidArgument" {
					t.Fatalf("GET %s error = %s, want InvalidArgument", target, rec.Body.String())
				}
			}
		}

		for _, method := range []string{http.MethodGet, http.MethodHead} {
			rec := env.do(env.newSignedReq(method, "/part-bkt/single.txt?partNumber=1", "", nil, cred, "", map[string]string{
				"Range": "bytes=0-3",
			}))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s Range+partNumber = %d %s, want 400", method, rec.Code, rec.Body.String())
			}
			if method == http.MethodGet && decodeErrorXML(t, rec.Body.Bytes()).Code != "InvalidRequest" {
				t.Fatalf("GET Range+partNumber error = %s, want InvalidRequest", rec.Body.String())
			}
		}
	})

	t.Run("single-part non-empty and 0-byte objects", func(t *testing.T) {
		rec := env.do(env.newSignedReq(http.MethodGet, "/part-bkt/single.txt?partNumber=1", "", nil, cred, "", map[string]string{
			"x-amz-checksum-mode": "ENABLED",
		}))
		if rec.Code != http.StatusPartialContent {
			t.Fatalf("GET single ?partNumber=1 = %d %s, want 206", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Content-Range"); got != fmt.Sprintf("bytes 0-%d/%d", len(singleData)-1, len(singleData)) {
			t.Fatalf("Content-Range = %q", got)
		}
		if got := rec.Header().Get("x-amz-mp-parts-count"); got != "" {
			t.Fatalf("single-part object unexpectedly returned x-amz-mp-parts-count=%q", got)
		}
		if got := rec.Header().Get("x-amz-checksum-crc32c"); got != crc32cBase64(singleData) {
			t.Fatalf("x-amz-checksum-crc32c = %q, want %q", got, crc32cBase64(singleData))
		}
		if !bytes.Equal(rec.Body.Bytes(), singleData) {
			t.Fatalf("body = %q, want %q", rec.Body.String(), string(singleData))
		}

		oobRec := env.do(env.newSignedReq(http.MethodGet, "/part-bkt/single.txt?partNumber=2", "", nil, cred, "", nil))
		if oobRec.Code != http.StatusRequestedRangeNotSatisfiable || decodeErrorXML(t, oobRec.Body.Bytes()).Code != "InvalidRange" {
			t.Fatalf("GET single ?partNumber=2 = %d %s, want 416 InvalidRange", oobRec.Code, oobRec.Body.String())
		}

		for _, method := range []string{http.MethodGet, http.MethodHead} {
			emptyRec := env.do(env.newSignedReq(method, "/part-bkt/empty.txt?partNumber=1", "", nil, cred, "", nil))
			if emptyRec.Code != http.StatusOK {
				t.Fatalf("%s empty ?partNumber=1 = %d %s, want 200", method, emptyRec.Code, emptyRec.Body.String())
			}
			if got := emptyRec.Header().Get("Content-Length"); got != "0" {
				t.Fatalf("%s empty Content-Length = %q, want 0", method, got)
			}
			if got := emptyRec.Header().Get("Content-Range"); got != "" {
				t.Fatalf("%s empty Content-Range = %q, want empty", method, got)
			}
		}

		mpZeroRec := env.do(env.newSignedReq(http.MethodHead, "/part-bkt/mp-zero.bin?partNumber=1", "", nil, cred, "", nil))
		if mpZeroRec.Code != http.StatusOK || mpZeroRec.Header().Get("Content-Length") != "0" || mpZeroRec.Header().Get("x-amz-mp-parts-count") != "1" {
			t.Fatalf("HEAD mp-zero ?partNumber=1 = %d cl=%q parts=%q", mpZeroRec.Code, mpZeroRec.Header().Get("Content-Length"), mpZeroRec.Header().Get("x-amz-mp-parts-count"))
		}
	})

	t.Run("multipart part slice checksum and normal GET omits parts count", func(t *testing.T) {
		normalHead := env.do(env.newSignedReq(http.MethodHead, "/part-bkt/mp-two.bin", "", nil, cred, "", nil))
		if normalHead.Code != http.StatusOK || normalHead.Header().Get("x-amz-mp-parts-count") != "" {
			t.Fatalf("normal HEAD = %d parts-count=%q, want 200 and empty parts-count", normalHead.Code, normalHead.Header().Get("x-amz-mp-parts-count"))
		}

		part2Rec := env.do(env.newSignedReq(http.MethodGet, "/part-bkt/mp-two.bin?partNumber=2", "", nil, cred, "", map[string]string{
			"x-amz-checksum-mode": "ENABLED",
		}))
		if part2Rec.Code != http.StatusPartialContent {
			t.Fatalf("GET mp-two ?partNumber=2 = %d %s, want 206", part2Rec.Code, part2Rec.Body.String())
		}
		totalLen := len(part1) + len(part2)
		wantRange := fmt.Sprintf("bytes %d-%d/%d", len(part1), totalLen-1, totalLen)
		if got := part2Rec.Header().Get("Content-Range"); got != wantRange {
			t.Fatalf("Content-Range = %q, want %q", got, wantRange)
		}
		if got := part2Rec.Header().Get("Content-Length"); got != strconv.Itoa(len(part2)) {
			t.Fatalf("Content-Length = %q, want %d", got, len(part2))
		}
		if got := part2Rec.Header().Get("x-amz-mp-parts-count"); got != "2" {
			t.Fatalf("x-amz-mp-parts-count = %q, want 2", got)
		}
		if got := part2Rec.Header().Get("x-amz-checksum-crc32c"); got != partCS[1] {
			t.Fatalf("x-amz-checksum-crc32c = %q, want %q", got, partCS[1])
		}
		if got := part2Rec.Header().Get("x-amz-checksum-type"); got != "COMPOSITE" {
			t.Fatalf("x-amz-checksum-type = %q, want COMPOSITE on multipart part slice", got)
		}
		if !bytes.Equal(part2Rec.Body.Bytes(), part2) {
			t.Fatalf("part 2 body = %q, want %q", part2Rec.Body.String(), string(part2))
		}

		// Byte-range GET/HEAD with ChecksumMode=ENABLED MUST omit checksum headers per AWS S3.
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			rangeRec := env.do(env.newSignedReq(method, "/part-bkt/single.txt", "", nil, cred, "", map[string]string{
				"Range":               "bytes=0-3",
				"x-amz-checksum-mode": "ENABLED",
			}))
			if rangeRec.Code != http.StatusPartialContent {
				t.Fatalf("ranged %s = %d %s, want 206", method, rangeRec.Code, rangeRec.Body.String())
			}
			if rangeRec.Header().Get("x-amz-checksum-crc32c") != "" || rangeRec.Header().Get("x-amz-checksum-type") != "" {
				t.Fatalf("ranged %s unexpectedly emitted checksum headers: crc32c=%q type=%q",
					method, rangeRec.Header().Get("x-amz-checksum-crc32c"), rangeRec.Header().Get("x-amz-checksum-type"))
			}
		}

		// Whole-object GET with ChecksumMode=ENABLED emits checksum and type headers.
		wholeRec := env.do(env.newSignedReq(http.MethodGet, "/part-bkt/single.txt", "", nil, cred, "", map[string]string{
			"x-amz-checksum-mode": "ENABLED",
		}))
		if wholeRec.Code != http.StatusOK || wholeRec.Header().Get("x-amz-checksum-crc32c") == "" || wholeRec.Header().Get("x-amz-checksum-type") != "FULL_OBJECT" {
			t.Fatalf("whole GET = %d crc32c=%q type=%q, want 200 + FULL_OBJECT",
				wholeRec.Code, wholeRec.Header().Get("x-amz-checksum-crc32c"), wholeRec.Header().Get("x-amz-checksum-type"))
		}

		// Without ChecksumMode=ENABLED, checksum header is omitted.
		noModeHead := env.do(env.newSignedReq(http.MethodHead, "/part-bkt/mp-two.bin?partNumber=2", "", nil, cred, "", nil))
		if noModeHead.Code != http.StatusPartialContent || noModeHead.Header().Get("x-amz-checksum-crc32c") != "" {
			t.Fatalf("HEAD without checksum mode = %d cs=%q", noModeHead.Code, noModeHead.Header().Get("x-amz-checksum-crc32c"))
		}
	})
}

func TestGetObjectAttributesRBACDeleteMarkerAndMetrics(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{})
	admin := env.createUser("attr-admin", models.RoleAdmin)
	adminCred := env.createCred(admin, "admin-key", "AKIA5CATTR000000001", "secret-attr-5c-0001", models.CredentialGrants{Inherit: true})

	member := env.createUser("attr-member", models.RoleMember)
	memberCred := env.createCred(member, "member-key", "AKIA5CATTR000000002", "secret-attr-5c-0002", models.CredentialGrants{Inherit: true})

	if rec := env.do(env.newSignedReq(http.MethodPut, "/attr-bkt", "", nil, adminCred, "", nil)); rec.Code != http.StatusOK {
		t.Fatalf("CreateBucket = %d %s", rec.Code, rec.Body.String())
	}
	verXML := `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`
	if rec := env.do(env.newSignedReq(http.MethodPut, "/attr-bkt?versioning", "", []byte(verXML), adminCred, "", nil)); rec.Code != http.StatusOK {
		t.Fatalf("PutBucketVersioning = %d %s", rec.Code, rec.Body.String())
	}

	putRec := env.do(env.newSignedReq(http.MethodPut, "/attr-bkt/doc.txt", "", []byte("v1-body"), adminCred, "", map[string]string{
		"x-amz-checksum-algorithm": "CRC32C",
	}))
	if putRec.Code != http.StatusOK {
		t.Fatalf("PutObject v1 = %d %s", putRec.Code, putRec.Body.String())
	}
	v1ID := putRec.Header().Get("x-amz-version-id")

	// Missing or invalid headers return 400 InvalidArgument.
	for _, hdrs := range []map[string]string{
		nil,
		{"x-amz-object-attributes": "UnknownField"},
		{"x-amz-object-attributes": "ETag", "x-amz-max-parts": "0"},
		{"x-amz-object-attributes": "ETag", "x-amz-max-parts": "1001"},
		{"x-amz-object-attributes": "ETag", "x-amz-part-number-marker": "-1"},
	} {
		rec := env.do(env.newSignedReq(http.MethodGet, "/attr-bkt/doc.txt?attributes", "", nil, adminCred, "", hdrs))
		if rec.Code != http.StatusBadRequest || decodeErrorXML(t, rec.Body.Bytes()).Code != "InvalidArgument" {
			t.Fatalf("bad GetObjectAttributes hdrs=%v = %d %s, want 400 InvalidArgument", hdrs, rec.Code, rec.Body.String())
		}
	}

	// Private bucket denies anonymous and ungranted member.
	anonReq := httptest.NewRequest(http.MethodGet, "/attr-bkt/doc.txt?attributes", nil)
	anonReq.Header.Set("x-amz-object-attributes", "ETag")
	if rec := env.do(anonReq); rec.Code != http.StatusForbidden {
		t.Fatalf("anonymous private GetObjectAttributes = %d, want 403", rec.Code)
	}
	if rec := env.do(env.newSignedReq(http.MethodGet, "/attr-bkt/doc.txt?attributes", "", nil, memberCred, "", map[string]string{
		"x-amz-object-attributes": "ETag",
	})); rec.Code != http.StatusForbidden {
		t.Fatalf("ungranted member GetObjectAttributes = %d, want 403", rec.Code)
	}

	// Enable download anonymous access: unversioned anonymous succeeds, versioned anonymous still denied.
	dl := storage.AccessDownload
	if _, err := env.svc.Store.UpdateBucket(env.ctx(), storage.UpdateBucketInput{
		Name:            "attr-bkt",
		AnonymousAccess: &dl,
	}); err != nil {
		t.Fatalf("UpdateBucket download: %v", err)
	}
	anonOK := httptest.NewRequest(http.MethodGet, "/attr-bkt/doc.txt?attributes", nil)
	anonOK.Header.Set("x-amz-object-attributes", "ETag,ObjectSize")
	if rec := env.do(anonOK); rec.Code != http.StatusOK {
		t.Fatalf("anonymous download GetObjectAttributes = %d %s, want 200", rec.Code, rec.Body.String())
	}
	anonVer := httptest.NewRequest(http.MethodGet, "/attr-bkt/doc.txt?attributes&versionId="+url.QueryEscape(v1ID), nil)
	anonVer.Header.Set("x-amz-object-attributes", "ETag")
	if rec := env.do(anonVer); rec.Code != http.StatusForbidden {
		t.Fatalf("anonymous versioned GetObjectAttributes = %d, want 403", rec.Code)
	}

	// Delete creates delete marker: unversioned -> 404 + x-amz-delete-marker; versioned -> 405 + x-amz-delete-marker.
	delRec := env.do(env.newSignedReq(http.MethodDelete, "/attr-bkt/doc.txt", "", nil, adminCred, "", nil))
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DeleteObject = %d %s", delRec.Code, delRec.Body.String())
	}
	dmID := delRec.Header().Get("x-amz-version-id")

	dmCurrent := env.do(env.newSignedReq(http.MethodGet, "/attr-bkt/doc.txt?attributes", "", nil, adminCred, "", map[string]string{
		"x-amz-object-attributes": "ETag",
	}))
	if dmCurrent.Code != http.StatusNotFound || dmCurrent.Header().Get("x-amz-delete-marker") != "true" {
		t.Fatalf("unversioned delete marker GetObjectAttributes = %d dm=%q", dmCurrent.Code, dmCurrent.Header().Get("x-amz-delete-marker"))
	}

	dmExplicit := env.do(env.newSignedReq(http.MethodGet, "/attr-bkt/doc.txt?attributes&versionId="+url.QueryEscape(dmID), "", nil, adminCred, "", map[string]string{
		"x-amz-object-attributes": "ETag",
	}))
	if dmExplicit.Code != http.StatusMethodNotAllowed || dmExplicit.Header().Get("x-amz-delete-marker") != "true" || dmExplicit.Header().Get("x-amz-version-id") != dmID {
		t.Fatalf("versioned delete marker GetObjectAttributes = %d dm=%q vid=%q", dmExplicit.Code, dmExplicit.Header().Get("x-amz-delete-marker"), dmExplicit.Header().Get("x-amz-version-id"))
	}

	// Verify bounded metrics label S3OpGetObjectAttributes was recorded.
	var metricsBuf bytes.Buffer
	if err := env.svc.Metrics.WritePrometheus(&metricsBuf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	wantMetric := fmt.Sprintf(`snowy_s3_operations_total{operation=%q,status=%q}`, metrics.S3OpGetObjectAttributes, metrics.S3StatusOK)
	if !strings.Contains(metricsBuf.String(), wantMetric) {
		t.Fatalf("metrics output missing %s:\n%s", wantMetric, metricsBuf.String())
	}
}

func TestListBucketsPaginationPrefixAndErrorsUnit(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, s3.Config{})
	admin := env.createUser("lb-admin", models.RoleAdmin)
	cred := env.createCred(admin, "admin-key", "AKIA5CLB00000000001", "secret-lb-5c-0001", models.CredentialGrants{Inherit: true})

	for _, name := range []string{"app-c", "logs-1", "app-a", "app-b", "misc-z"} {
		if rec := env.do(env.newSignedReq(http.MethodPut, "/"+name, "", nil, cred, "", nil)); rec.Code != http.StatusOK {
			t.Fatalf("CreateBucket %s = %d %s", name, rec.Code, rec.Body.String())
		}
	}

	// Invalid query parameters return 400 InvalidArgument.
	for _, target := range []string{
		"/?max-buckets=0",
		"/?max-buckets=10001",
		"/?max-buckets=bad",
		"/?max-buckets=1&max-buckets=2",
		"/?continuation-token=not-a-valid-token",
	} {
		rec := env.do(env.newSignedReq(http.MethodGet, target, "", nil, cred, "", nil))
		if rec.Code != http.StatusBadRequest || decodeErrorXML(t, rec.Body.Bytes()).Code != "InvalidArgument" {
			t.Fatalf("GET %s = %d %s, want 400 InvalidArgument", target, rec.Code, rec.Body.String())
		}
	}

	// Paginate prefix=app- with max-buckets=2.
	p1Rec := env.do(env.newSignedReq(http.MethodGet, "/?prefix=app-&max-buckets=2", "", nil, cred, "", nil))
	if p1Rec.Code != http.StatusOK {
		t.Fatalf("ListBuckets page 1 = %d %s", p1Rec.Code, p1Rec.Body.String())
	}
	var p1 s3.ListAllMyBucketsResult
	if err := xml.Unmarshal(p1Rec.Body.Bytes(), &p1); err != nil {
		t.Fatalf("unmarshal page 1: %v", err)
	}
	got1 := bucketNames(p1.Buckets.Bucket)
	if !slices.Equal(got1, []string{"app-a", "app-b"}) || p1.Prefix == nil || *p1.Prefix != "app-" || p1.ContinuationToken == "" {
		t.Fatalf("page 1 = names=%v prefix=%v token=%q", got1, p1.Prefix, p1.ContinuationToken)
	}

	p2Target := "/?prefix=app-&max-buckets=2&continuation-token=" + url.QueryEscape(p1.ContinuationToken)
	p2Rec := env.do(env.newSignedReq(http.MethodGet, p2Target, "", nil, cred, "", nil))
	if p2Rec.Code != http.StatusOK {
		t.Fatalf("ListBuckets page 2 = %d %s", p2Rec.Code, p2Rec.Body.String())
	}
	var p2 s3.ListAllMyBucketsResult
	if err := xml.Unmarshal(p2Rec.Body.Bytes(), &p2); err != nil {
		t.Fatalf("unmarshal page 2: %v", err)
	}
	got2 := bucketNames(p2.Buckets.Bucket)
	if !slices.Equal(got2, []string{"app-c"}) || p2.Prefix == nil || *p2.Prefix != "app-" || p2.ContinuationToken != "" {
		t.Fatalf("page 2 = names=%v prefix=%v token=%q", got2, p2.Prefix, p2.ContinuationToken)
	}

	// Explicit empty ?prefix= echoes <Prefix></Prefix>; omitting prefix omits <Prefix>.
	emptyPrefixRec := env.do(env.newSignedReq(http.MethodGet, "/?prefix=", "", nil, cred, "", nil))
	if emptyPrefixRec.Code != http.StatusOK || !strings.Contains(emptyPrefixRec.Body.String(), "<Prefix></Prefix>") {
		t.Fatalf("GET /?prefix= = %d %s, want <Prefix></Prefix>", emptyPrefixRec.Code, emptyPrefixRec.Body.String())
	}
	noPrefixRec := env.do(env.newSignedReq(http.MethodGet, "/", "", nil, cred, "", nil))
	if noPrefixRec.Code != http.StatusOK || strings.Contains(noPrefixRec.Body.String(), "<Prefix>") {
		t.Fatalf("GET / = %d %s, want <Prefix> omitted", noPrefixRec.Code, noPrefixRec.Body.String())
	}
}

func bucketNames(items []s3.BucketSummary) []string {
	out := make([]string, len(items))
	for i, b := range items {
		out[i] = b.Name
	}
	return out
}
