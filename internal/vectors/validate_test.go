package vectors

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
)

func TestValidateIndexName(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"ab", "default", "images-v1", "01", strings.Repeat("a", 63)} {
		if !ValidateIndexName(name) {
			t.Errorf("ValidateIndexName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"", "a", strings.Repeat("a", 64), "-leading", "trailing-", "UpperCase", "under_score", "has.dot", "has space", "bad/slash"} {
		if ValidateIndexName(name) {
			t.Errorf("ValidateIndexName(%q) = true, want false", name)
		}
	}
}

func TestValidateCreateIndexInput(t *testing.T) {
	t.Parallel()

	// Defaults & non_filterable_metadata_keys deduplication.
	got, err := validateCreateIndexInput(CreateIndexInput{
		Name:                      "default",
		Dimension:                 768,
		DistanceMetric:            MetricCosine,
		NonFilterableMetadataKeys: []string{"raw_text", "blob", "raw_text"},
	})
	if err != nil || got.DataType != DataTypeFloat32 || got.IndexMode != IndexModeStandard || !slices.Equal(got.NonFilterableMetadataKeys, []string{"raw_text", "blob"}) {
		t.Fatalf("defaults/dedup = %+v, err=%v", got, err)
	}

	// Exact valid dimension boundaries.
	for _, dim := range []int{MinDimension, MaxDimension} {
		if _, err := validateCreateIndexInput(CreateIndexInput{Name: "ok-dim", Dimension: dim, DistanceMetric: MetricEuclidean}); err != nil {
			t.Fatalf("dim %d failed: %v", dim, err)
		}
	}

	tooManyNF := make([]string, MaxNonFilterableMetadataKeys+1)
	for i := range tooManyNF {
		tooManyNF[i] = "k" + strings.Repeat("a", i%5+1)
	}
	errCases := []struct {
		name  string
		in    CreateIndexInput
		field string
	}{
		{"dim -1", CreateIndexInput{Name: "ok", Dimension: -1, DistanceMetric: MetricEuclidean}, "dimension"},
		{"dim 0", CreateIndexInput{Name: "ok", Dimension: 0, DistanceMetric: MetricEuclidean}, "dimension"},
		{"dim max+1", CreateIndexInput{Name: "ok", Dimension: MaxDimension + 1, DistanceMetric: MetricEuclidean}, "dimension"},
		{"bad data_type", CreateIndexInput{Name: "ok", DataType: "int8", Dimension: 4, DistanceMetric: MetricCosine}, "data_type"},
		{"bad index_mode", CreateIndexInput{Name: "ok", IndexMode: "enhanced", Dimension: 4, DistanceMetric: MetricCosine}, "index_mode"},
		{"non-filterable empty", CreateIndexInput{Name: "ok", Dimension: 4, DistanceMetric: MetricCosine, NonFilterableMetadataKeys: []string{"ok", ""}}, "non_filterable_metadata_keys"},
		{"non-filterable NUL", CreateIndexInput{Name: "ok", Dimension: 4, DistanceMetric: MetricCosine, NonFilterableMetadataKeys: []string{"bad\x00key"}}, "non_filterable_metadata_keys"},
		{"non-filterable cap+1", CreateIndexInput{Name: "ok", Dimension: 4, DistanceMetric: MetricCosine, NonFilterableMetadataKeys: tooManyNF}, "non_filterable_metadata_keys"},
	}
	for _, tc := range errCases {
		_, err := validateCreateIndexInput(tc.in)
		assertValidationField(t, err, tc.field)
	}
}

func TestFloat32BlobCodec(t *testing.T) {
	t.Parallel()

	in := []float32{0, 1, -1.5, 3.1415927, math.SmallestNonzeroFloat32, math.MaxFloat32}
	blob := EncodeFloat32Vector(in)
	if len(blob) != len(in)*4 {
		t.Fatalf("len(blob) = %d, want %d", len(blob), len(in)*4)
	}
	if gotBits := binary.LittleEndian.Uint32(blob[8:12]); gotBits != math.Float32bits(-1.5) {
		t.Fatalf("little-endian bits = 0x%08x, want 0x%08x", gotBits, math.Float32bits(-1.5))
	}

	out, err := DecodeFloat32Vector(blob, len(in))
	if err != nil {
		t.Fatalf("DecodeFloat32Vector: %v", err)
	}
	for i := range in {
		if math.Float32bits(out[i]) != math.Float32bits(in[i]) {
			t.Fatalf("out[%d] = %v, want %v", i, out[i], in[i])
		}
	}
	if _, err := DecodeFloat32Vector([]byte{1, 2, 3}, 1); err == nil {
		t.Fatal("expected error for non-multiple-of-4 blob")
	}
	if _, err := DecodeFloat32Vector(blob, len(in)+1); err == nil {
		t.Fatal("expected error for mismatched expectedDim")
	}
}

func TestValidatePutBatchBoundaries(t *testing.T) {
	t.Parallel()

	cosineIdx := Index{Dimension: 3, DistanceMetric: MetricCosine}
	euclidIdx := Index{Dimension: 3, DistanceMetric: MetricEuclidean}

	// Default metadata, HTML char preservation, zero euclidean vector, and exact 40 KiB cap.
	exactMeta := `{"a":"` + strings.Repeat("x", MaxMetadataBytes-8) + `"}`
	items, err := validatePutBatch(cosineIdx, []VectorInput{
		{Key: "k1", Vector: []float32{1, 0, 0}},
		{Key: "k2", Vector: []float32{0, 2, 0}, Metadata: json.RawMessage(`{ "expr" : "a < b & c > d" , "n": 42 }`)},
		{Key: "k3", Vector: []float32{0, 0, 1}, Metadata: json.RawMessage(exactMeta)},
	})
	if err != nil {
		t.Fatalf("valid boundary batch failed: %v", err)
	}
	if items[0].MetadataJSON != "{}" || items[1].MetadataJSON != `{"expr":"a < b & c > d","n":42}` {
		t.Fatalf("unexpected canonical metadata: %+v", items)
	}
	if _, err := validatePutBatch(euclidIdx, []VectorInput{{Key: "zero", Vector: []float32{0, 0, 0}}}); err != nil {
		t.Fatalf("zero vector on euclidean should succeed: %v", err)
	}

	// Over 40 KiB by 1 byte, trailing JSON token, invalid keys, float32 underflow / NaN / ±Inf, optional field caps.
	tooMany := make([]VectorInput, MaxBatchPut+1)
	for i := range tooMany {
		tooMany[i] = VectorInput{Key: "k", Vector: []float32{1, 0, 0}}
	}
	cases := []struct {
		name  string
		idx   Index
		batch []VectorInput
		field string
	}{
		{"batch cap+1", cosineIdx, tooMany, "vectors"},
		{"key NUL", cosineIdx, []VectorInput{{Key: "a\x00b", Vector: []float32{1, 0, 0}}}, "vectors[0].key"},
		{"key max+1", cosineIdx, []VectorInput{{Key: strings.Repeat("x", MaxKeyBytes+1), Vector: []float32{1, 0, 0}}}, "vectors[0].key"},
		{"key invalid UTF-8", cosineIdx, []VectorInput{{Key: string([]byte{0xff, 0xfe}), Vector: []float32{1, 0, 0}}}, "vectors[0].key"},
		{"NaN", cosineIdx, []VectorInput{{Key: "k", Vector: []float32{float32(math.NaN()), 1, 0}}}, "vectors[0].vector"},
		{"+Inf", cosineIdx, []VectorInput{{Key: "k", Vector: []float32{float32(math.Inf(1)), 1, 0}}}, "vectors[0].vector"},
		{"-Inf", euclidIdx, []VectorInput{{Key: "k", Vector: []float32{float32(math.Inf(-1)), 1, 0}}}, "vectors[0].vector"},
		{"cosine float32 underflow", cosineIdx, []VectorInput{{Key: "k", Vector: []float32{1e-25, 0, 0}}}, "vectors[0].vector"},
		{"trailing JSON", cosineIdx, []VectorInput{{Key: "k", Vector: []float32{1, 0, 0}, Metadata: json.RawMessage(`{"a":1}{"b":2}`)}}, "vectors[0].metadata"},
		{"40 KiB + 1 byte", cosineIdx, []VectorInput{{Key: "k", Vector: []float32{1, 0, 0}, Metadata: json.RawMessage(`{"a":"` + strings.Repeat("x", MaxMetadataBytes-7) + `"}`)}}, "vectors[0].metadata"},
		{"object_key cap+1", cosineIdx, []VectorInput{{Key: "k", Vector: []float32{1, 0, 0}, ObjectKey: strings.Repeat("a", MaxObjectKeyBytes+1)}}, "vectors[0].object_key"},
		{"object_key NUL", cosineIdx, []VectorInput{{Key: "k", Vector: []float32{1, 0, 0}, ObjectKey: "bad\x00key"}}, "vectors[0].object_key"},
		{"version_id cap+1", cosineIdx, []VectorInput{{Key: "k", Vector: []float32{1, 0, 0}, VersionID: strings.Repeat("b", MaxVersionIDBytes+1)}}, "vectors[0].version_id"},
		{"content_hash cap+1", cosineIdx, []VectorInput{{Key: "k", Vector: []float32{1, 0, 0}, ContentHash: strings.Repeat("c", MaxContentHashBytes+1)}}, "vectors[0].content_hash"},
	}
	for _, tc := range cases {
		_, err := validatePutBatch(tc.idx, tc.batch)
		assertValidationField(t, err, tc.field)
	}
}

func assertValidationField(t *testing.T, err error, field string) {
	t.Helper()
	if !errors.Is(err, ErrValidation) {
		t.Fatalf("err = %v, want ErrValidation (field %q)", err, field)
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *ValidationError, got %T", err)
	}
	if _, ok := ve.FieldErrors[field]; !ok {
		t.Fatalf("expected field error %q in %v", field, ve.FieldErrors)
	}
}
