package vectors

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
)

func TestValidateIndexName(t *testing.T) {
	t.Parallel()

	valid := []string{
		"ab",
		"default",
		"images-v1",
		"01",
		strings.Repeat("a", 63),
	}
	for _, name := range valid {
		if !ValidateIndexName(name) {
			t.Errorf("ValidateIndexName(%q) = false, want true", name)
		}
	}

	invalid := []string{
		"",
		"a",
		strings.Repeat("a", 64),
		"-leading",
		"trailing-",
		"UpperCase",
		"under_score",
		"has.dot",
		"has space",
		"bad/slash",
	}
	for _, name := range invalid {
		if ValidateIndexName(name) {
			t.Errorf("ValidateIndexName(%q) = true, want false", name)
		}
	}
}

func TestValidateCreateIndexInput(t *testing.T) {
	t.Parallel()

	t.Run("defaults and deduplication", func(t *testing.T) {
		got, err := validateCreateIndexInput(CreateIndexInput{
			Name:                      "default",
			Dimension:                 768,
			DistanceMetric:            MetricCosine,
			NonFilterableMetadataKeys: []string{"raw_text", "blob", "raw_text"},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.DataType != DataTypeFloat32 {
			t.Fatalf("DataType = %q, want %q", got.DataType, DataTypeFloat32)
		}
		if got.IndexMode != IndexModeStandard {
			t.Fatalf("IndexMode = %q, want %q", got.IndexMode, IndexModeStandard)
		}
		if len(got.NonFilterableMetadataKeys) != 2 || got.NonFilterableMetadataKeys[0] != "raw_text" || got.NonFilterableMetadataKeys[1] != "blob" {
			t.Fatalf("NonFilterableMetadataKeys = %v, want [raw_text blob]", got.NonFilterableMetadataKeys)
		}
	})

	t.Run("dimension boundaries", func(t *testing.T) {
		for _, dim := range []int{MinDimension, MaxDimension} {
			if _, err := validateCreateIndexInput(CreateIndexInput{
				Name:           "ok-dim",
				Dimension:      dim,
				DistanceMetric: MetricEuclidean,
			}); err != nil {
				t.Fatalf("dim %d unexpectedly failed: %v", dim, err)
			}
		}
		for _, dim := range []int{-1, 0, MaxDimension + 1} {
			_, err := validateCreateIndexInput(CreateIndexInput{
				Name:           "bad-dim",
				Dimension:      dim,
				DistanceMetric: MetricEuclidean,
			})
			assertValidationField(t, err, "dimension")
		}
	})

	t.Run("invalid fields", func(t *testing.T) {
		_, err := validateCreateIndexInput(CreateIndexInput{
			Name:                      "BAD_NAME",
			DataType:                  "int8",
			Dimension:                 0,
			DistanceMetric:            "dot",
			IndexMode:                 "enhanced",
			NonFilterableMetadataKeys: []string{"ok", ""},
		})
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("err = %v, want ErrValidation", err)
		}
		var ve *ValidationError
		if !errors.As(err, &ve) {
			t.Fatalf("expected *ValidationError, got %T", err)
		}
		for _, f := range []string{"name", "data_type", "dimension", "distance_metric", "index_mode", "non_filterable_metadata_keys"} {
			if _, ok := ve.FieldErrors[f]; !ok {
				t.Errorf("missing field error for %q in %v", f, ve.FieldErrors)
			}
		}
	})

	t.Run("non-filterable key NUL and cap", func(t *testing.T) {
		_, err := validateCreateIndexInput(CreateIndexInput{
			Name:                      "default",
			Dimension:                 4,
			DistanceMetric:            MetricCosine,
			NonFilterableMetadataKeys: []string{"bad\x00key"},
		})
		assertValidationField(t, err, "non_filterable_metadata_keys")

		tooMany := make([]string, MaxNonFilterableMetadataKeys+1)
		for i := range tooMany {
			tooMany[i] = "k" + strings.Repeat("a", i%5+1)
		}
		_, err = validateCreateIndexInput(CreateIndexInput{
			Name:                      "default",
			Dimension:                 4,
			DistanceMetric:            MetricCosine,
			NonFilterableMetadataKeys: tooMany,
		})
		assertValidationField(t, err, "non_filterable_metadata_keys")
	})
}

func TestFloat32BlobCodec(t *testing.T) {
	t.Parallel()

	in := []float32{0, 1, -1.5, 3.1415927, math.SmallestNonzeroFloat32, math.MaxFloat32}
	blob := EncodeFloat32Vector(in)
	if len(blob) != len(in)*4 {
		t.Fatalf("len(blob) = %d, want %d", len(blob), len(in)*4)
	}
	// Verify explicit little-endian IEEE-754 byte order for -1.5 (0xBFC00000).
	gotBits := binary.LittleEndian.Uint32(blob[8:12])
	if gotBits != math.Float32bits(-1.5) {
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

func TestValidatePutBatch(t *testing.T) {
	t.Parallel()

	cosineIdx := Index{Dimension: 3, DistanceMetric: MetricCosine}
	euclidIdx := Index{Dimension: 3, DistanceMetric: MetricEuclidean}

	t.Run("valid batch defaults metadata and preserves HTML chars", func(t *testing.T) {
		items, err := validatePutBatch(cosineIdx, []VectorInput{
			{
				Key:    "k1",
				Vector: []float32{1, 0, 0},
			},
			{
				Key:         "k2",
				Vector:      []float32{0, 2, 0},
				Metadata:    json.RawMessage(`{ "expr" : "a < b & c > d" , "n": 42 }`),
				ObjectKey:   "docs/report.pdf",
				VersionID:   "v1",
				ContentHash: "sha256:abc",
			},
		})
		if err != nil {
			t.Fatalf("validatePutBatch: %v", err)
		}
		if items[0].MetadataJSON != "{}" {
			t.Fatalf("default metadata = %q, want {}", items[0].MetadataJSON)
		}
		if items[1].MetadataJSON != `{"expr":"a < b & c > d","n":42}` {
			t.Fatalf("canonical metadata = %q", items[1].MetadataJSON)
		}
	})

	t.Run("batch size bounds", func(t *testing.T) {
		_, err := validatePutBatch(cosineIdx, nil)
		assertValidationField(t, err, "vectors")

		tooMany := make([]VectorInput, MaxBatchPut+1)
		for i := range tooMany {
			tooMany[i] = VectorInput{Key: "k", Vector: []float32{1, 0, 0}}
		}
		_, err = validatePutBatch(cosineIdx, tooMany)
		assertValidationField(t, err, "vectors")
	})

	t.Run("duplicate key rejected", func(t *testing.T) {
		_, err := validatePutBatch(cosineIdx, []VectorInput{
			{Key: "dup", Vector: []float32{1, 0, 0}},
			{Key: "dup", Vector: []float32{0, 1, 0}},
		})
		assertValidationField(t, err, "vectors[1].key")
	})

	t.Run("key bounds and NUL", func(t *testing.T) {
		for _, bad := range []string{"", "a\x00b", strings.Repeat("x", MaxKeyBytes+1), string([]byte{0xff, 0xfe})} {
			_, err := validatePutBatch(cosineIdx, []VectorInput{
				{Key: bad, Vector: []float32{1, 0, 0}},
			})
			assertValidationField(t, err, "vectors[0].key")
		}
	})

	t.Run("vector dimension NaN Inf and cosine zero-norm", func(t *testing.T) {
		cases := []struct {
			name string
			idx  Index
			vec  []float32
		}{
			{"short dim", cosineIdx, []float32{1, 0}},
			{"long dim", cosineIdx, []float32{1, 0, 0, 0}},
			{"NaN", cosineIdx, []float32{float32(math.NaN()), 1, 0}},
			{"+Inf", cosineIdx, []float32{float32(math.Inf(1)), 1, 0}},
			{"-Inf", euclidIdx, []float32{float32(math.Inf(-1)), 1, 0}},
			{"cosine zero norm", cosineIdx, []float32{0, 0, 0}},
			{"cosine float32 underflow zero norm", cosineIdx, []float32{1e-25, 0, 0}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := validatePutBatch(tc.idx, []VectorInput{{Key: "k", Vector: tc.vec}})
				assertValidationField(t, err, "vectors[0].vector")
			})
		}

		// Zero vector IS valid on euclidean distance.
		if _, err := validatePutBatch(euclidIdx, []VectorInput{{Key: "zero", Vector: []float32{0, 0, 0}}}); err != nil {
			t.Fatalf("zero vector on euclidean should succeed, got %v", err)
		}
	})

	t.Run("metadata validation and 40 KiB cap", func(t *testing.T) {
		badMetas := []string{
			`[]`,
			`"hello"`,
			`123`,
			`true`,
			`null`,
			`{"unclosed": 1`,
			`{"a":1}{"b":2}`,
		}
		for _, raw := range badMetas {
			_, err := validatePutBatch(cosineIdx, []VectorInput{
				{Key: "k", Vector: []float32{1, 0, 0}, Metadata: json.RawMessage(raw)},
			})
			assertValidationField(t, err, "vectors[0].metadata")
		}

		// Exact 40 KiB canonical object: `{"a":"` (6 bytes) + N + `"}` (2 bytes) = 40960.
		exactPayload := `{"a":"` + strings.Repeat("x", MaxMetadataBytes-8) + `"}`
		if len(exactPayload) != MaxMetadataBytes {
			t.Fatalf("test bug: len(exactPayload)=%d", len(exactPayload))
		}
		if _, err := validatePutBatch(cosineIdx, []VectorInput{
			{Key: "ok", Vector: []float32{1, 0, 0}, Metadata: json.RawMessage(exactPayload)},
		}); err != nil {
			t.Fatalf("exact 40 KiB metadata failed: %v", err)
		}

		overPayload := `{"a":"` + strings.Repeat("x", MaxMetadataBytes-7) + `"}`
		_, err := validatePutBatch(cosineIdx, []VectorInput{
			{Key: "over", Vector: []float32{1, 0, 0}, Metadata: json.RawMessage(overPayload)},
		})
		assertValidationField(t, err, "vectors[0].metadata")
	})

	t.Run("optional object_key version_id content_hash bounds", func(t *testing.T) {
		_, err := validatePutBatch(cosineIdx, []VectorInput{{
			Key:         "k",
			Vector:      []float32{1, 0, 0},
			ObjectKey:   strings.Repeat("a", MaxObjectKeyBytes+1),
			VersionID:   strings.Repeat("b", MaxVersionIDBytes+1),
			ContentHash: strings.Repeat("c", MaxContentHashBytes+1),
		}})
		assertValidationField(t, err, "vectors[0].object_key")
		assertValidationField(t, err, "vectors[0].version_id")
		assertValidationField(t, err, "vectors[0].content_hash")

		_, err = validatePutBatch(cosineIdx, []VectorInput{{
			Key:       "k",
			Vector:    []float32{1, 0, 0},
			ObjectKey: "bad\x00key",
		}})
		assertValidationField(t, err, "vectors[0].object_key")
	})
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
