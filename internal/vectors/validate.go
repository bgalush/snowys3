package vectors

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"unicode/utf8"

	"github.com/bgalush/snowys3/internal/naming"
)

// validatedIndexInput holds normalized, validated CreateIndexInput values.
type validatedIndexInput struct {
	Name                      string
	DataType                  string
	Dimension                 int
	DistanceMetric            string
	IndexMode                 string
	NonFilterableMetadataKeys []string
}

// validatedVectorItem holds one pre-validated, canonicalized item ready for atomic write.
type validatedVectorItem struct {
	Key          string
	Blob         []byte
	MetadataJSON string
	ObjectKey    string
	VersionID    string
	ContentHash  string
}

// ValidateIndexName reports whether name satisfies SnowyS3's resource slug rules
// (2-63 lowercase ASCII letters, digits, or hyphens; alphanumeric start and end).
func ValidateIndexName(name string) bool {
	return naming.ValidResourceSlug(name)
}

func validateBucketRef(ref BucketRef, requireName bool) error {
	if ref.ID <= 0 {
		return newValidationError("bucket", "The bucket ID must be positive.")
	}
	if !ref.StorageType.Valid() {
		return newValidationError("bucket", fmt.Sprintf("Unsupported bucket storage type %q.", ref.StorageType))
	}
	if requireName && ref.Name == "" {
		return newValidationError("bucket", "The bucket name is required.")
	}
	return nil
}

func validateCreateIndexInput(in CreateIndexInput) (validatedIndexInput, error) {
	errs := make(map[string]string)

	if !ValidateIndexName(in.Name) {
		errs["name"] = "The index name must be 2-63 lowercase alphanumeric characters or hyphens, starting and ending with an alphanumeric character."
	}

	dataType := in.DataType
	if dataType == "" {
		dataType = DataTypeFloat32
	}
	if dataType != DataTypeFloat32 {
		errs["data_type"] = fmt.Sprintf("The data_type must be %q.", DataTypeFloat32)
	}

	if in.Dimension < MinDimension || in.Dimension > MaxDimension {
		errs["dimension"] = fmt.Sprintf("The dimension must be an integer between %d and %d.", MinDimension, MaxDimension)
	}

	if in.DistanceMetric != MetricCosine && in.DistanceMetric != MetricEuclidean {
		errs["distance_metric"] = fmt.Sprintf("The distance_metric must be %q or %q.", MetricCosine, MetricEuclidean)
	}

	indexMode := in.IndexMode
	if indexMode == "" {
		indexMode = IndexModeStandard
	}
	if indexMode != IndexModeStandard {
		errs["index_mode"] = fmt.Sprintf("The index_mode must be %q.", IndexModeStandard)
	}

	nonFilterable, nfErr := validateNonFilterableKeys(in.NonFilterableMetadataKeys)
	if nfErr != "" {
		errs["non_filterable_metadata_keys"] = nfErr
	}

	if len(errs) > 0 {
		return validatedIndexInput{}, newFieldValidationError(errs)
	}

	return validatedIndexInput{
		Name:                      in.Name,
		DataType:                  dataType,
		Dimension:                 in.Dimension,
		DistanceMetric:            in.DistanceMetric,
		IndexMode:                 indexMode,
		NonFilterableMetadataKeys: nonFilterable,
	}, nil
}

func validateNonFilterableKeys(keys []string) ([]string, string) {
	if len(keys) == 0 {
		return []string{}, ""
	}
	if len(keys) > MaxNonFilterableMetadataKeys {
		return nil, fmt.Sprintf("At most %d non_filterable_metadata_keys are allowed.", MaxNonFilterableMetadataKeys)
	}

	out := make([]string, 0, len(keys))
	seen := make(map[string]struct{}, len(keys))
	for i, k := range keys {
		if k == "" {
			return nil, fmt.Sprintf("non_filterable_metadata_keys[%d] must not be empty.", i)
		}
		if len(k) > MaxKeyBytes {
			return nil, fmt.Sprintf("non_filterable_metadata_keys[%d] exceeds maximum length of %d bytes.", i, MaxKeyBytes)
		}
		if !utf8.ValidString(k) {
			return nil, fmt.Sprintf("non_filterable_metadata_keys[%d] must be valid UTF-8.", i)
		}
		if strings.IndexByte(k, 0) >= 0 {
			return nil, fmt.Sprintf("non_filterable_metadata_keys[%d] must not contain NUL bytes.", i)
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	return out, ""
}

func validateVectorKey(field, key string) string {
	if key == "" {
		return fmt.Sprintf("The %s must not be empty.", field)
	}
	if len(key) > MaxKeyBytes {
		return fmt.Sprintf("The %s must not exceed %d bytes.", field, MaxKeyBytes)
	}
	if !utf8.ValidString(key) {
		return fmt.Sprintf("The %s must be valid UTF-8.", field)
	}
	if strings.IndexByte(key, 0) >= 0 {
		return fmt.Sprintf("The %s must not contain NUL bytes.", field)
	}
	return ""
}

func validateOptionalString(field, val string, maxBytes int) string {
	if val == "" {
		return ""
	}
	if len(val) > maxBytes {
		return fmt.Sprintf("The %s must not exceed %d bytes.", field, maxBytes)
	}
	if !utf8.ValidString(val) {
		return fmt.Sprintf("The %s must be valid UTF-8.", field)
	}
	if strings.IndexByte(val, 0) >= 0 {
		return fmt.Sprintf("The %s must not contain NUL bytes.", field)
	}
	return ""
}

func validateFloat32Vector(field string, vec []float32, dim int, metric string) string {
	if len(vec) != dim {
		return fmt.Sprintf("The %s length %d does not match index dimension %d.", field, len(vec), dim)
	}
	var normSq64 float64
	var normSq32 float32
	for i, v := range vec {
		f64 := float64(v)
		if math.IsNaN(f64) || math.IsInf(f64, 0) {
			return fmt.Sprintf("The %s contains a non-finite value at index %d.", field, i)
		}
		normSq64 += f64 * f64
		normSq32 += v * v
	}
	if metric == MetricCosine {
		// Check both float64 and float32 squared norm: float32 underflow to 0 would
		// cause sqlite-vec's float32 cosine distance to divide by zero and produce NaN.
		if normSq64 == 0 || normSq32 == 0 {
			return fmt.Sprintf("The %s must have a non-zero L2 norm for cosine distance.", field)
		}
		if math.IsInf(normSq64, 0) || math.IsInf(float64(normSq32), 0) {
			return fmt.Sprintf("The %s L2 norm overflows float32 for cosine distance.", field)
		}
	}
	return ""
}

// canonicalizeMetadata validates that raw (when non-empty) is a JSON object whose
// canonical compact serialization is <= MaxMetadataBytes. Empty/omitted input
// defaults to "{}".
func canonicalizeMetadata(raw json.RawMessage) (string, string) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "{}", ""
	}
	if !utf8.Valid(trimmed) {
		return "", "The metadata must be valid UTF-8 JSON."
	}
	if trimmed[0] != '{' {
		return "", "The metadata must be a JSON object."
	}

	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		return "", "The metadata must be a valid JSON object."
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", "The metadata contains trailing JSON data."
	}
	if obj == nil {
		return "", "The metadata must be a JSON object."
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return "", "The metadata could not be serialized."
	}
	canonical := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(canonical) > MaxMetadataBytes {
		return "", fmt.Sprintf("The metadata exceeds the maximum size of %d bytes.", MaxMetadataBytes)
	}
	return string(canonical), ""
}

func validatePutBatchCount(items []VectorInput) error {
	if len(items) == 0 {
		return newValidationError("vectors", "At least 1 vector item is required.")
	}
	if len(items) > MaxBatchPut {
		return newValidationError("vectors", fmt.Sprintf("At most %d vector items are allowed per batch.", MaxBatchPut))
	}
	return nil
}

// validatePutBatch validates every item in items upfront against idx before any
// storage mutation occurs.
func validatePutBatch(idx Index, items []VectorInput) ([]validatedVectorItem, error) {
	if err := validatePutBatchCount(items); err != nil {
		return nil, err
	}

	errs := make(map[string]string)
	seenKeys := make(map[string]struct{}, len(items))
	validated := make([]validatedVectorItem, 0, len(items))

	for i, item := range items {
		prefix := fmt.Sprintf("vectors[%d]", i)

		if msg := validateVectorKey("key", item.Key); msg != "" {
			errs[prefix+".key"] = msg
		} else if _, dup := seenKeys[item.Key]; dup {
			errs[prefix+".key"] = fmt.Sprintf("Duplicate vector key %q in batch.", item.Key)
		} else {
			seenKeys[item.Key] = struct{}{}
		}

		if msg := validateFloat32Vector("vector", item.Vector, idx.Dimension, idx.DistanceMetric); msg != "" {
			errs[prefix+".vector"] = msg
		}

		metaJSON, metaErr := canonicalizeMetadata(item.Metadata)
		if metaErr != "" {
			errs[prefix+".metadata"] = metaErr
		}

		if msg := validateOptionalString("object_key", item.ObjectKey, MaxObjectKeyBytes); msg != "" {
			errs[prefix+".object_key"] = msg
		}
		if msg := validateOptionalString("version_id", item.VersionID, MaxVersionIDBytes); msg != "" {
			errs[prefix+".version_id"] = msg
		}
		if msg := validateOptionalString("content_hash", item.ContentHash, MaxContentHashBytes); msg != "" {
			errs[prefix+".content_hash"] = msg
		}

		if len(errs) == 0 {
			validated = append(validated, validatedVectorItem{
				Key:          item.Key,
				Blob:         EncodeFloat32Vector(item.Vector),
				MetadataJSON: metaJSON,
				ObjectKey:    item.ObjectKey,
				VersionID:    item.VersionID,
				ContentHash:  item.ContentHash,
			})
		}
	}

	if len(errs) > 0 {
		return nil, newFieldValidationError(errs)
	}
	return validated, nil
}

func validateKeyBatch(keys []string, maxCount int) ([]string, error) {
	if len(keys) == 0 {
		return nil, newValidationError("keys", "At least 1 key is required.")
	}
	if len(keys) > maxCount {
		return nil, newValidationError("keys", fmt.Sprintf("At most %d keys are allowed per request.", maxCount))
	}

	errs := make(map[string]string)
	seen := make(map[string]struct{}, len(keys))
	unique := make([]string, 0, len(keys))
	for i, k := range keys {
		if msg := validateVectorKey("key", k); msg != "" {
			errs[fmt.Sprintf("keys[%d]", i)] = msg
			continue
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		unique = append(unique, k)
	}
	if len(errs) > 0 {
		return nil, newFieldValidationError(errs)
	}
	return unique, nil
}

func validatePageLimit(limit int) (int, error) {
	if limit == 0 {
		return DefaultPageLimit, nil
	}
	if limit < 1 || limit > MaxPageLimit {
		return 0, newValidationError("limit", fmt.Sprintf("The limit must be an integer between 1 and %d.", MaxPageLimit))
	}
	return limit, nil
}

func validateQueryInput(idx Index, in QueryInput) (int, []byte, *CompiledFilter, error) {
	errs := make(map[string]string)

	topK := in.TopK
	if topK == 0 {
		topK = DefaultTopK
	} else if topK < 1 || topK > MaxTopK {
		errs["top_k"] = fmt.Sprintf("The top_k must be an integer between 1 and %d.", MaxTopK)
	}

	if msg := validateFloat32Vector("vector", in.Vector, idx.Dimension, idx.DistanceMetric); msg != "" {
		errs["vector"] = msg
	}

	if in.MaxDistance != nil {
		d := *in.MaxDistance
		if math.IsNaN(d) || math.IsInf(d, 0) || d < 0 {
			errs["max_distance"] = "The max_distance must be a finite number >= 0."
		} else if idx.DistanceMetric == MetricCosine && d > 2 {
			errs["max_distance"] = "The max_distance must be <= 2 for cosine distance."
		}
	}

	var compiled *CompiledFilter
	trimmedFilter := bytes.TrimSpace(in.Filter)
	if len(trimmedFilter) > 0 && !bytes.Equal(trimmedFilter, []byte("null")) {
		cf, err := CompileFilter(trimmedFilter, idx.NonFilterableMetadataKeys)
		if err != nil {
			var ve *ValidationError
			if errors.As(err, &ve) {
				for k, v := range ve.FieldErrors {
					errs[k] = v
				}
			} else {
				errs["filter"] = err.Error()
			}
		} else {
			compiled = cf
		}
	}

	if len(errs) > 0 {
		return 0, nil, nil, newFieldValidationError(errs)
	}

	return topK, EncodeFloat32Vector(in.Vector), compiled, nil
}
