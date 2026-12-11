// Package vectors implements SnowyS3's pure-Go (CGO_ENABLED=0) per-bucket vector
// index engine backed by modernc.org/sqlite/vec.
//
// Persistent buckets (cas, filetree) are stored in a lazily created dedicated
// vectors.sqlite database with its own WAL and serialized write gate, while
// memory buckets execute the identical SQLite/vec0 code against a private in-RAM
// :memory: database bounded by memory_max_bytes.
//
// Note: blank-importing modernc.org/sqlite/vec registers the sqlite-vec extension
// globally via sqlite3_auto_extension during init(), which precludes use of
// modernc.org/sqlite.RegisterPageCache (unused across SnowyS3 and go.laravel.com).
package vectors

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"sort"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
)

const (
	// DataTypeFloat32 is the sole supported v1 vector element type (AWS S3 Vectors aligned).
	DataTypeFloat32 = "float32"

	// MetricCosine computes cosine distance (1 - cos(a, b)), range [0, 2].
	MetricCosine = "cosine"
	// MetricEuclidean computes Euclidean (L2) distance sqrt(sum((a_i - b_i)^2)), range [0, +Inf).
	MetricEuclidean = "euclidean"

	// IndexModeStandard is the v1 vector-only index mode (reserving "enhanced" for v2 hybrid FTS5+RRF).
	IndexModeStandard = "standard"

	// DefaultIndexName is the conventional default index name used by the CLI.
	DefaultIndexName = "default"

	// MinDimension and MaxDimension bound vector dimensionality.
	MinDimension = 1
	MaxDimension = 4096

	// Batch and query bounds.
	MaxBatchPut         = 500
	MaxBatchGet         = 100
	MaxBatchDelete      = 100
	MaxTopK             = 1000
	DefaultTopK         = 10
	MaxMetadataBytes    = 40 * 1024
	MaxKeyBytes         = 1024
	MaxObjectKeyBytes   = 1024
	MaxVersionIDBytes   = 256
	MaxContentHashBytes = 128
	MaxFilterPredicates = 100
	MaxFilterDepth      = 8

	// DefaultPageLimit and MaxPageLimit bound paginated list endpoints.
	DefaultPageLimit = 100
	MaxPageLimit     = 1000

	// MaxNonFilterableMetadataKeys bounds the per-index non-filterable key list.
	MaxNonFilterableMetadataKeys = 100

	// Bounded mutation metric operation labels.
	MutationCreateIndex = "create_index"
	MutationDeleteIndex = "delete_index"
	MutationPut         = "put"
	MutationDelete      = "delete"

	// DefaultCleanupQueueSize is the bounded in-memory async cleanup channel capacity.
	DefaultCleanupQueueSize = 4096

	cursorVersion           = 1
	maxCursorBytes          = 4096
	itemMemoryOverheadBytes = int64(128)
)

var (
	// ErrIndexNotFound is returned when the requested vector index does not exist on the bucket.
	ErrIndexNotFound = errors.New("vector index not found")

	// ErrIndexAlreadyExists is returned when creating a vector index whose name already exists on the bucket.
	ErrIndexAlreadyExists = errors.New("vector index already exists")

	// ErrValidation is matched by ValidationError via errors.Is for HTTP 422 responses.
	ErrValidation = errors.New("vector validation failed")
)

// ValidationError carries field-level validation failures suitable for HTTP 422 responses.
type ValidationError struct {
	Message     string
	FieldErrors map[string]string
}

func (e *ValidationError) Error() string {
	if e == nil {
		return ErrValidation.Error()
	}
	if e.Message != "" {
		return e.Message
	}
	if len(e.FieldErrors) == 0 {
		return ErrValidation.Error()
	}
	keys := make([]string, 0, len(e.FieldErrors))
	for k := range e.FieldErrors {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return fmt.Sprintf("%s: %s: %s", ErrValidation.Error(), keys[0], e.FieldErrors[keys[0]])
}

func (e *ValidationError) Unwrap() error {
	return ErrValidation
}

func newValidationError(field, msg string) *ValidationError {
	return &ValidationError{
		Message:     msg,
		FieldErrors: map[string]string{field: msg},
	}
}

func newFieldValidationError(fields map[string]string) *ValidationError {
	return &ValidationError{
		FieldErrors: fields,
	}
}

// EnsureVectorsDirFunc lazily creates the persistent vectors directory and
// stamps its .snowy-layout-version marker before opening vectors.sqlite.
type EnsureVectorsDirFunc func() error

// DiskFloorChecker checks whether writing additionalBytes to the persistent
// vectors volume would drop free space below disk_min_free_bytes, returning
// storage.ErrInsufficientStorage when below the floor.
type DiskFloorChecker func(additionalBytes int64) error

// MemoryQuota reserves and releases estimated RAM bytes for ephemeral memory-bucket
// vector indexes against the global memory_max_bytes pool, returning
// storage.ErrQuotaExceeded when exceeding the cap.
type MemoryQuota interface {
	ReserveVectorMemory(deltaBytes int64) error
	ReleaseVectorMemory(bytes int64)
}

// MetricsObserver receives bounded vector observability callbacks. Nil values
// are treated as no-ops.
type MetricsObserver interface {
	RecordVectorQuery(metric string)
	RecordVectorMutation(op string)
	IncVectorCleanupDropped()
}

// Config configures a vector Manager.
type Config struct {
	// VectorsDBPath is the path to the persistent vectors.sqlite file.
	// If the file does not exist at NewManager time, it is not created until
	// the first persistent bucket creates a vector index.
	VectorsDBPath string

	// EnsureVectorsDir is invoked before creating a new persistent vectors.sqlite file.
	EnsureVectorsDir EnsureVectorsDirFunc

	// DiskFloorChecker guards persistent PutVectors writes against disk_min_free_bytes.
	DiskFloorChecker DiskFloorChecker

	// MemoryQuota guards ephemeral memory-bucket vector writes against memory_max_bytes.
	MemoryQuota MemoryQuota

	// Metrics receives bounded query, mutation, and cleanup-drop metrics. Optional.
	Metrics MetricsObserver

	// Logger is used for diagnostic warnings. Defaults to slog.Default().
	Logger *slog.Logger

	// Now returns the current UTC timestamp. Defaults to time.Now().UTC().
	Now func() time.Time
}

// BucketRef identifies a bucket and its storage backend for vector operations.
type BucketRef struct {
	ID          int64
	Name        string
	StorageType storage.StorageType
}

// Index describes a per-bucket named vector index.
type Index struct {
	ID                        int64     `json:"-"`
	BucketID                  int64     `json:"-"`
	BucketName                string    `json:"bucket_name,omitempty"`
	Name                      string    `json:"name"`
	DataType                  string    `json:"data_type"`
	Dimension                 int       `json:"dimension"`
	DistanceMetric            string    `json:"distance_metric"`
	IndexMode                 string    `json:"index_mode"`
	NonFilterableMetadataKeys []string  `json:"non_filterable_metadata_keys"`
	VectorCount               int64     `json:"vector_count"`
	CreatedAt                 time.Time `json:"created_at"`
}

// CreateIndexInput configures a new per-bucket vector index.
type CreateIndexInput struct {
	Name                      string   `json:"name"`
	DataType                  string   `json:"data_type,omitempty"`
	Dimension                 int      `json:"dimension"`
	DistanceMetric            string   `json:"distance_metric"`
	IndexMode                 string   `json:"index_mode,omitempty"`
	NonFilterableMetadataKeys []string `json:"non_filterable_metadata_keys,omitempty"`
}

// ListIndexesInput configures paginated listing of vector indexes on a bucket.
type ListIndexesInput struct {
	Limit  int
	Cursor string
}

// ListIndexesResult holds one page of bucket vector indexes.
type ListIndexesResult struct {
	Items      []Index `json:"items"`
	NextCursor string  `json:"next_cursor,omitempty"`
}

// VectorInput is one vector item in a PutVectors upsert batch.
type VectorInput struct {
	Key         string          `json:"key"`
	Vector      []float32       `json:"vector"`
	Metadata    json.RawMessage `json:"metadata,omitempty"`
	ObjectKey   string          `json:"object_key,omitempty"`
	VersionID   string          `json:"version_id,omitempty"`
	ContentHash string          `json:"content_hash,omitempty"`
}

// VectorItem represents a stored vector item returned by GetVectors or ListItems.
type VectorItem struct {
	Key         string          `json:"key"`
	Vector      []float32       `json:"vector,omitempty"`
	Metadata    json.RawMessage `json:"metadata,omitempty"`
	ObjectKey   string          `json:"object_key,omitempty"`
	VersionID   string          `json:"version_id,omitempty"`
	ContentHash string          `json:"content_hash,omitempty"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// GetVectorsInput configures a batch key fetch.
type GetVectorsInput struct {
	Keys           []string `json:"keys"`
	ReturnVector   bool     `json:"return_vector,omitempty"`
	ReturnMetadata *bool    `json:"return_metadata,omitempty"`
}

// ListItemsInput configures paginated listing of vector items within an index.
type ListItemsInput struct {
	Limit          int
	Cursor         string
	Prefix         string
	ReturnMetadata *bool
}

// ListItemsResult holds one page of vector items.
type ListItemsResult struct {
	Items      []VectorItem `json:"items"`
	NextCursor string       `json:"next_cursor,omitempty"`
}

// QueryInput configures a top-K similarity query with optional metadata pre-filtering
// and distance cutoff.
type QueryInput struct {
	Vector         []float32       `json:"vector"`
	TopK           int             `json:"top_k,omitempty"`
	Filter         json.RawMessage `json:"filter,omitempty"`
	MaxDistance    *float64        `json:"max_distance,omitempty"`
	ReturnDistance *bool           `json:"return_distance,omitempty"`
	ReturnMetadata *bool           `json:"return_metadata,omitempty"`
	ReturnVector   bool            `json:"return_vector,omitempty"`
}

// QueryHit is a single nearest-neighbor match returned by QueryVectors.
type QueryHit struct {
	Key         string          `json:"key"`
	Distance    *float64        `json:"distance,omitempty"`
	Vector      []float32       `json:"vector,omitempty"`
	Metadata    json.RawMessage `json:"metadata,omitempty"`
	ObjectKey   string          `json:"object_key,omitempty"`
	VersionID   string          `json:"version_id,omitempty"`
	ContentHash string          `json:"content_hash,omitempty"`
}

// ReconcileStats summarizes persistent vector index reconciliation against surviving buckets.
type ReconcileStats struct {
	CheckedIndexes   int
	DroppedIndexes   int
	PreservedIndexes int
	DroppedBuckets   int
}

// GlobalStats reports aggregate vector index and item counts across persistent
// and ephemeral stores for bounded Prometheus gauges.
type GlobalStats struct {
	Indexes int64
	Items   int64
}

// EncodeFloat32Vector encodes a slice of float32 values into a compact
// little-endian IEEE-754 byte slice (4 * len(v) bytes) suitable for sqlite-vec.
func EncodeFloat32Vector(v []float32) []byte {
	buf := make([]byte, len(v)*4)
	for i, f := range v {
		binary.LittleEndian.PutUint32(buf[i*4:], math.Float32bits(f))
	}
	return buf
}

// DecodeFloat32Vector decodes a little-endian IEEE-754 byte slice into float32 values.
// If expectedDim > 0, the byte length must equal 4 * expectedDim.
func DecodeFloat32Vector(b []byte, expectedDim int) ([]float32, error) {
	if len(b)%4 != 0 {
		return nil, fmt.Errorf("invalid float32 vector blob length %d: not divisible by 4", len(b))
	}
	dim := len(b) / 4
	if expectedDim > 0 && dim != expectedDim {
		return nil, fmt.Errorf("float32 vector blob dimension %d does not match expected %d", dim, expectedDim)
	}
	out := make([]float32, dim)
	for i := range dim {
		out[i] = math.Float32frombits(binary.LittleEndian.Uint32(b[i*4:]))
	}
	return out, nil
}

func estimateItemMemoryBytes(dim int, key, objectKey, versionID, contentHash, metadataJSON string) int64 {
	return int64(dim)*4 +
		int64(len(metadataJSON)) +
		int64(len(key)) +
		int64(len(objectKey)) +
		int64(len(versionID)) +
		int64(len(contentHash)) +
		itemMemoryOverheadBytes
}

func boolOrDefault(b *bool, def bool) bool {
	if b == nil {
		return def
	}
	return *b
}

type listCursor struct {
	V int    `json:"v"`
	R string `json:"r"`
	S string `json:"s,omitempty"`
	K string `json:"k"`
}

func prefixCursorScope(prefix string) string {
	if prefix == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(prefix))
	return hex.EncodeToString(sum[:8])
}

func encodeListCursor(resource, scope, key string) string {
	data, err := json.Marshal(listCursor{
		V: cursorVersion,
		R: resource,
		S: scope,
		K: key,
	})
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeListCursor(raw, expectedResource, expectedScope string) (string, error) {
	if raw == "" || len(raw) > maxCursorBytes {
		return "", newValidationError("cursor", "The cursor parameter is invalid.")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return "", newValidationError("cursor", "The cursor parameter is invalid.")
	}
	var c listCursor
	dec := json.NewDecoder(bytes.NewReader(decoded))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return "", newValidationError("cursor", "The cursor parameter is invalid.")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", newValidationError("cursor", "The cursor parameter is invalid.")
	}
	if c.V != cursorVersion || c.R != expectedResource || c.S != expectedScope || c.K == "" {
		return "", newValidationError("cursor", "The cursor parameter is invalid.")
	}
	return c.K, nil
}
