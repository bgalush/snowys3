package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/vectors"
)

const (
	maxCLIVectorQueryFileBytes  = 1 << 20  // 1 MiB cap for a single query vector/filter/metadata JSON file
	maxCLIVectorDeleteFileBytes = 16 << 20 // 16 MiB cap for bulk vector delete key lists
	maxTableMetadataSummaryLen  = 80
	maxTableVectorPreviewDims   = 4
)

type apiVectorIndex struct {
	BucketName                string   `json:"bucket_name,omitempty" yaml:"bucket_name,omitempty"`
	Name                      string   `json:"name" yaml:"name"`
	DataType                  string   `json:"data_type" yaml:"data_type"`
	Dimension                 int      `json:"dimension" yaml:"dimension"`
	DistanceMetric            string   `json:"distance_metric" yaml:"distance_metric"`
	IndexMode                 string   `json:"index_mode" yaml:"index_mode"`
	NonFilterableMetadataKeys []string `json:"non_filterable_metadata_keys" yaml:"non_filterable_metadata_keys"`
	VectorCount               int64    `json:"vector_count" yaml:"vector_count"`
	CreatedAt                 string   `json:"created_at" yaml:"created_at"`
}

type apiVectorIndexPage struct {
	Items      []apiVectorIndex `json:"items" yaml:"items"`
	NextCursor string           `json:"next_cursor,omitempty" yaml:"next_cursor,omitempty"`
}

type apiVectorItem struct {
	Key         string          `json:"key" yaml:"key"`
	Vector      []float32       `json:"vector,omitempty" yaml:"vector,omitempty"`
	Metadata    *map[string]any `json:"metadata,omitempty" yaml:"metadata,omitempty"`
	ObjectKey   string          `json:"object_key,omitempty" yaml:"object_key,omitempty"`
	VersionID   string          `json:"version_id,omitempty" yaml:"version_id,omitempty"`
	ContentHash string          `json:"content_hash,omitempty" yaml:"content_hash,omitempty"`
	UpdatedAt   string          `json:"updated_at,omitempty" yaml:"updated_at,omitempty"`
}

type apiVectorItemsPage struct {
	Items      []apiVectorItem `json:"items" yaml:"items"`
	NextCursor string          `json:"next_cursor,omitempty" yaml:"next_cursor,omitempty"`
}

type apiVectorGetResponse struct {
	Items []apiVectorItem `json:"items" yaml:"items"`
}

type apiVectorQueryHit struct {
	Key         string          `json:"key" yaml:"key"`
	Distance    *float64        `json:"distance,omitempty" yaml:"distance,omitempty"`
	Vector      []float32       `json:"vector,omitempty" yaml:"vector,omitempty"`
	Metadata    *map[string]any `json:"metadata,omitempty" yaml:"metadata,omitempty"`
	ObjectKey   string          `json:"object_key,omitempty" yaml:"object_key,omitempty"`
	VersionID   string          `json:"version_id,omitempty" yaml:"version_id,omitempty"`
	ContentHash string          `json:"content_hash,omitempty" yaml:"content_hash,omitempty"`
}

type apiVectorQueryResponse struct {
	Items []apiVectorQueryHit `json:"items" yaml:"items"`
}

type apiVectorPutResponse struct {
	Upserted int `json:"upserted" yaml:"upserted"`
}

type apiVectorPutSummary struct {
	Bucket   string `json:"bucket" yaml:"bucket"`
	Index    string `json:"index" yaml:"index"`
	Upserted int    `json:"upserted" yaml:"upserted"`
	Batches  int    `json:"batches" yaml:"batches"`
}

type apiVectorDeleteResponse struct {
	Deleted int `json:"deleted" yaml:"deleted"`
}

type apiVectorDeleteSummary struct {
	Deleted bool   `json:"deleted" yaml:"deleted"`
	Bucket  string `json:"bucket" yaml:"bucket"`
	Index   string `json:"index" yaml:"index"`
	Count   int    `json:"count" yaml:"count"`
}

func newBucketVectorsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "vector",
		Aliases: []string{"vectors"},
		Short:   "Manage per-bucket vector indexes and run similarity queries",
		Long: "Create and manage per-bucket named vector indexes (backed by pure-Go sqlite-vec)\n" +
			"and upsert, inspect, list, delete, or similarity-query float32 embeddings via\n" +
			"the Control-Plane API using Bearer authentication.\n\n" +
			"Commands target the 'default' index unless overridden via --index (or positional\n" +
			"[index] on index create/get/delete).",
		Example: "  snowy bucket vector index create docs --dimension 768 --metric cosine\n" +
			"  snowy bucket vector put docs -f embeddings.jsonl\n" +
			"  snowy bucket vector query docs --vector '[0.1, 0.2, 0.3]' --top-k 5 --filter '{\"category\":\"tax\"}'",
	}
	cmd.AddCommand(
		newBucketVectorsIndexCmd(),
		newBucketVectorsPutCmd(),
		newBucketVectorsGetCmd(),
		newBucketVectorsListCmd(),
		newBucketVectorsDeleteCmd(),
		newBucketVectorsQueryCmd(),
	)
	return cmd
}

func newBucketVectorsIndexCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "index",
		Short: "Manage named vector indexes on a bucket",
		Long:  "Create, inspect, list, and delete named vector index definitions on a storage bucket.",
		Example: "  snowy bucket vector index create docs --dimension 768 --metric cosine\n" +
			"  snowy bucket vector index create media images --dimension 1536 --metric euclidean\n" +
			"  snowy bucket vector index list docs\n" +
			"  snowy bucket vector index get docs default\n" +
			"  snowy bucket vector index delete docs default -y",
	}
	cmd.AddCommand(
		newBucketVectorsIndexCreateCmd(),
		newBucketVectorsIndexListCmd(),
		newBucketVectorsIndexGetCmd(),
		newBucketVectorsIndexDeleteCmd(),
	)
	return cmd
}

func newBucketVectorsIndexCreateCmd() *cobra.Command {
	var (
		indexName        string
		dimension        int
		metric           string
		nonFilterableRaw []string
	)

	cmd := &cobra.Command{
		Use:   "create <bucket> [index]",
		Short: "Create a named vector index on a bucket",
		Long: "Create a per-bucket float32 vector index with an immutable dimension (1..4096),\n" +
			"distance metric (cosine or euclidean), and optional non-filterable metadata keys.\n" +
			"Targets 'default' unless [index] or --index is provided.",
		Example: "  snowy bucket vector index create docs --dimension 768 --metric cosine\n" +
			"  snowy bucket vector index create media images --dimension 1536 --metric euclidean --non-filterable-key raw_text",
		Args:              cobra.RangeArgs(1, 2),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := resolveIndexNameArg(cmd, args, indexName)
			if err != nil {
				return err
			}
			if !cmd.Flags().Changed("dimension") {
				return usageErrorf("--dimension is required (%d..%d)", vectors.MinDimension, vectors.MaxDimension)
			}
			if dimension < vectors.MinDimension || dimension > vectors.MaxDimension {
				return usageErrorf("--dimension must be between %d and %d", vectors.MinDimension, vectors.MaxDimension)
			}
			normMetric := strings.ToLower(strings.TrimSpace(metric))
			if normMetric != vectors.MetricCosine && normMetric != vectors.MetricEuclidean {
				return usageErrorf("invalid --metric %q: expected cosine or euclidean", metric)
			}
			nonFilterable := flattenCSVFlags(nonFilterableRaw)

			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}

			payload := vectors.CreateIndexInput{
				Name:                      name,
				Dimension:                 dimension,
				DistanceMetric:            normMetric,
				NonFilterableMetadataKeys: nonFilterable,
			}
			var created apiVectorIndex
			path := bucketVectorIndexesBasePath(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, path, payload, &created); err != nil {
				return err
			}
			if created.BucketName == "" {
				created.BucketName = args[0]
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), created.Name)
				return err
			}
			return renderVectorIndexDetail(cmd, cfg.Output, cfg.Quiet, created)
		},
	}

	cmd.Flags().StringVar(&indexName, "index", vectors.DefaultIndexName, "Vector index name (2-63 lowercase slug characters)")
	cmd.Flags().IntVar(&dimension, "dimension", 0, "Vector embedding dimension (required, 1..4096)")
	cmd.Flags().StringVar(&metric, "metric", vectors.MetricCosine, "Distance metric: cosine or euclidean")
	cmd.Flags().StringArrayVar(&nonFilterableRaw, "non-filterable-key", nil, "Metadata keys stored but excluded from query filtering (repeatable or comma-separated)")
	_ = cmd.MarkFlagRequired("dimension")
	_ = cmd.RegisterFlagCompletionFunc("index", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("dimension", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("metric", completeVectorMetrics)
	_ = cmd.RegisterFlagCompletionFunc("non-filterable-key", cobra.NoFileCompletions)
	return cmd
}

func newBucketVectorsIndexListCmd() *cobra.Command {
	var (
		limit  int
		cursor string
	)

	cmd := &cobra.Command{
		Use:     "list <bucket>",
		Aliases: []string{"ls"},
		Short:   "List vector indexes on a bucket",
		Long: "List vector indexes configured on a bucket. Auto-paginates all indexes by default;\n" +
			"pass --limit or --cursor to fetch a single page.",
		Example: "  snowy bucket vector index list docs\n" +
			"  snowy bucket vector index ls docs -q\n" +
			"  snowy bucket vector index list docs --limit 50 -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runBucketVectorsIndexList(cmd, args[0], cmd.Flags().Changed("limit"), limit, cmd.Flags().Changed("cursor"), cursor)
		},
	}

	cmd.Flags().IntVar(&limit, "limit", 0, "Maximum number of indexes to return in a single page (1..1000)")
	cmd.Flags().StringVar(&cursor, "cursor", "", "Pagination cursor from a previous page")
	_ = cmd.RegisterFlagCompletionFunc("limit", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("cursor", cobra.NoFileCompletions)
	return cmd
}

func runBucketVectorsIndexList(cmd *cobra.Command, bucket string, hasLimit bool, limit int, hasCursor bool, cursor string) error {
	if hasLimit && (limit < 1 || limit > vectors.MaxPageLimit) {
		return usageErrorf("--limit must be between 1 and %d", vectors.MaxPageLimit)
	}
	cfg, client, err := authenticatedClient(cmd)
	if err != nil {
		return err
	}

	basePath := bucketVectorIndexesBasePath(bucket)
	if hasLimit || hasCursor {
		return runBucketVectorsIndexListPage(cmd, cfg, client, basePath, hasLimit, limit, cursor)
	}

	indexes, err := listAllPages[apiVectorIndex](cmd.Context(), client, basePath)
	if err != nil {
		return err
	}
	if len(indexes) == 0 {
		return WriteEmptyList(cmd, cfg.Output, "vector indexes")
	}
	if cfg.Output != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), cfg.Output, indexes)
	}
	return renderVectorIndexTable(cmd, cfg.Quiet, indexes, "")
}

func runBucketVectorsIndexListPage(cmd *cobra.Command, cfg ClientConfig, client *ControlPlaneClient, basePath string, hasLimit bool, limit int, cursor string) error {
	q := url.Values{}
	if hasLimit {
		q.Set("limit", strconv.Itoa(limit))
	}
	if c := strings.TrimSpace(cursor); c != "" {
		q.Set("cursor", c)
	}
	reqPath := basePath
	if encoded := q.Encode(); encoded != "" {
		reqPath += "?" + encoded
	}
	var page apiVectorIndexPage
	if _, err := client.DoJSON(cmd.Context(), http.MethodGet, reqPath, nil, &page); err != nil {
		return err
	}
	if page.Items == nil {
		page.Items = []apiVectorIndex{}
	}
	if cfg.Output != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), cfg.Output, page)
	}
	return renderVectorIndexTable(cmd, cfg.Quiet, page.Items, page.NextCursor)
}

func newBucketVectorsIndexGetCmd() *cobra.Command {
	var indexFlag string

	cmd := &cobra.Command{
		Use:   "get <bucket> [index]",
		Short: "Show metadata and vector count for a vector index",
		Long: "Fetch configuration, immutable schema, and vector count for a bucket vector index.\n" +
			"Targets 'default' unless [index] or --index is provided.",
		Example: "  snowy bucket vector index get docs\n" +
			"  snowy bucket vector index get docs images\n" +
			"  snowy bucket vector index get docs --index images -o json",
		Args:              cobra.RangeArgs(1, 2),
		ValidArgsFunction: completeBucketThenVectorIndex,
		RunE: func(cmd *cobra.Command, args []string) error {
			indexName, err := resolveIndexNameArg(cmd, args, indexFlag)
			if err != nil {
				return err
			}
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			var idx apiVectorIndex
			path := bucketVectorIndexPath(args[0], indexName)
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &idx); err != nil {
				return err
			}
			if idx.BucketName == "" {
				idx.BucketName = args[0]
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), idx.Name)
				return err
			}
			return renderVectorIndexDetail(cmd, cfg.Output, cfg.Quiet, idx)
		},
	}

	cmd.Flags().StringVar(&indexFlag, "index", vectors.DefaultIndexName, "Vector index name")
	_ = cmd.RegisterFlagCompletionFunc("index", completeBucketVectorIndexFlag)
	return cmd
}

func newBucketVectorsIndexDeleteCmd() *cobra.Command {
	var (
		indexFlag string
		yes       bool
	)

	cmd := &cobra.Command{
		Use:     "delete <bucket> [index]",
		Aliases: []string{"rm"},
		Short:   "Delete a vector index and all its vectors",
		Long: "Permanently delete a named vector index and all vectors stored in it.\n" +
			"Targets 'default' unless [index] or --index is provided. Prompts for\n" +
			"confirmation on an interactive TTY unless -y/--yes is passed.",
		Example: "  snowy bucket vector index delete docs -y\n" +
			"  snowy bucket vector index rm docs images -y -o json",
		Args:              cobra.RangeArgs(1, 2),
		ValidArgsFunction: completeBucketThenVectorIndex,
		RunE: func(cmd *cobra.Command, args []string) error {
			indexName, err := resolveIndexNameArg(cmd, args, indexFlag)
			if err != nil {
				return err
			}
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			prompt := fmt.Sprintf("Delete vector index %q on bucket %q and all its vectors?", indexName, args[0])
			if err := ConfirmDestructive(cmd, yes, prompt); err != nil {
				return err
			}

			path := bucketVectorIndexPath(args[0], indexName)
			if _, err := client.DoJSON(cmd.Context(), http.MethodDelete, path, nil, nil); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{
					"bucket":  args[0],
					"index":   indexName,
					"deleted": true,
				})
			}
			if cfg.Quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted vector index %s on bucket %s.\n", sanitizeDisplayText(indexName), sanitizeDisplayText(args[0]))
			return err
		},
	}

	cmd.Flags().StringVar(&indexFlag, "index", vectors.DefaultIndexName, "Vector index name")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	_ = cmd.RegisterFlagCompletionFunc("index", completeBucketVectorIndexFlag)
	return cmd
}

func newBucketVectorsPutCmd() *cobra.Command {
	var (
		indexFlag   string
		filePath    string
		key         string
		vectorRaw   string
		metadataRaw string
		objectKey   string
		versionID   string
		contentHash string
	)

	cmd := &cobra.Command{
		Use:   "put <bucket>",
		Short: "Upsert one or more vectors into a bucket vector index",
		Long: "Upsert float32 vectors and optional metadata into a bucket vector index.\n\n" +
			"Supply either -f/--file (<path> or '-' for stdin) accepting JSON ({\"items\":[...]},\n" +
			"[...], or single {...}) or JSONL (one JSON object per line, automatically chunked\n" +
			"into batches of up to 500 items), or inline single-item flags (--key and --vector).",
		Example: "  snowy bucket vector put docs -f embeddings.jsonl\n" +
			"  cat batch.jsonl | snowy bucket vector put docs -f -\n" +
			"  snowy bucket vector put docs --key doc-1#0 --vector '[0.1, 0.2, 0.3]' --metadata '{\"category\":\"tax\"}' --object-key report.pdf",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runBucketVectorsPut(cmd, args[0], indexFlag, filePath, key, vectorRaw, metadataRaw, objectKey, versionID, contentHash)
		},
	}

	cmd.Flags().StringVar(&indexFlag, "index", vectors.DefaultIndexName, "Vector index name")
	cmd.Flags().StringVarP(&filePath, "file", "f", "", "Path to JSON or JSONL vector file, or '-' for stdin")
	cmd.Flags().StringVar(&key, "key", "", "Vector item key (inline mode)")
	cmd.Flags().StringVar(&vectorRaw, "vector", "", "JSON array of float32 values, e.g. '[0.1, 0.2]' (inline mode)")
	cmd.Flags().StringVar(&metadataRaw, "metadata", "", "Optional JSON object metadata or '@<path>' / '@-' (inline mode)")
	cmd.Flags().StringVar(&objectKey, "object-key", "", "Optional linked S3 object key (inline mode)")
	cmd.Flags().StringVar(&versionID, "version-id", "", "Optional linked S3 object version ID (inline mode)")
	cmd.Flags().StringVar(&contentHash, "content-hash", "", "Optional caller content hash (inline mode)")
	_ = cmd.RegisterFlagCompletionFunc("index", completeBucketVectorIndexFlag)
	_ = cmd.MarkFlagFilename("file", "json", "jsonl", "ndjson")
	_ = cmd.RegisterFlagCompletionFunc("key", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("vector", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("metadata", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("object-key", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("version-id", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("content-hash", cobra.NoFileCompletions)
	return cmd
}

func runBucketVectorsPut(
	cmd *cobra.Command,
	bucket, indexFlag, filePath, key, vectorRaw, metadataRaw, objectKey, versionID, contentHash string,
) error {
	indexName := strings.TrimSpace(indexFlag)
	if indexName == "" {
		return usageError("--index must not be empty")
	}

	fs := cmd.Flags()
	hasFile := fs.Changed("file")
	hasInline := fs.Changed("key") || fs.Changed("vector") || fs.Changed("metadata") ||
		fs.Changed("object-key") || fs.Changed("version-id") || fs.Changed("content-hash")

	if hasFile && hasInline {
		return usageError("--file cannot be combined with inline vector flags (--key, --vector, --metadata, --object-key, --version-id, --content-hash)")
	}
	if !hasFile && !hasInline {
		return usageError("specify -f/--file or inline --key and --vector")
	}

	var singleItem []vectors.VectorInput
	if !hasFile {
		item, err := buildInlineVectorInput(cmd.InOrStdin(), key, vectorRaw, fs.Changed("metadata"), metadataRaw, objectKey, versionID, contentHash)
		if err != nil {
			return err
		}
		singleItem = []vectors.VectorInput{item}
	}

	cfg, client, err := authenticatedClient(cmd)
	if err != nil {
		return err
	}

	path := bucketVectorIndexPath(bucket, indexName) + "/put"
	var totalUpserted, batchCount int
	var prog *ttyProgress
	if hasFile {
		prog = newTTYProgress(cmd, cfg.Output, cfg.Quiet)
		defer prog.Done()
	}
	sendBatch := func(batch []vectors.VectorInput) error {
		var resp apiVectorPutResponse
		if _, err := client.DoJSON(cmd.Context(), http.MethodPost, path, map[string]any{"items": batch}, &resp); err != nil {
			return err
		}
		totalUpserted += resp.Upserted
		batchCount++
		if prog != nil {
			prog.Update(fmt.Sprintf("Upserted %d vectors (%d batches)...", totalUpserted, batchCount))
		}
		return nil
	}

	if !hasFile {
		if err := sendBatch(singleItem); err != nil {
			return err
		}
	} else if err := streamVectorPutFile(cmd.InOrStdin(), filePath, vectors.MaxBatchPut, sendBatch); err != nil {
		return err
	}

	return renderVectorPutSummary(cmd, cfg, apiVectorPutSummary{
		Bucket:   bucket,
		Index:    indexName,
		Upserted: totalUpserted,
		Batches:  batchCount,
	})
}

func renderVectorPutSummary(cmd *cobra.Command, cfg ClientConfig, sum apiVectorPutSummary) error {
	if cfg.Output != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), cfg.Output, sum)
	}
	if cfg.Quiet {
		return nil
	}
	noun := "vectors"
	if sum.Upserted == 1 {
		noun = "vector"
	}
	if sum.Batches > 1 {
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "Upserted %d %s into %s/%s (%d batches).\n",
			sum.Upserted, noun, sanitizeDisplayText(sum.Bucket), sanitizeDisplayText(sum.Index), sum.Batches)
		return err
	}
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "Upserted %d %s into %s/%s.\n",
		sum.Upserted, noun, sanitizeDisplayText(sum.Bucket), sanitizeDisplayText(sum.Index))
	return err
}

func newBucketVectorsGetCmd() *cobra.Command {
	var (
		indexFlag      string
		keysFlag       []string
		returnVector   bool
		returnMetadata bool
	)

	cmd := &cobra.Command{
		Use:   "get <bucket> [key...]",
		Short: "Show vector items by key from a vector index",
		Long:  "Show one or more stored vector items by key from a bucket vector index.",
		Example: "  snowy bucket vector get docs --key doc-1#0 --key doc-1#1\n" +
			"  snowy bucket vector get docs doc-1#0 --return-vector -o json",
		Args:              cobra.MinimumNArgs(1),
		ValidArgsFunction: completeVectorKeys,
		RunE: func(cmd *cobra.Command, args []string) error {
			indexName := strings.TrimSpace(indexFlag)
			if indexName == "" {
				return usageError("--index must not be empty")
			}
			keys := collectVectorKeys(keysFlag, args[1:])
			if len(keys) == 0 {
				return usageError("at least one --key or positional <key> is required")
			}

			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}

			path := bucketVectorIndexPath(args[0], indexName) + "/get"
			allItems := make([]apiVectorItem, 0, len(keys))
			for start := 0; start < len(keys); start += vectors.MaxBatchGet {
				end := min(start+vectors.MaxBatchGet, len(keys))
				retMeta := returnMetadata
				payload := vectors.GetVectorsInput{
					Keys:           keys[start:end],
					ReturnVector:   returnVector,
					ReturnMetadata: &retMeta,
				}
				var resp apiVectorGetResponse
				if _, err := client.DoJSON(cmd.Context(), http.MethodPost, path, payload, &resp); err != nil {
					return err
				}
				allItems = append(allItems, resp.Items...)
			}

			if len(allItems) == 0 {
				return WriteEmptyList(cmd, cfg.Output, "vectors")
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, allItems)
			}
			if cfg.Quiet {
				ids := make([]string, len(allItems))
				for i, item := range allItems {
					ids[i] = item.Key
				}
				return WriteQuietList(cmd.OutOrStdout(), ids)
			}
			return renderVectorItemsTable(cmd, allItems, returnVector, returnMetadata, true)
		},
	}

	cmd.Flags().StringVar(&indexFlag, "index", vectors.DefaultIndexName, "Vector index name")
	cmd.Flags().StringArrayVar(&keysFlag, "key", nil, "Vector key to fetch (repeatable; may also be passed positionally)")
	cmd.Flags().BoolVar(&returnVector, "return-vector", false, "Include raw float32 vector embeddings in output")
	cmd.Flags().BoolVar(&returnMetadata, "return-metadata", true, "Include item metadata in output")
	_ = cmd.RegisterFlagCompletionFunc("index", completeBucketVectorIndexFlag)
	_ = cmd.RegisterFlagCompletionFunc("key", completeVectorKeyFlag)
	return cmd
}

func newBucketVectorsListCmd() *cobra.Command {
	var (
		indexFlag      string
		prefix         string
		limit          int
		cursor         string
		returnMetadata bool
	)

	cmd := &cobra.Command{
		Use:     "list <bucket>",
		Aliases: []string{"ls"},
		Short:   "List vector items in a bucket vector index",
		Long: "List stored vector keys in a bucket vector index ordered by key.\n" +
			"Auto-paginates all pages by default; pass --limit or --cursor to fetch a single page.",
		Example: "  snowy bucket vector list docs\n" +
			"  snowy bucket vector ls docs --prefix doc-1# -q\n" +
			"  snowy bucket vector list docs --limit 100 --return-metadata -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runBucketVectorsList(cmd, args[0], indexFlag, prefix, cmd.Flags().Changed("limit"), limit, cmd.Flags().Changed("cursor"), cursor, returnMetadata)
		},
	}

	cmd.Flags().StringVar(&indexFlag, "index", vectors.DefaultIndexName, "Vector index name")
	cmd.Flags().StringVar(&prefix, "prefix", "", "Optional literal key prefix filter")
	cmd.Flags().IntVar(&limit, "limit", 0, "Maximum number of items to return in a single page (1..1000)")
	cmd.Flags().StringVar(&cursor, "cursor", "", "Pagination cursor from a previous page")
	cmd.Flags().BoolVar(&returnMetadata, "return-metadata", false, "Include item metadata in response")
	_ = cmd.RegisterFlagCompletionFunc("index", completeBucketVectorIndexFlag)
	_ = cmd.RegisterFlagCompletionFunc("prefix", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("limit", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("cursor", cobra.NoFileCompletions)
	return cmd
}

func runBucketVectorsList(
	cmd *cobra.Command,
	bucket, indexFlag, prefix string,
	hasLimit bool, limit int,
	hasCursor bool, cursor string,
	returnMetadata bool,
) error {
	indexName := strings.TrimSpace(indexFlag)
	if indexName == "" {
		return usageError("--index must not be empty")
	}
	if hasLimit && (limit < 1 || limit > vectors.MaxPageLimit) {
		return usageErrorf("--limit must be between 1 and %d", vectors.MaxPageLimit)
	}

	cfg, client, err := authenticatedClient(cmd)
	if err != nil {
		return err
	}

	q := url.Values{}
	q.Set("return_metadata", strconv.FormatBool(returnMetadata))
	if prefix != "" {
		q.Set("prefix", prefix)
	}
	basePath := bucketVectorIndexPath(bucket, indexName) + "/items"

	if hasLimit || hasCursor {
		return runBucketVectorsListPage(cmd, cfg, client, basePath, q, hasLimit, limit, cursor, returnMetadata)
	}

	items, err := listAllPages[apiVectorItem](cmd.Context(), client, basePath+"?"+q.Encode())
	if err != nil {
		return err
	}
	if len(items) == 0 {
		return WriteEmptyList(cmd, cfg.Output, "vectors")
	}
	if cfg.Output != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), cfg.Output, items)
	}
	return renderVectorItemsListTable(cmd, cfg.Quiet, items, returnMetadata, "")
}

func runBucketVectorsListPage(
	cmd *cobra.Command,
	cfg ClientConfig,
	client *ControlPlaneClient,
	basePath string,
	q url.Values,
	hasLimit bool, limit int,
	cursor string,
	returnMetadata bool,
) error {
	if hasLimit {
		q.Set("limit", strconv.Itoa(limit))
	}
	if c := strings.TrimSpace(cursor); c != "" {
		q.Set("cursor", c)
	}
	var page apiVectorItemsPage
	if _, err := client.DoJSON(cmd.Context(), http.MethodGet, basePath+"?"+q.Encode(), nil, &page); err != nil {
		return err
	}
	if page.Items == nil {
		page.Items = []apiVectorItem{}
	}
	if cfg.Output != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), cfg.Output, page)
	}
	return renderVectorItemsListTable(cmd, cfg.Quiet, page.Items, returnMetadata, page.NextCursor)
}

func newBucketVectorsDeleteCmd() *cobra.Command {
	var (
		indexFlag string
		keysFlag  []string
		filePath  string
		yes       bool
	)

	cmd := &cobra.Command{
		Use:     "delete <bucket> [key...]",
		Aliases: []string{"rm"},
		Short:   "Delete vector items by key from a bucket vector index",
		Long: "Delete one or more vector items by key from a bucket vector index.\n" +
			"Supply keys positionally, via repeatable --key, or via -f/--file (<path> or '-' for\n" +
			"stdin accepting newline-delimited keys or a JSON string array).\n" +
			"Prompts for confirmation on an interactive TTY unless -y/--yes is passed.",
		Example: "  snowy bucket vector delete docs --key doc-1#0 -y\n" +
			"  snowy bucket vector rm docs doc-1#0 doc-1#1 -y -o json\n" +
			"  snowy bucket vector delete docs -f keys.txt -y",
		Args:              cobra.MinimumNArgs(1),
		ValidArgsFunction: completeVectorKeys,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runBucketVectorsDelete(cmd, args[0], indexFlag, keysFlag, args[1:], cmd.Flags().Changed("file"), filePath, yes)
		},
	}

	cmd.Flags().StringVar(&indexFlag, "index", vectors.DefaultIndexName, "Vector index name")
	cmd.Flags().StringArrayVar(&keysFlag, "key", nil, "Vector key to delete (repeatable; may also be passed positionally)")
	cmd.Flags().StringVarP(&filePath, "file", "f", "", "Path to newline- or JSON-array-delimited keys file, or '-' for stdin")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	_ = cmd.RegisterFlagCompletionFunc("index", completeBucketVectorIndexFlag)
	_ = cmd.RegisterFlagCompletionFunc("key", completeVectorKeyFlag)
	_ = cmd.MarkFlagFilename("file", "json", "txt")
	return cmd
}

func runBucketVectorsDelete(
	cmd *cobra.Command,
	bucket, indexFlag string,
	keysFlag, posArgs []string,
	hasFile bool, filePath string,
	yes bool,
) error {
	indexName := strings.TrimSpace(indexFlag)
	if indexName == "" {
		return usageError("--index must not be empty")
	}

	var (
		keys []string
		err  error
	)
	if hasFile {
		if len(keysFlag) > 0 || len(posArgs) > 0 {
			return usageError("--file cannot be combined with --key or positional <key> arguments")
		}
		if strings.TrimSpace(filePath) == "-" && !yes {
			return usageError("confirmation required when reading keys from stdin; pass -y/--yes")
		}
		keys, err = readVectorDeleteKeysFile(cmd.InOrStdin(), filePath)
		if err != nil {
			return err
		}
	} else {
		keys = collectVectorKeys(keysFlag, posArgs)
	}
	if len(keys) == 0 {
		return usageError("at least one --key, positional <key>, or -f/--file is required")
	}

	cfg, client, err := authenticatedClient(cmd)
	if err != nil {
		return err
	}
	keyNoun := "vectors"
	if len(keys) == 1 {
		keyNoun = "vector"
	}
	prompt := fmt.Sprintf("Delete %d %s from %q/%q?", len(keys), keyNoun, bucket, indexName)
	if err := ConfirmDestructive(cmd, yes, prompt); err != nil {
		return err
	}

	path := bucketVectorIndexPath(bucket, indexName) + "/delete"
	var totalDeleted int
	for start := 0; start < len(keys); start += vectors.MaxBatchDelete {
		end := min(start+vectors.MaxBatchDelete, len(keys))
		var resp apiVectorDeleteResponse
		if _, err := client.DoJSON(cmd.Context(), http.MethodPost, path, map[string]any{"keys": keys[start:end]}, &resp); err != nil {
			return err
		}
		totalDeleted += resp.Deleted
	}

	if cfg.Output != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), cfg.Output, apiVectorDeleteSummary{
			Deleted: true,
			Bucket:  bucket,
			Index:   indexName,
			Count:   totalDeleted,
		})
	}
	if cfg.Quiet {
		return nil
	}
	noun := "vectors"
	if totalDeleted == 1 {
		noun = "vector"
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted %d %s from %s/%s.\n",
		totalDeleted, noun, sanitizeDisplayText(bucket), sanitizeDisplayText(indexName))
	return err
}

func readVectorDeleteKeysFile(in io.Reader, filePath string) ([]string, error) {
	raw, err := readBoundedCLIInput(in, filePath, maxCLIVectorDeleteFileBytes, "--file")
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, usageError("--file contains no keys")
	}
	if trimmed[0] == '[' {
		var parsed []string
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		if err := dec.Decode(&parsed); err != nil {
			return nil, usageErrorf("parse --file JSON key array: %v", err)
		}
		if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			return nil, usageError("unexpected trailing content in --file JSON key array")
		}
		return filterNonEmptyKeys(parsed)
	}

	var keys []string
	for line := range strings.SplitSeq(string(raw), "\n") {
		k := strings.TrimSuffix(line, "\r")
		if k != "" {
			keys = append(keys, k)
		}
	}
	return filterNonEmptyKeys(keys)
}

func filterNonEmptyKeys(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	for _, k := range in {
		if k != "" {
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return nil, usageError("--file contains no keys")
	}
	return out, nil
}

func newBucketVectorsQueryCmd() *cobra.Command {
	var (
		indexFlag      string
		vectorRaw      string
		vectorFile     string
		topK           int
		maxDistance    float64
		filterRaw      string
		returnVector   bool
		returnMetadata bool
		returnDistance bool
	)

	cmd := &cobra.Command{
		Use:   "query <bucket>",
		Short: "Run a top-K similarity query against a bucket vector index",
		Long: "Find the top-K nearest vectors in a bucket vector index using a query float32\n" +
			"embedding, optional AWS-aligned JSON metadata pre-filter, and optional inclusive\n" +
			"maximum distance cutoff.",
		Example: "  snowy bucket vector query docs --vector '[0.1, 0.2, 0.3]' --top-k 5\n" +
			"  snowy bucket vector query docs --vector-file query.json --max-distance 0.25 --filter '{\"category\":\"tax\"}' -o json\n" +
			"  snowy bucket vector query docs --vector @- --top-k 10 -q < query.json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runBucketVectorsQuery(cmd, args[0], indexFlag, vectorRaw, vectorFile, topK, maxDistance, filterRaw, returnVector, returnMetadata, returnDistance)
		},
	}

	cmd.Flags().StringVar(&indexFlag, "index", vectors.DefaultIndexName, "Vector index name")
	cmd.Flags().StringVar(&vectorRaw, "vector", "", "Query vector JSON float array (e.g. '[0.1, 0.2]') or '@<path>' / '@-'")
	cmd.Flags().StringVar(&vectorFile, "vector-file", "", "Path to file containing query vector JSON array, or '-' for stdin")
	cmd.Flags().IntVar(&topK, "top-k", vectors.DefaultTopK, "Maximum nearest neighbors to return (1..1000)")
	cmd.Flags().Float64Var(&maxDistance, "max-distance", 0, "Optional inclusive maximum distance cutoff (>= 0; <= 2 on cosine)")
	cmd.Flags().StringVar(&filterRaw, "filter", "", "Optional JSON metadata pre-filter object or '@<path>' / '@-'")
	cmd.Flags().BoolVar(&returnVector, "return-vector", false, "Include stored float32 vectors in results")
	cmd.Flags().BoolVar(&returnMetadata, "return-metadata", true, "Include item metadata in results")
	cmd.Flags().BoolVar(&returnDistance, "return-distance", true, "Include similarity distance in results")
	_ = cmd.RegisterFlagCompletionFunc("index", completeBucketVectorIndexFlag)
	_ = cmd.RegisterFlagCompletionFunc("vector", cobra.NoFileCompletions)
	_ = cmd.MarkFlagFilename("vector-file", "json")
	_ = cmd.RegisterFlagCompletionFunc("top-k", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("max-distance", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("filter", cobra.NoFileCompletions)
	return cmd
}

func runBucketVectorsQuery(
	cmd *cobra.Command,
	bucket, indexFlag, vectorRaw, vectorFile string,
	topK int, maxDistance float64, filterRaw string,
	returnVector, returnMetadata, returnDistance bool,
) error {
	indexName := strings.TrimSpace(indexFlag)
	if indexName == "" {
		return usageError("--index must not be empty")
	}

	payload, err := buildVectorQueryPayload(cmd, vectorRaw, vectorFile, topK, maxDistance, filterRaw, returnVector, returnMetadata, returnDistance)
	if err != nil {
		return err
	}

	cfg, client, err := authenticatedClient(cmd)
	if err != nil {
		return err
	}

	path := bucketVectorIndexPath(bucket, indexName) + "/query"
	var resp apiVectorQueryResponse
	if _, err := client.DoJSON(cmd.Context(), http.MethodPost, path, payload, &resp); err != nil {
		return err
	}
	if len(resp.Items) == 0 {
		return WriteEmptyList(cmd, cfg.Output, "matching vectors")
	}
	if cfg.Output != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), cfg.Output, resp.Items)
	}
	if cfg.Quiet {
		ids := make([]string, len(resp.Items))
		for i, hit := range resp.Items {
			ids[i] = hit.Key
		}
		return WriteQuietList(cmd.OutOrStdout(), ids)
	}
	return renderVectorQueryTable(cmd, resp.Items, returnVector, returnMetadata, returnDistance)
}

func buildVectorQueryPayload(
	cmd *cobra.Command,
	vectorRaw, vectorFile string,
	topK int, maxDistance float64, filterRaw string,
	returnVector, returnMetadata, returnDistance bool,
) (vectors.QueryInput, error) {
	fs := cmd.Flags()
	vectorUsesStdin := (fs.Changed("vector-file") && strings.TrimSpace(vectorFile) == "-") ||
		(fs.Changed("vector") && strings.TrimSpace(vectorRaw) == "@-")
	filterUsesStdin := fs.Changed("filter") && strings.TrimSpace(filterRaw) == "@-"
	if vectorUsesStdin && filterUsesStdin {
		return vectors.QueryInput{}, usageError("cannot read both --vector and --filter from stdin")
	}

	queryVec, err := resolveQueryVector(cmd.InOrStdin(), fs.Changed("vector"), vectorRaw, fs.Changed("vector-file"), vectorFile)
	if err != nil {
		return vectors.QueryInput{}, err
	}
	if topK < 1 || topK > vectors.MaxTopK {
		return vectors.QueryInput{}, usageErrorf("--top-k must be between 1 and %d", vectors.MaxTopK)
	}
	payload := vectors.QueryInput{
		Vector:         queryVec,
		TopK:           topK,
		ReturnDistance: &returnDistance,
		ReturnMetadata: &returnMetadata,
		ReturnVector:   returnVector,
	}
	if fs.Changed("max-distance") {
		if math.IsNaN(maxDistance) || math.IsInf(maxDistance, 0) || maxDistance < 0 {
			return vectors.QueryInput{}, usageError("--max-distance must be a finite number >= 0")
		}
		md := maxDistance
		payload.MaxDistance = &md
	}
	if fs.Changed("filter") {
		resolvedFilter, err := resolveInlineOrAtFile(cmd.InOrStdin(), filterRaw, maxCLIVectorQueryFileBytes, "--filter")
		if err != nil {
			return vectors.QueryInput{}, err
		}
		rawFilter, err := parseJSONObjectRaw("--filter", resolvedFilter)
		if err != nil {
			return vectors.QueryInput{}, err
		}
		payload.Filter = rawFilter
	}
	return payload, nil
}

func bucketVectorIndexesBasePath(bucket string) string {
	return "/snowy/api/v1/buckets/" + url.PathEscape(bucket) + "/vectors/indexes"
}

func bucketVectorIndexPath(bucket, indexName string) string {
	return bucketVectorIndexesBasePath(bucket) + "/" + url.PathEscape(indexName)
}

func resolveIndexNameArg(cmd *cobra.Command, args []string, indexFlag string) (string, error) {
	if len(args) == 2 {
		if cmd.Flags().Changed("index") {
			return "", usageError("specify index name either as a positional argument or via --index, not both")
		}
		name := strings.TrimSpace(args[1])
		if name == "" {
			return "", usageError("index name must not be empty")
		}
		return name, nil
	}
	name := strings.TrimSpace(indexFlag)
	if name == "" {
		return "", usageError("--index must not be empty")
	}
	return name, nil
}

func flattenCSVFlags(values []string) []string {
	var out []string
	for _, entry := range values {
		for part := range strings.SplitSeq(entry, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func collectVectorKeys(flagKeys, posArgs []string) []string {
	out := make([]string, 0, len(flagKeys)+len(posArgs))
	for _, k := range flagKeys {
		if k != "" {
			out = append(out, k)
		}
	}
	for _, k := range posArgs {
		if k != "" {
			out = append(out, k)
		}
	}
	return out
}

func buildInlineVectorInput(
	in io.Reader,
	key, vectorRaw string,
	hasMetadata bool, metadataRaw string,
	objectKey, versionID, contentHash string,
) (vectors.VectorInput, error) {
	if key == "" {
		return vectors.VectorInput{}, usageError("--key is required in inline mode")
	}
	if strings.TrimSpace(vectorRaw) == "" {
		return vectors.VectorInput{}, usageError("--vector is required in inline mode")
	}
	vec, err := parseFloat32Array("--vector", []byte(vectorRaw))
	if err != nil {
		return vectors.VectorInput{}, err
	}
	var meta json.RawMessage
	if hasMetadata {
		resolvedMeta, err := resolveInlineOrAtFile(in, metadataRaw, maxCLIVectorQueryFileBytes, "--metadata")
		if err != nil {
			return vectors.VectorInput{}, err
		}
		meta, err = parseJSONObjectRaw("--metadata", resolvedMeta)
		if err != nil {
			return vectors.VectorInput{}, err
		}
	}
	return vectors.VectorInput{
		Key:         key,
		Vector:      vec,
		Metadata:    meta,
		ObjectKey:   objectKey,
		VersionID:   versionID,
		ContentHash: contentHash,
	}, nil
}

func resolveQueryVector(in io.Reader, hasVec bool, vectorRaw string, hasFile bool, vectorFile string) ([]float32, error) {
	if hasVec && hasFile {
		return nil, usageError("--vector and --vector-file cannot be combined")
	}
	if !hasVec && !hasFile {
		return nil, usageError("either --vector or --vector-file is required")
	}
	if hasFile {
		raw, err := readBoundedCLIInput(in, vectorFile, maxCLIVectorQueryFileBytes, "--vector-file")
		if err != nil {
			return nil, err
		}
		return parseFloat32Array("--vector-file", raw)
	}
	trimmed := strings.TrimSpace(vectorRaw)
	if pathArg, isAtFile := strings.CutPrefix(trimmed, "@"); isAtFile {
		raw, err := readBoundedCLIInput(in, pathArg, maxCLIVectorQueryFileBytes, "--vector")
		if err != nil {
			return nil, err
		}
		return parseFloat32Array("--vector", raw)
	}
	return parseFloat32Array("--vector", []byte(trimmed))
}

func readBoundedCLIInput(in io.Reader, filePath string, maxBytes int64, flagName string) ([]byte, error) {
	p := strings.TrimSpace(filePath)
	if p == "" {
		return nil, usageErrorf("%s path must not be empty", flagName)
	}
	var (
		raw []byte
		err error
	)
	if p == "-" {
		raw, err = io.ReadAll(io.LimitReader(in, maxBytes+1))
	} else {
		f, openErr := os.Open(filepath.Clean(p)) //nolint:gosec // G304: user-supplied CLI input file path
		if openErr != nil {
			return nil, fmt.Errorf("read %s: %w", flagName, openErr)
		}
		raw, err = io.ReadAll(io.LimitReader(f, maxBytes+1))
		_ = f.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", flagName, err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, usageErrorf("%s exceeds %s size limit", flagName, FormatIECBytes(maxBytes))
	}
	return raw, nil
}

func parseFloat32Array(flagName string, raw []byte) ([]float32, error) {
	var vec []float32
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&vec); err != nil {
		return nil, usageErrorf("invalid %s JSON float array: %v", flagName, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, usageErrorf("unexpected trailing content in %s", flagName)
	}
	if len(vec) == 0 {
		return nil, usageErrorf("%s must contain at least one float value", flagName)
	}
	for i, v := range vec {
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			return nil, usageErrorf("%s[%d] must be a finite float", flagName, i)
		}
	}
	return vec, nil
}

func parseJSONObjectRaw(flagName, raw string) (json.RawMessage, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, usageErrorf("%s must be a JSON object", flagName)
	}
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	if err := dec.Decode(&obj); err != nil {
		return nil, usageErrorf("invalid %s JSON object: %v", flagName, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, usageErrorf("unexpected trailing content in %s", flagName)
	}
	if obj == nil {
		return nil, usageErrorf("%s must be a JSON object", flagName)
	}
	return json.RawMessage(trimmed), nil
}

func streamVectorPutFile(in io.Reader, filePath string, batchSize int, onBatch func([]vectors.VectorInput) error) error {
	p := strings.TrimSpace(filePath)
	if p == "" {
		return usageError("--file path must not be empty")
	}
	reader := in
	if p != "-" {
		f, err := os.Open(filepath.Clean(p)) //nolint:gosec // G304: user-supplied CLI vector input file path
		if err != nil {
			return fmt.Errorf("read vector file: %w", err)
		}
		defer func() { _ = f.Close() }()
		reader = f
	}

	br := bufio.NewReader(reader)
	first, err := peekFirstNonSpaceByte(br)
	if errors.Is(err, io.EOF) {
		return usageError("vector input contains no items")
	}
	if err != nil {
		return fmt.Errorf("read vector input: %w", err)
	}

	switch first {
	case '[':
		return streamVectorJSONArray(br, batchSize, onBatch)
	case '{':
		return streamVectorJSONObjects(br, batchSize, onBatch)
	default:
		return usageErrorf("invalid vector input: expected JSON object, JSON array, or JSONL (got %q)", first)
	}
}

func peekFirstNonSpaceByte(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if !unicode.IsSpace(rune(b)) {
			if unreadErr := br.UnreadByte(); unreadErr != nil {
				return 0, unreadErr
			}
			return b, nil
		}
	}
}

func streamVectorJSONArray(r io.Reader, batchSize int, onBatch func([]vectors.VectorInput) error) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()

	tok, err := dec.Token()
	if err != nil || tok != json.Delim('[') {
		return usageErrorf("parse vector JSON array: %v", err)
	}

	batch := make([]vectors.VectorInput, 0, batchSize)
	total := 0
	for dec.More() {
		var item vectors.VectorInput
		if err := dec.Decode(&item); err != nil {
			return usageErrorf("parse vector item %d: %v", total+1, err)
		}
		batch = append(batch, item)
		total++
		if len(batch) >= batchSize {
			if err := onBatch(batch); err != nil {
				return err
			}
			batch = make([]vectors.VectorInput, 0, batchSize)
		}
	}
	if _, err := dec.Token(); err != nil {
		return usageErrorf("parse vector JSON array end: %v", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return usageError("unexpected trailing content after vector JSON array")
	}
	if total == 0 {
		return usageError("vector input contains no items")
	}
	if len(batch) > 0 {
		return onBatch(batch)
	}
	return nil
}

func streamVectorJSONObjects(r io.Reader, batchSize int, onBatch func([]vectors.VectorInput) error) error {
	dec := json.NewDecoder(r)

	var firstRaw json.RawMessage
	if err := dec.Decode(&firstRaw); err != nil {
		return usageErrorf("parse vector JSON: %v", err)
	}
	if hasTopLevelItemsKey(firstRaw) {
		return streamVectorItemsWrapper(firstRaw, dec, batchSize, onBatch)
	}

	firstItem, err := decodeStrictVectorInput(firstRaw, 1)
	if err != nil {
		return err
	}
	return streamVectorJSONLRemaining(dec, firstItem, batchSize, onBatch)
}

func streamVectorItemsWrapper(firstRaw json.RawMessage, dec *json.Decoder, batchSize int, onBatch func([]vectors.VectorInput) error) error {
	var wrapper struct {
		Items []vectors.VectorInput `json:"items"`
	}
	wDec := json.NewDecoder(bytes.NewReader(firstRaw))
	wDec.DisallowUnknownFields()
	if err := wDec.Decode(&wrapper); err != nil {
		return usageErrorf("parse vector items JSON: %v", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return usageError("unexpected trailing content after vector items JSON")
	}
	if len(wrapper.Items) == 0 {
		return usageError("vector input contains no items")
	}
	for start := 0; start < len(wrapper.Items); start += batchSize {
		end := min(start+batchSize, len(wrapper.Items))
		if err := onBatch(wrapper.Items[start:end]); err != nil {
			return err
		}
	}
	return nil
}

func streamVectorJSONLRemaining(dec *json.Decoder, firstItem vectors.VectorInput, batchSize int, onBatch func([]vectors.VectorInput) error) error {
	batch := make([]vectors.VectorInput, 0, batchSize)
	batch = append(batch, firstItem)
	lineNum := 1
	if len(batch) >= batchSize {
		if err := onBatch(batch); err != nil {
			return err
		}
		batch = make([]vectors.VectorInput, 0, batchSize)
	}

	for {
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return usageErrorf("parse vector JSONL item %d: %v", lineNum+1, err)
		}
		lineNum++
		item, err := decodeStrictVectorInput(raw, lineNum)
		if err != nil {
			return err
		}
		batch = append(batch, item)
		if len(batch) >= batchSize {
			if err := onBatch(batch); err != nil {
				return err
			}
			batch = make([]vectors.VectorInput, 0, batchSize)
		}
	}
	if len(batch) > 0 {
		return onBatch(batch)
	}
	return nil
}

func hasTopLevelItemsKey(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return false
	}
	_, ok := fields["items"]
	return ok
}

func decodeStrictVectorInput(raw json.RawMessage, idx int) (vectors.VectorInput, error) {
	var item vectors.VectorInput
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&item); err != nil {
		return vectors.VectorInput{}, usageErrorf("parse vector item %d: %v", idx, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return vectors.VectorInput{}, usageErrorf("unexpected trailing content in vector item %d", idx)
	}
	return item, nil
}

func renderVectorIndexDetail(cmd *cobra.Command, format OutputFormat, quiet bool, idx apiVectorIndex) error {
	if idx.NonFilterableMetadataKeys == nil {
		idx.NonFilterableMetadataKeys = []string{}
	}
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, idx)
	}
	if quiet {
		return nil
	}
	nfKeys := "-"
	if len(idx.NonFilterableMetadataKeys) > 0 {
		nfKeys = sanitizeDisplayText(strings.Join(idx.NonFilterableMetadataKeys, ","))
	}
	pairs := [][2]string{
		{"BUCKET", sanitizeDisplayText(idx.BucketName)},
		{"NAME", sanitizeDisplayText(idx.Name)},
		{"DATA_TYPE", sanitizeDisplayText(idx.DataType)},
		{"DIMENSION", strconv.Itoa(idx.Dimension)},
		{"METRIC", sanitizeDisplayText(idx.DistanceMetric)},
		{"MODE", sanitizeDisplayText(idx.IndexMode)},
		{"NON_FILTERABLE_KEYS", nfKeys},
		{"VECTORS", strconv.FormatInt(idx.VectorCount, 10)},
		{"CREATED", FormatTimestamp(idx.CreatedAt)},
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), pairs)
}

func renderVectorIndexTable(cmd *cobra.Command, quiet bool, indexes []apiVectorIndex, nextCursor string) error {
	if len(indexes) == 0 {
		return WriteEmptyList(cmd, OutputTable, "vector indexes")
	}
	if quiet {
		names := make([]string, len(indexes))
		for i, idx := range indexes {
			names[i] = idx.Name
		}
		return WriteQuietList(cmd.OutOrStdout(), names)
	}
	rows := make([][]string, len(indexes))
	for i, idx := range indexes {
		rows[i] = []string{
			sanitizeDisplayText(idx.Name),
			sanitizeDisplayText(idx.DataType),
			strconv.Itoa(idx.Dimension),
			sanitizeDisplayText(idx.DistanceMetric),
			strconv.FormatInt(idx.VectorCount, 10),
			FormatTimestamp(idx.CreatedAt),
		}
	}
	if err := WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"NAME", "DATA_TYPE", "DIMENSION", "METRIC", "VECTORS", "CREATED"}, rows); err != nil {
		return err
	}
	if nextCursor != "" {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Next cursor: %s\n", sanitizeTableCell(nextCursor))
	}
	return nil
}

func renderVectorItemsListTable(cmd *cobra.Command, quiet bool, items []apiVectorItem, showMetadata bool, nextCursor string) error {
	if len(items) == 0 {
		return WriteEmptyList(cmd, OutputTable, "vectors")
	}
	if quiet {
		ids := make([]string, len(items))
		for i, item := range items {
			ids[i] = item.Key
		}
		return WriteQuietList(cmd.OutOrStdout(), ids)
	}
	if err := renderVectorItemsTable(cmd, items, false, showMetadata, true); err != nil {
		return err
	}
	if nextCursor != "" {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Next cursor: %s\n", sanitizeTableCell(nextCursor))
	}
	return nil
}

func renderVectorItemsTable(cmd *cobra.Command, items []apiVectorItem, showVector, showMetadata, showVersionID bool) error {
	showContentHash := hasVectorItemContentHash(items)
	headers := []string{"KEY", "OBJECT_KEY"}
	if showVersionID {
		headers = append(headers, "VERSION_ID")
	}
	if showContentHash {
		headers = append(headers, "CONTENT_HASH")
	}
	headers = append(headers, "UPDATED")
	if showMetadata {
		headers = append(headers, "METADATA")
	}
	if showVector {
		headers = append(headers, "VECTOR")
	}

	rows := make([][]string, len(items))
	for i, item := range items {
		row := []string{
			sanitizeDisplayText(item.Key),
			displayOptionalText(item.ObjectKey),
		}
		if showVersionID {
			row = append(row, displayOptionalText(item.VersionID))
		}
		if showContentHash {
			row = append(row, displayOptionalText(item.ContentHash))
		}
		row = append(row, FormatTimestamp(item.UpdatedAt))
		if showMetadata {
			row = append(row, formatMetadataSummary(item.Metadata))
		}
		if showVector {
			row = append(row, formatVectorSummary(item.Vector))
		}
		rows[i] = row
	}
	return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), headers, rows)
}

func hasVectorItemContentHash(items []apiVectorItem) bool {
	for _, item := range items {
		if item.ContentHash != "" {
			return true
		}
	}
	return false
}

func renderVectorQueryTable(cmd *cobra.Command, hits []apiVectorQueryHit, showVector, showMetadata, showDistance bool) error {
	showContentHash := hasVectorQueryContentHash(hits)
	headers := []string{"KEY"}
	if showDistance {
		headers = append(headers, "DISTANCE")
	}
	headers = append(headers, "OBJECT_KEY")
	if showContentHash {
		headers = append(headers, "CONTENT_HASH")
	}
	if showMetadata {
		headers = append(headers, "METADATA")
	}
	if showVector {
		headers = append(headers, "VECTOR")
	}

	rows := make([][]string, len(hits))
	for i, hit := range hits {
		row := []string{sanitizeDisplayText(hit.Key)}
		if showDistance {
			dist := "-"
			if hit.Distance != nil {
				dist = fmt.Sprintf("%.6f", *hit.Distance)
			}
			row = append(row, dist)
		}
		row = append(row, displayOptionalText(hit.ObjectKey))
		if showContentHash {
			row = append(row, displayOptionalText(hit.ContentHash))
		}
		if showMetadata {
			row = append(row, formatMetadataSummary(hit.Metadata))
		}
		if showVector {
			row = append(row, formatVectorSummary(hit.Vector))
		}
		rows[i] = row
	}
	return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), headers, rows)
}

func hasVectorQueryContentHash(hits []apiVectorQueryHit) bool {
	for _, hit := range hits {
		if hit.ContentHash != "" {
			return true
		}
	}
	return false
}

func displayOptionalText(s string) string {
	if s == "" {
		return "-"
	}
	return sanitizeDisplayText(s)
}

func formatMetadataSummary(meta *map[string]any) string {
	if meta == nil || len(*meta) == 0 {
		return "-"
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(*meta); err != nil {
		return "-"
	}
	text := sanitizeDisplayText(strings.TrimSpace(buf.String()))
	runes := []rune(text)
	if len(runes) > maxTableMetadataSummaryLen {
		return string(runes[:maxTableMetadataSummaryLen-3]) + "..."
	}
	return text
}

func formatVectorSummary(vec []float32) string {
	if len(vec) == 0 {
		return "-"
	}
	limit := min(len(vec), maxTableVectorPreviewDims)
	parts := make([]string, limit)
	for i := range limit {
		parts[i] = strconv.FormatFloat(float64(vec[i]), 'g', 5, 32)
	}
	if len(vec) > maxTableVectorPreviewDims {
		return fmt.Sprintf("[%s, ... (%dd)]", strings.Join(parts, ", "), len(vec))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}
