package cli

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/spf13/cobra"
)

type s3MultipartUploadItem struct {
	Key       string `json:"key" yaml:"key"`
	UploadID  string `json:"upload_id" yaml:"upload_id"`
	Initiated string `json:"initiated,omitempty" yaml:"initiated,omitempty"`
}

type s3MultipartPartItem struct {
	PartNumber   int32  `json:"part_number" yaml:"part_number"`
	Size         int64  `json:"size" yaml:"size"`
	ETag         string `json:"etag,omitempty" yaml:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty" yaml:"last_modified,omitempty"`
}

type s3MultipartAbortResult struct {
	Aborted  bool   `json:"aborted" yaml:"aborted"`
	Bucket   string `json:"bucket" yaml:"bucket"`
	Key      string `json:"key" yaml:"key"`
	UploadID string `json:"upload_id" yaml:"upload_id"`
}

type s3MultipartAbortAllResult struct {
	Aborted int                     `json:"aborted" yaml:"aborted"`
	Bucket  string                  `json:"bucket" yaml:"bucket"`
	Prefix  string                  `json:"prefix,omitempty" yaml:"prefix,omitempty"`
	Uploads []s3MultipartUploadItem `json:"uploads" yaml:"uploads"`
}

func newS3MultipartCmd(rt *s3Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "multipart",
		Short: "Inspect or abort in-progress S3 multipart uploads",
		Long:  "List in-progress multipart uploads, inspect uploaded parts, or abort abandoned uploads.",
		Example: "  snowy s3 multipart list s3://uploads/\n" +
			"  snowy s3 multipart parts s3://uploads/big.bin --upload-id <id>\n" +
			"  snowy s3 multipart abort s3://uploads/big.bin --upload-id <id>\n" +
			"  snowy s3 multipart abort s3://uploads/ --all -y",
	}
	cmd.AddCommand(
		newS3MultipartListCmd(rt),
		newS3MultipartPartsCmd(rt),
		newS3MultipartAbortCmd(rt),
	)
	return cmd
}

func newS3MultipartListCmd(rt *s3Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "list s3://<bucket>[/<prefix>]",
		Aliases: []string{"ls"},
		Short:   "List in-progress multipart uploads",
		Long:    "List active multipart uploads in an S3 bucket, optionally filtered by key prefix.",
		Example: "  snowy s3 multipart list s3://uploads/\n" +
			"  snowy s3 multipart ls s3://uploads/backups/ -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uri, err := ParseS3URI(args[0])
			if err != nil {
				return err
			}
			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			items, err := listAllMultipartUploads(cmd.Context(), client, uri.Bucket, uri.Key)
			if err != nil {
				return err
			}
			return renderS3MultipartUploads(cmd, format, items)
		},
	}
	return cmd
}

func newS3MultipartPartsCmd(rt *s3Runtime) *cobra.Command {
	var uploadID string

	cmd := &cobra.Command{
		Use:   "parts s3://<bucket>/<key>",
		Short: "List uploaded parts for a multipart upload",
		Long:  "List uploaded parts, sizes, ETags, and timestamps for an active multipart upload.",
		Example: "  snowy s3 multipart parts s3://uploads/big.bin --upload-id <id>\n" +
			"  snowy s3 multipart parts s3://uploads/big.bin --upload-id <id> -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uri, err := ParseS3ObjectURI(args[0])
			if err != nil {
				return err
			}
			uid := strings.TrimSpace(uploadID)
			if uid == "" {
				return usageError("--upload-id is required")
			}
			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			items, err := listAllMultipartParts(cmd.Context(), client, uri.Bucket, uri.Key, uid)
			if err != nil {
				return err
			}
			return renderS3MultipartParts(cmd, format, items)
		},
	}
	cmd.Flags().StringVar(&uploadID, "upload-id", "", "Multipart upload ID")
	_ = cmd.RegisterFlagCompletionFunc("upload-id", rt.completeS3MultipartUploadIDs)
	return cmd
}

func newS3MultipartAbortCmd(rt *s3Runtime) *cobra.Command {
	var (
		uploadID string
		all      bool
		yes      bool
	)

	cmd := &cobra.Command{
		Use:   "abort s3://<bucket>[/<key>]",
		Short: "Abort one or all in-progress multipart uploads",
		Long: "Abort a specific multipart upload by --upload-id, or abort all in-progress uploads\n" +
			"under a bucket or prefix with --all (guarded by confirmation or -y/--yes).",
		Example: "  snowy s3 multipart abort s3://uploads/big.bin --upload-id <id>\n" +
			"  snowy s3 multipart abort s3://uploads/ --all -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uid := strings.TrimSpace(uploadID)
			if all && uid != "" {
				return usageError("--all and --upload-id are mutually exclusive")
			}
			if !all && uid == "" {
				return usageError("either --upload-id or --all is required")
			}
			if all {
				return runS3MultipartAbortAll(cmd, rt, args[0], yes, format)
			}
			return runS3MultipartAbortSingle(cmd, rt, args[0], uid, format)
		},
	}
	cmd.Flags().StringVar(&uploadID, "upload-id", "", "Multipart upload ID to abort")
	cmd.Flags().BoolVar(&all, "all", false, "Abort all in-progress multipart uploads under bucket or prefix")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm aborting uploads without interactive prompt")
	_ = cmd.RegisterFlagCompletionFunc("upload-id", rt.completeS3MultipartUploadIDs)
	return cmd
}

func runS3MultipartAbortSingle(cmd *cobra.Command, rt *s3Runtime, rawURI, uploadID string, format OutputFormat) error {
	uri, err := ParseS3ObjectURI(rawURI)
	if err != nil {
		return err
	}
	_, client, cleanup, err := rt.connect(cmd)
	if err != nil {
		return err
	}
	defer cleanup()

	if _, err := client.AbortMultipartUpload(cmd.Context(), &s3.AbortMultipartUploadInput{
		Bucket:   aws.String(uri.Bucket),
		Key:      aws.String(uri.Key),
		UploadId: aws.String(uploadID),
	}); err != nil {
		return formatS3ErrorValue(err)
	}

	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, s3MultipartAbortResult{
			Aborted:  true,
			Bucket:   uri.Bucket,
			Key:      uri.Key,
			UploadID: uploadID,
		})
	}
	if isQuiet(cmd) {
		return nil
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Aborted multipart upload %s for %s.\n", sanitizeDisplayText(uploadID), sanitizeDisplayText(uri.String()))
	return err
}

func runS3MultipartAbortAll(cmd *cobra.Command, rt *s3Runtime, rawURI string, yes bool, format OutputFormat) error {
	uri, err := ParseS3URI(rawURI)
	if err != nil {
		return err
	}
	prompt := fmt.Sprintf("Abort all in-progress multipart uploads under %s?", uri.String())
	if err := ConfirmDestructive(cmd, yes, prompt); err != nil {
		return err
	}
	_, client, cleanup, err := rt.connect(cmd)
	if err != nil {
		return err
	}
	defer cleanup()

	aborted, err := abortAllMultipartUploads(cmd.Context(), client, uri.Bucket, uri.Key)
	if err != nil {
		return err
	}

	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, s3MultipartAbortAllResult{
			Aborted: len(aborted),
			Bucket:  uri.Bucket,
			Prefix:  uri.Key,
			Uploads: aborted,
		})
	}
	if isQuiet(cmd) {
		return nil
	}
	if len(aborted) == 0 {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "No multipart uploads found.")
		return nil
	}
	for _, u := range aborted {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Aborted multipart upload %s for s3://%s/%s.\n",
			sanitizeDisplayText(u.UploadID), sanitizeDisplayText(uri.Bucket), sanitizeDisplayText(u.Key))
	}
	return nil
}

func listAllMultipartUploads(ctx context.Context, client *s3.Client, bucket, prefix string) ([]s3MultipartUploadItem, error) {
	input := &s3.ListMultipartUploadsInput{
		Bucket: aws.String(bucket),
	}
	if prefix != "" {
		input.Prefix = aws.String(prefix)
	}

	items := make([]s3MultipartUploadItem, 0)
	paginator := s3.NewListMultipartUploadsPaginator(client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, formatS3ErrorValue(err)
		}
		for _, u := range page.Uploads {
			initiated := ""
			if u.Initiated != nil {
				initiated = u.Initiated.UTC().Format(time.RFC3339)
			}
			items = append(items, s3MultipartUploadItem{
				Key:       aws.ToString(u.Key),
				UploadID:  aws.ToString(u.UploadId),
				Initiated: initiated,
			})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Key != items[j].Key {
			return items[i].Key < items[j].Key
		}
		if items[i].Initiated != items[j].Initiated {
			return items[i].Initiated < items[j].Initiated
		}
		return items[i].UploadID < items[j].UploadID
	})
	return items, nil
}

func abortAllMultipartUploads(ctx context.Context, client *s3.Client, bucket, prefix string) ([]s3MultipartUploadItem, error) {
	uploads, err := listAllMultipartUploads(ctx, client, bucket, prefix)
	if err != nil {
		return nil, err
	}
	aborted := make([]s3MultipartUploadItem, 0, len(uploads))
	for _, u := range uploads {
		if _, err := client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket:   aws.String(bucket),
			Key:      aws.String(u.Key),
			UploadId: aws.String(u.UploadID),
		}); err != nil {
			return aborted, formatS3ErrorValue(err)
		}
		aborted = append(aborted, u)
	}
	return aborted, nil
}

func listAllMultipartParts(ctx context.Context, client *s3.Client, bucket, key, uploadID string) ([]s3MultipartPartItem, error) {
	input := &s3.ListPartsInput{
		Bucket:   aws.String(bucket),
		Key:      aws.String(key),
		UploadId: aws.String(uploadID),
	}

	items := make([]s3MultipartPartItem, 0)
	paginator := s3.NewListPartsPaginator(client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, formatS3ErrorValue(err)
		}
		for _, p := range page.Parts {
			lastMod := ""
			if p.LastModified != nil {
				lastMod = p.LastModified.UTC().Format(time.RFC3339)
			}
			items = append(items, s3MultipartPartItem{
				PartNumber:   aws.ToInt32(p.PartNumber),
				Size:         aws.ToInt64(p.Size),
				ETag:         strings.Trim(aws.ToString(p.ETag), "\""),
				LastModified: lastMod,
			})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].PartNumber < items[j].PartNumber
	})
	return items, nil
}

func renderS3MultipartUploads(cmd *cobra.Command, format OutputFormat, items []s3MultipartUploadItem) error {
	if len(items) == 0 {
		return WriteEmptyList(cmd, format, "multipart uploads")
	}
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, items)
	}
	if isQuiet(cmd) {
		ids := make([]string, len(items))
		for i, item := range items {
			ids[i] = sanitizeDisplayText(item.UploadID)
		}
		return WriteQuietList(cmd.OutOrStdout(), ids)
	}
	rows := make([][]string, len(items))
	for i, item := range items {
		rows[i] = []string{
			sanitizeDisplayText(item.Key),
			sanitizeDisplayText(item.UploadID),
			FormatTimestamp(item.Initiated),
		}
	}
	return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"KEY", "UPLOAD_ID", "INITIATED"}, rows)
}

func renderS3MultipartParts(cmd *cobra.Command, format OutputFormat, items []s3MultipartPartItem) error {
	if len(items) == 0 {
		return WriteEmptyList(cmd, format, "parts")
	}
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, items)
	}
	if isQuiet(cmd) {
		ids := make([]string, len(items))
		for i, item := range items {
			ids[i] = strconv.FormatInt(int64(item.PartNumber), 10)
		}
		return WriteQuietList(cmd.OutOrStdout(), ids)
	}
	rows := make([][]string, len(items))
	for i, item := range items {
		rows[i] = []string{
			strconv.FormatInt(int64(item.PartNumber), 10),
			FormatIECBytes(item.Size),
			displayOrDash(item.ETag),
			FormatTimestamp(item.LastModified),
		}
	}
	return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"PART_NUMBER", "SIZE", "ETAG", "MODIFIED"}, rows)
}

func (rt *s3Runtime) completeS3MultipartUploadIDs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) == 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	uri, err := ParseS3URI(args[0])
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	ctx, cancel, client, closeIdle, ok := rt.newCompletionS3Client(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	defer closeIdle()

	input := &s3.ListMultipartUploadsInput{
		Bucket:     aws.String(uri.Bucket),
		MaxUploads: aws.Int32(s3CompletionMaxKeys),
	}
	if uri.Key != "" {
		input.Prefix = aws.String(uri.Key)
	}
	resp, err := client.ListMultipartUploads(ctx, input)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}

	entries := make([]completionEntry, 0, len(resp.Uploads))
	for _, u := range resp.Uploads {
		k := aws.ToString(u.Key)
		if uri.Key != "" && k != uri.Key {
			continue
		}
		uid := aws.ToString(u.UploadId)
		if uid == "" || hasControlChars(uid) {
			continue
		}
		entries = append(entries, completionEntry{value: uid, desc: k})
	}
	return filterSortedCompletions(entries, toComplete)
}
