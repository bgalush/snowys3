package cli

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/spf13/cobra"
)

type s3TagItem struct {
	Key   string `json:"key" yaml:"key"`
	Value string `json:"value" yaml:"value"`
}

func newS3TagCmd(rt *s3Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tag",
		Short: "Get, set, or remove S3 object tags",
		Long:  "Inspect, replace, or delete S3 key=value tags on an object or specific object version.",
		Example: "  snowy s3 tag set s3://docs/guide.pdf env=prod team=infra\n" +
			"  snowy s3 tag get s3://docs/guide.pdf\n" +
			"  snowy s3 tag rm s3://docs/guide.pdf -y",
	}
	cmd.AddCommand(
		newS3TagGetCmd(rt),
		newS3TagSetCmd(rt),
		newS3TagRmCmd(rt),
	)
	return cmd
}

func newS3TagGetCmd(rt *s3Runtime) *cobra.Command {
	var versionID string

	cmd := &cobra.Command{
		Use:   "get s3://<bucket>/<key>",
		Short: "Show tags on an S3 object or object version",
		Long:  "Fetch and display the sorted tag set on an S3 object or object version.",
		Example: "  snowy s3 tag get s3://docs/guide.pdf\n" +
			"  snowy s3 tag get s3://docs/guide.pdf --version-id <id> -o json",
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
			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			input := &s3.GetObjectTaggingInput{
				Bucket: aws.String(uri.Bucket),
				Key:    aws.String(uri.Key),
			}
			if vid := strings.TrimSpace(versionID); vid != "" {
				input.VersionId = aws.String(vid)
			}

			resp, err := client.GetObjectTagging(cmd.Context(), input)
			if err != nil {
				return formatS3ErrorValue(err)
			}

			items := make([]s3TagItem, 0, len(resp.TagSet))
			for _, t := range resp.TagSet {
				items = append(items, s3TagItem{
					Key:   aws.ToString(t.Key),
					Value: aws.ToString(t.Value),
				})
			}
			sort.Slice(items, func(i, j int) bool { return items[i].Key < items[j].Key })

			if len(items) == 0 {
				return WriteEmptyList(cmd, format, "tags")
			}
			if format != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), format, items)
			}
			if isQuiet(cmd) {
				ids := make([]string, len(items))
				for i, item := range items {
					ids[i] = sanitizeDisplayText(item.Key) + "=" + sanitizeDisplayText(item.Value)
				}
				return WriteQuietList(cmd.OutOrStdout(), ids)
			}
			rows := make([][]string, len(items))
			for i, item := range items {
				rows[i] = []string{sanitizeDisplayText(item.Key), sanitizeDisplayText(item.Value)}
			}
			return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"KEY", "VALUE"}, rows)
		},
	}

	cmd.Flags().StringVar(&versionID, "version-id", "", "Target a specific object version ID")
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	return cmd
}

func newS3TagSetCmd(rt *s3Runtime) *cobra.Command {
	var versionID string

	cmd := &cobra.Command{
		Use:   "set s3://<bucket>/<key> <k1=v1> [k2=v2 ...]",
		Short: "Replace all tags on an S3 object or object version",
		Long:  "Replace the entire tag set on an S3 object or specific version with the given key=value pairs.",
		Example: "  snowy s3 tag set s3://docs/guide.pdf env=prod tier=gold\n" +
			"  snowy s3 tag set s3://docs/guide.pdf env=staging --version-id <id> -o json",
		Args:              cobra.MinimumNArgs(2),
		ValidArgsFunction: rt.completeS3TagKeys,
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uri, err := ParseS3ObjectURI(args[0])
			if err != nil {
				return err
			}
			tags, err := parseTagPairs(args[1:])
			if err != nil {
				return err
			}

			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			tagSet := make([]types.Tag, len(tags))
			for i, t := range tags {
				tagSet[i] = types.Tag{
					Key:   aws.String(t.Key),
					Value: aws.String(t.Value),
				}
			}

			input := &s3.PutObjectTaggingInput{
				Bucket:  aws.String(uri.Bucket),
				Key:     aws.String(uri.Key),
				Tagging: &types.Tagging{TagSet: tagSet},
			}
			if vid := strings.TrimSpace(versionID); vid != "" {
				input.VersionId = aws.String(vid)
			}

			if _, err := client.PutObjectTagging(cmd.Context(), input); err != nil {
				return formatS3ErrorValue(err)
			}

			if format != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), format, tags)
			}
			if isQuiet(cmd) {
				return nil
			}
			rows := make([][]string, len(tags))
			for i, item := range tags {
				rows[i] = []string{sanitizeDisplayText(item.Key), sanitizeDisplayText(item.Value)}
			}
			return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"KEY", "VALUE"}, rows)
		},
	}

	cmd.Flags().StringVar(&versionID, "version-id", "", "Target a specific object version ID")
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	return cmd
}

func newS3TagRmCmd(rt *s3Runtime) *cobra.Command {
	var (
		versionID string
		yes       bool
	)

	cmd := &cobra.Command{
		Use:     "rm s3://<bucket>/<key>",
		Aliases: []string{"delete"},
		Short:   "Delete all tags from an S3 object or object version",
		Long:    "Remove all tags from an S3 object or specific object version (guarded by confirmation or -y/--yes).",
		Example: "  snowy s3 tag rm s3://docs/guide.pdf -y\n" +
			"  snowy s3 tag delete s3://docs/guide.pdf --version-id <id> -y -o json",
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
			vid := strings.TrimSpace(versionID)
			prompt := fmt.Sprintf("Delete all tags on %s?", uri.String())
			if vid != "" {
				prompt = fmt.Sprintf("Delete all tags on %s (version %s)?", uri.String(), vid)
			}
			if err := ConfirmDestructive(cmd, yes, prompt); err != nil {
				return err
			}
			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			input := &s3.DeleteObjectTaggingInput{
				Bucket: aws.String(uri.Bucket),
				Key:    aws.String(uri.Key),
			}
			if vid != "" {
				input.VersionId = aws.String(vid)
			}

			if _, err := client.DeleteObjectTagging(cmd.Context(), input); err != nil {
				return formatS3ErrorValue(err)
			}

			if format != OutputTable {
				payload := map[string]any{
					"deleted": true,
					"bucket":  uri.Bucket,
					"key":     uri.Key,
				}
				if vid != "" {
					payload["version_id"] = vid
				}
				return WriteStructured(cmd.OutOrStdout(), format, payload)
			}
			if isQuiet(cmd) {
				return nil
			}
			if vid != "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Deleted tags on %s (version %s).\n", sanitizeDisplayText(uri.String()), sanitizeDisplayText(vid))
				return nil
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Deleted tags on %s.\n", sanitizeDisplayText(uri.String()))
			return nil
		},
	}

	cmd.Flags().StringVar(&versionID, "version-id", "", "Target a specific object version ID")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm tag deletion without interactive prompt")
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	return cmd
}

func parseTagPairs(raw []string) ([]s3TagItem, error) {
	seen := make(map[string]struct{}, len(raw))
	tags := make([]s3TagItem, 0, len(raw))
	for _, entry := range raw {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, usageErrorf("invalid tag %q: expected key=value", entry)
		}
		if k == "" {
			return nil, usageErrorf("invalid tag %q: key must not be empty", entry)
		}
		if _, dup := seen[k]; dup {
			return nil, usageErrorf("duplicate tag key %q", k)
		}
		seen[k] = struct{}{}
		tags = append(tags, s3TagItem{Key: k, Value: v})
	}
	sort.Slice(tags, func(i, j int) bool { return tags[i].Key < tags[j].Key })
	return tags, nil
}

func encodeTaggingHeader(tags []s3TagItem) string {
	parts := make([]string, len(tags))
	for i, t := range tags {
		parts[i] = url.QueryEscape(t.Key) + "=" + url.QueryEscape(t.Value)
	}
	return strings.Join(parts, "&")
}
