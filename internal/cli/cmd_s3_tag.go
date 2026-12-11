package cli

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/spf13/cobra"
)

type s3TagItem struct {
	Key   string `json:"key" yaml:"key"`
	Value string `json:"value" yaml:"value"`
}

type s3TagUnsetResult struct {
	Bucket    string      `json:"bucket" yaml:"bucket"`
	Key       string      `json:"key,omitempty" yaml:"key,omitempty"`
	VersionID string      `json:"version_id,omitempty" yaml:"version_id,omitempty"`
	Removed   []string    `json:"removed" yaml:"removed"`
	Tags      []s3TagItem `json:"tags" yaml:"tags"`
}

func newS3TagCmd(rt *s3Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tag",
		Short: "Get, set, or remove S3 bucket and object tags",
		Long:  "Inspect, replace, merge, unset, or delete S3 key=value tags on a bucket, object, or specific object version.",
		Example: "  snowy s3 tag set s3://docs/guide.pdf env=prod team=infra\n" +
			"  snowy s3 tag set s3://docs team=infra\n" +
			"  snowy s3 tag add s3://docs/guide.pdf tier=hot\n" +
			"  snowy s3 tag unset s3://docs/guide.pdf tier\n" +
			"  snowy s3 tag get s3://docs/guide.pdf\n" +
			"  snowy s3 tag rm s3://docs/guide.pdf -y",
	}
	cmd.AddCommand(
		newS3TagGetCmd(rt),
		newS3TagSetCmd(rt),
		newS3TagAddCmd(rt),
		newS3TagUnsetCmd(rt),
		newS3TagRmCmd(rt),
	)
	return cmd
}

func parseS3TagTarget(cmd *cobra.Command, rawURI, versionID string) (S3URI, string, error) {
	uri, err := ParseS3URI(rawURI)
	if err != nil {
		return S3URI{}, "", err
	}
	vid := strings.TrimSpace(versionID)
	if uri.Key == "" && (vid != "" || (cmd != nil && cmd.Flags().Changed("version-id"))) {
		return S3URI{}, "", usageError("--version-id cannot be used with a bucket-only s3://<bucket> URI")
	}
	return uri, vid, nil
}

func isS3APIErrorCode(err error, code string) bool {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return apiErr.ErrorCode() == code
	}
	return false
}

func fetchS3Tags(ctx context.Context, client *s3.Client, uri S3URI, vid string) ([]s3TagItem, error) {
	var rawSet []types.Tag
	if uri.Key == "" {
		resp, err := client.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{
			Bucket: aws.String(uri.Bucket),
		})
		if err != nil {
			if isS3APIErrorCode(err, "NoSuchTagSet") {
				return []s3TagItem{}, nil
			}
			return nil, formatS3ErrorValue(err)
		}
		rawSet = resp.TagSet
	} else {
		input := &s3.GetObjectTaggingInput{
			Bucket: aws.String(uri.Bucket),
			Key:    aws.String(uri.Key),
		}
		if vid != "" {
			input.VersionId = aws.String(vid)
		}
		resp, err := client.GetObjectTagging(ctx, input)
		if err != nil {
			if isS3APIErrorCode(err, "NoSuchTagSet") {
				return []s3TagItem{}, nil
			}
			return nil, formatS3ErrorValue(err)
		}
		rawSet = resp.TagSet
	}

	items := make([]s3TagItem, 0, len(rawSet))
	for _, t := range rawSet {
		items = append(items, s3TagItem{
			Key:   aws.ToString(t.Key),
			Value: aws.ToString(t.Value),
		})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Key < items[j].Key })
	return items, nil
}

func putS3Tags(ctx context.Context, client *s3.Client, uri S3URI, vid string, tags []s3TagItem) error {
	if len(tags) == 0 {
		return deleteS3Tags(ctx, client, uri, vid)
	}
	tagSet := make([]types.Tag, len(tags))
	for i, t := range tags {
		tagSet[i] = types.Tag{
			Key:   aws.String(t.Key),
			Value: aws.String(t.Value),
		}
	}
	if uri.Key == "" {
		_, err := client.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
			Bucket:  aws.String(uri.Bucket),
			Tagging: &types.Tagging{TagSet: tagSet},
		})
		return formatS3ErrorValue(err)
	}
	input := &s3.PutObjectTaggingInput{
		Bucket:  aws.String(uri.Bucket),
		Key:     aws.String(uri.Key),
		Tagging: &types.Tagging{TagSet: tagSet},
	}
	if vid != "" {
		input.VersionId = aws.String(vid)
	}
	_, err := client.PutObjectTagging(ctx, input)
	return formatS3ErrorValue(err)
}

func deleteS3Tags(ctx context.Context, client *s3.Client, uri S3URI, vid string) error {
	if uri.Key == "" {
		_, err := client.DeleteBucketTagging(ctx, &s3.DeleteBucketTaggingInput{
			Bucket: aws.String(uri.Bucket),
		})
		return formatS3ErrorValue(err)
	}
	input := &s3.DeleteObjectTaggingInput{
		Bucket: aws.String(uri.Bucket),
		Key:    aws.String(uri.Key),
	}
	if vid != "" {
		input.VersionId = aws.String(vid)
	}
	_, err := client.DeleteObjectTagging(ctx, input)
	return formatS3ErrorValue(err)
}

func renderS3TagSetMutation(cmd *cobra.Command, format OutputFormat, tags []s3TagItem) error {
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
}

func newS3TagGetCmd(rt *s3Runtime) *cobra.Command {
	var versionID string

	cmd := &cobra.Command{
		Use:   "get s3://<bucket>[/<key>]",
		Short: "Show tags on an S3 bucket or object",
		Long:  "Fetch and display the sorted tag set on an S3 bucket, object, or specific object version.",
		Example: "  snowy s3 tag get s3://docs/guide.pdf\n" +
			"  snowy s3 tag get s3://docs\n" +
			"  snowy s3 tag get s3://docs/guide.pdf --version-id <id> -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uri, vid, err := parseS3TagTarget(cmd, args[0], versionID)
			if err != nil {
				return err
			}
			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			items, err := fetchS3Tags(cmd.Context(), client, uri, vid)
			if err != nil {
				return err
			}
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
		Use:   "set s3://<bucket>[/<key>] <k1=v1> [k2=v2 ...]",
		Short: "Replace all tags on an S3 bucket or object",
		Long:  "Replace the entire tag set on an S3 bucket, object, or specific object version with the given key=value pairs.",
		Example: "  snowy s3 tag set s3://docs/guide.pdf env=prod tier=gold\n" +
			"  snowy s3 tag set s3://docs team=infra\n" +
			"  snowy s3 tag set s3://docs/guide.pdf env=staging --version-id <id> -o json",
		Args:              cobra.MinimumNArgs(2),
		ValidArgsFunction: rt.completeS3TagTargetAndKeys(true),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uri, vid, err := parseS3TagTarget(cmd, args[0], versionID)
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

			if err := putS3Tags(cmd.Context(), client, uri, vid, tags); err != nil {
				return err
			}
			return renderS3TagSetMutation(cmd, format, tags)
		},
	}

	cmd.Flags().StringVar(&versionID, "version-id", "", "Target a specific object version ID")
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	return cmd
}

func newS3TagAddCmd(rt *s3Runtime) *cobra.Command {
	var versionID string

	cmd := &cobra.Command{
		Use:   "add s3://<bucket>[/<key>] <k1=v1> [k2=v2 ...]",
		Short: "Add or update tags on an S3 bucket or object",
		Long:  "Merge key=value tags into the existing tag set on an S3 bucket, object, or specific object version without removing untouched tags.",
		Example: "  snowy s3 tag add s3://docs/guide.pdf tier=hot\n" +
			"  snowy s3 tag add s3://docs team=infra env=prod -o json",
		Args:              cobra.MinimumNArgs(2),
		ValidArgsFunction: rt.completeS3TagTargetAndKeys(true),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uri, vid, err := parseS3TagTarget(cmd, args[0], versionID)
			if err != nil {
				return err
			}
			incoming, err := parseTagPairs(args[1:])
			if err != nil {
				return err
			}
			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			existing, err := fetchS3Tags(cmd.Context(), client, uri, vid)
			if err != nil {
				return err
			}
			merged := mergeS3Tags(existing, incoming)
			if err := putS3Tags(cmd.Context(), client, uri, vid, merged); err != nil {
				return err
			}
			return renderS3TagSetMutation(cmd, format, merged)
		},
	}

	cmd.Flags().StringVar(&versionID, "version-id", "", "Target a specific object version ID")
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	return cmd
}

func newS3TagUnsetCmd(rt *s3Runtime) *cobra.Command {
	var versionID string

	cmd := &cobra.Command{
		Use:   "unset s3://<bucket>[/<key>] <key1> [key2 ...]",
		Short: "Remove specific tag keys from an S3 bucket or object",
		Long:  "Remove one or more tag keys from an S3 bucket, object, or specific object version while preserving all other tags.",
		Example: "  snowy s3 tag unset s3://docs/guide.pdf tier\n" +
			"  snowy s3 tag unset s3://docs team env -o json",
		Args:              cobra.MinimumNArgs(2),
		ValidArgsFunction: rt.completeS3TagTargetAndKeys(false),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uri, vid, err := parseS3TagTarget(cmd, args[0], versionID)
			if err != nil {
				return err
			}
			removeKeys, err := parseTagKeyNames(args[1:])
			if err != nil {
				return err
			}
			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			existing, err := fetchS3Tags(cmd.Context(), client, uri, vid)
			if err != nil {
				return err
			}
			remaining, removed := removeS3TagKeys(existing, removeKeys)
			if len(removed) > 0 {
				if err := putS3Tags(cmd.Context(), client, uri, vid, remaining); err != nil {
					return err
				}
			}
			return renderS3TagUnsetResult(cmd, format, uri, vid, removed, remaining)
		},
	}

	cmd.Flags().StringVar(&versionID, "version-id", "", "Target a specific object version ID")
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	return cmd
}

func renderS3TagUnsetResult(cmd *cobra.Command, format OutputFormat, uri S3URI, vid string, removed []string, remaining []s3TagItem) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, s3TagUnsetResult{
			Bucket:    uri.Bucket,
			Key:       uri.Key,
			VersionID: vid,
			Removed:   removed,
			Tags:      remaining,
		})
	}
	if isQuiet(cmd) {
		return nil
	}
	if len(removed) == 0 {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "No matching tags found on %s.\n", sanitizeDisplayText(uri.String()))
		return nil
	}
	cleaned := make([]string, len(removed))
	for i, k := range removed {
		cleaned[i] = sanitizeDisplayText(k)
	}
	if vid != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed tag(s) %s from %s (version %s).\n",
			strings.Join(cleaned, ", "), sanitizeDisplayText(uri.String()), sanitizeDisplayText(vid))
		return nil
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed tag(s) %s from %s.\n",
		strings.Join(cleaned, ", "), sanitizeDisplayText(uri.String()))
	return nil
}

func newS3TagRmCmd(rt *s3Runtime) *cobra.Command {
	var (
		versionID string
		yes       bool
	)

	cmd := &cobra.Command{
		Use:     "rm s3://<bucket>[/<key>]",
		Aliases: []string{"delete"},
		Short:   "Delete all tags from an S3 bucket or object",
		Long:    "Remove all tags from an S3 bucket, object, or specific object version (guarded by confirmation or -y/--yes).",
		Example: "  snowy s3 tag rm s3://docs/guide.pdf -y\n" +
			"  snowy s3 tag rm s3://docs -y\n" +
			"  snowy s3 tag delete s3://docs/guide.pdf --version-id <id> -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uri, vid, err := parseS3TagTarget(cmd, args[0], versionID)
			if err != nil {
				return err
			}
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

			if err := deleteS3Tags(cmd.Context(), client, uri, vid); err != nil {
				return err
			}

			if format != OutputTable {
				payload := map[string]any{
					"deleted": true,
					"bucket":  uri.Bucket,
				}
				if uri.Key != "" {
					payload["key"] = uri.Key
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

func parseTagKeyNames(raw []string) (map[string]struct{}, error) {
	keys := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		if entry == "" {
			return nil, usageError("tag key must not be empty")
		}
		keys[entry] = struct{}{}
	}
	return keys, nil
}

func mergeS3Tags(existing, incoming []s3TagItem) []s3TagItem {
	byKey := make(map[string]string, len(existing)+len(incoming))
	for _, t := range existing {
		byKey[t.Key] = t.Value
	}
	for _, t := range incoming {
		byKey[t.Key] = t.Value
	}
	merged := make([]s3TagItem, 0, len(byKey))
	for k, v := range byKey {
		merged = append(merged, s3TagItem{Key: k, Value: v})
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i].Key < merged[j].Key })
	return merged
}

func removeS3TagKeys(existing []s3TagItem, removeKeys map[string]struct{}) ([]s3TagItem, []string) {
	remaining := make([]s3TagItem, 0, len(existing))
	removed := make([]string, 0)
	for _, t := range existing {
		if _, drop := removeKeys[t.Key]; drop {
			removed = append(removed, t.Key)
			continue
		}
		remaining = append(remaining, t)
	}
	sort.Strings(removed)
	return remaining, removed
}

func collectUsedTagKeys(args []string, withEquals bool) map[string]struct{} {
	used := make(map[string]struct{}, len(args))
	for _, arg := range args {
		k := arg
		if withEquals {
			if cutK, _, hasEq := strings.Cut(arg, "="); hasEq {
				k = cutK
			}
		}
		if k != "" {
			used[k] = struct{}{}
		}
	}
	return used
}

func formatTagKeyCompletions(tags []s3TagItem, used map[string]struct{}, toComplete string, withEquals bool) ([]string, cobra.ShellCompDirective) {
	entries := make([]completionEntry, 0, len(tags))
	for _, tag := range tags {
		if tag.Key == "" || hasControlChars(tag.Key) {
			continue
		}
		if _, dup := used[tag.Key]; dup {
			continue
		}
		if !strings.HasPrefix(tag.Key, toComplete) {
			continue
		}
		val := tag.Key
		if withEquals {
			val += "="
		}
		entries = append(entries, completionEntry{value: val, desc: tag.Value})
	}
	matches, _ := filterSortedCompletions(entries, toComplete)
	if len(matches) == 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	if withEquals {
		return matches, cobra.ShellCompDirectiveNoSpace | cobra.ShellCompDirectiveNoFileComp
	}
	return matches, cobra.ShellCompDirectiveNoFileComp
}

func (rt *s3Runtime) completeS3TagTargetAndKeys(withEquals bool) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return rt.completeS3TagArg(cmd, args, toComplete, withEquals)
	}
}

func (rt *s3Runtime) completeS3TagArg(cmd *cobra.Command, args []string, toComplete string, withEquals bool) ([]string, cobra.ShellCompDirective) {
	if len(args) == 0 {
		return rt.completeS3Only(1)(cmd, args, toComplete)
	}
	if withEquals && strings.Contains(toComplete, "=") {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	uri, err := ParseS3URI(args[0])
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	if withEquals && uri.Key != "" {
		return rt.completeS3TagKeys(cmd, args, toComplete)
	}

	ctx, cancel, client, closeIdle, ok := rt.newCompletionS3Client(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	defer closeIdle()

	vid := ""
	if uri.Key != "" {
		vid = lookupCompletionFlagString(cmd, "version-id")
	}
	tags, err := fetchS3Tags(ctx, client, uri, vid)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	used := collectUsedTagKeys(args[1:], withEquals)
	return formatTagKeyCompletions(tags, used, toComplete, withEquals)
}

func encodeTaggingHeader(tags []s3TagItem) string {
	parts := make([]string, len(tags))
	for i, t := range tags {
		parts[i] = url.QueryEscape(t.Key) + "=" + url.QueryEscape(t.Value)
	}
	return strings.Join(parts, "&")
}
