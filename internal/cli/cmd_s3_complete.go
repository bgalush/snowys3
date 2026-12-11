package cli

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/spf13/cobra"
)

const s3CompletionMaxKeys = 100

// s3CompletionTimeout bounds dynamic S3 tab completion so the shell prompt never hangs.
var s3CompletionTimeout = time.Second

func wantsS3SchemeCompletion(toComplete string) bool {
	return toComplete == "s3" ||
		strings.HasPrefix(toComplete, "s3:") ||
		strings.HasPrefix(toComplete, "s3/")
}

func (rt *s3Runtime) completeS3Only(maxArgs int) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) >= maxArgs {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		if !IsS3URI(toComplete) {
			if toComplete == "" || strings.HasPrefix("s3://", toComplete) || wantsS3SchemeCompletion(toComplete) {
				return []string{"s3://"}, cobra.ShellCompDirectiveNoSpace | cobra.ShellCompDirectiveNoFileComp
			}
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return rt.completeS3URI(cmd, toComplete)
	}
}

func (rt *s3Runtime) completeS3OrLocal(maxArgs int) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) >= maxArgs {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		if len(args) == 1 && !IsS3URI(args[0]) {
			return rt.completeS3Only(maxArgs)(cmd, args, toComplete)
		}
		if IsS3URI(toComplete) {
			return rt.completeS3URI(cmd, toComplete)
		}
		if wantsS3SchemeCompletion(toComplete) {
			return []string{"s3://"}, cobra.ShellCompDirectiveNoSpace | cobra.ShellCompDirectiveNoFileComp
		}
		return nil, cobra.ShellCompDirectiveDefault
	}
}

func (rt *s3Runtime) newCompletionS3Client(cmd *cobra.Command) (context.Context, context.CancelFunc, *s3.Client, func(), bool) {
	baseCtx := cmd.Context()
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, s3CompletionTimeout)
	cfg, err := ResolveS3ClientConfig(cmd.Flags(), rt.flags, lookupEnv(cmd))
	if err != nil {
		cancel()
		return nil, nil, nil, nil, false
	}
	client, hc, err := newS3Client(ctx, cfg)
	if err != nil {
		cancel()
		return nil, nil, nil, nil, false
	}
	return ctx, cancel, client, hc.CloseIdleConnections, true
}

func (rt *s3Runtime) completeS3URI(cmd *cobra.Command, toComplete string) ([]string, cobra.ShellCompDirective) {
	ctx, cancel, client, closeIdle, ok := rt.newCompletionS3Client(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	defer closeIdle()

	rest := strings.TrimPrefix(toComplete, "s3://")
	if !strings.Contains(rest, "/") {
		return completeS3Buckets(ctx, client, rest)
	}

	bucket, prefix, _ := strings.Cut(rest, "/")
	if bucket == "" {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return completeS3Objects(ctx, client, bucket, prefix)
}

func completeS3Buckets(ctx context.Context, client *s3.Client, bucketPrefix string) ([]string, cobra.ShellCompDirective) {
	resp, err := client.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}

	matches := make([]string, 0, len(resp.Buckets))
	for _, b := range resp.Buckets {
		name := aws.ToString(b.Name)
		if name == "" || strings.ContainsAny(name, "\t\r\n") {
			continue
		}
		if strings.HasPrefix(name, bucketPrefix) {
			matches = append(matches, "s3://"+name+"/")
		}
	}
	sort.Strings(matches)
	if len(matches) == 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return matches, cobra.ShellCompDirectiveNoSpace | cobra.ShellCompDirectiveNoFileComp
}

func completeS3Objects(ctx context.Context, client *s3.Client, bucket, prefix string) ([]string, cobra.ShellCompDirective) {
	resp, err := client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket:    aws.String(bucket),
		Prefix:    aws.String(prefix),
		Delimiter: aws.String("/"),
		MaxKeys:   aws.Int32(s3CompletionMaxKeys),
	})
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}

	entries := make([]completionEntry, 0, len(resp.CommonPrefixes)+len(resp.Contents))
	seen := make(map[string]struct{}, len(resp.CommonPrefixes)+len(resp.Contents))
	hasSlash := false

	for _, cp := range resp.CommonPrefixes {
		p := aws.ToString(cp.Prefix)
		if p == "" || strings.ContainsAny(p, "\t\r\n") {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		hasSlash = true
		entries = append(entries, completionEntry{value: "s3://" + bucket + "/" + p})
	}
	for _, obj := range resp.Contents {
		k := aws.ToString(obj.Key)
		if k == "" || strings.ContainsAny(k, "\t\r\n") {
			continue
		}
		if k == prefix && strings.HasSuffix(k, "/") {
			continue
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		isFolderMarker := strings.HasSuffix(k, "/")
		if isFolderMarker {
			hasSlash = true
			entries = append(entries, completionEntry{value: "s3://" + bucket + "/" + k})
			continue
		}
		entries = append(entries, completionEntry{
			value: "s3://" + bucket + "/" + k,
			desc:  FormatIECBytes(aws.ToInt64(obj.Size)),
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].value < entries[j].value
	})
	matches := make([]string, 0, len(entries))
	for _, e := range entries {
		if formatted := formatCompletion(e.value, e.desc); formatted != "" {
			matches = append(matches, formatted)
		}
	}
	directive := cobra.ShellCompDirectiveNoFileComp
	if hasSlash {
		directive |= cobra.ShellCompDirectiveNoSpace
	}
	return matches, directive
}

func appendS3VersionCandidate(matches []string, seen map[string]struct{}, key, wantKey, vid, toComplete, desc string) []string {
	if key != wantKey || vid == "" || strings.ContainsAny(vid, "\t\r\n") || !strings.HasPrefix(vid, toComplete) {
		return matches
	}
	if _, dup := seen[vid]; dup {
		return matches
	}
	seen[vid] = struct{}{}
	if formatted := formatCompletion(vid, desc); formatted != "" {
		return append(matches, formatted)
	}
	return matches
}

func (rt *s3Runtime) completeS3VersionIDs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) == 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	uri, err := ParseS3ObjectURI(args[0])
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	ctx, cancel, client, closeIdle, ok := rt.newCompletionS3Client(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	defer closeIdle()

	resp, err := client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
		Bucket:  aws.String(uri.Bucket),
		Prefix:  aws.String(uri.Key),
		MaxKeys: aws.Int32(s3CompletionMaxKeys),
	})
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}

	matches := make([]string, 0, len(resp.Versions)+len(resp.DeleteMarkers))
	seen := make(map[string]struct{}, len(resp.Versions)+len(resp.DeleteMarkers))
	for _, v := range resp.Versions {
		desc := FormatIECBytes(aws.ToInt64(v.Size))
		if aws.ToBool(v.IsLatest) {
			desc = "latest, " + desc
		}
		matches = appendS3VersionCandidate(matches, seen, aws.ToString(v.Key), uri.Key, aws.ToString(v.VersionId), toComplete, desc)
	}
	for _, dm := range resp.DeleteMarkers {
		desc := "delete-marker"
		if aws.ToBool(dm.IsLatest) {
			desc = "latest, delete-marker"
		}
		matches = appendS3VersionCandidate(matches, seen, aws.ToString(dm.Key), uri.Key, aws.ToString(dm.VersionId), toComplete, desc)
	}
	return matches, cobra.ShellCompDirectiveNoFileComp
}

func (rt *s3Runtime) completeS3TagKeys(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) == 0 {
		return rt.completeS3Only(1)(cmd, args, toComplete)
	}
	if strings.Contains(toComplete, "=") {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	uri, err := ParseS3ObjectURI(args[0])
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	ctx, cancel, client, closeIdle, ok := rt.newCompletionS3Client(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	defer closeIdle()

	input := &s3.GetObjectTaggingInput{
		Bucket: aws.String(uri.Bucket),
		Key:    aws.String(uri.Key),
	}
	if vid := lookupCompletionFlagString(cmd, "version-id"); vid != "" {
		input.VersionId = aws.String(vid)
	}
	resp, err := client.GetObjectTagging(ctx, input)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}

	used := make(map[string]struct{}, len(args)-1)
	for _, arg := range args[1:] {
		if k, _, ok := strings.Cut(arg, "="); ok && k != "" {
			used[k] = struct{}{}
		}
	}

	entries := make([]completionEntry, 0, len(resp.TagSet))
	for _, tag := range resp.TagSet {
		k := aws.ToString(tag.Key)
		if k == "" || strings.ContainsAny(k, "\t\r\n") {
			continue
		}
		if _, dup := used[k]; dup {
			continue
		}
		if strings.HasPrefix(k, toComplete) {
			entries = append(entries, completionEntry{
				value: k + "=",
				desc:  aws.ToString(tag.Value),
			})
		}
	}
	matches, _ := filterSortedCompletions(entries, toComplete)
	if len(matches) == 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return matches, cobra.ShellCompDirectiveNoSpace | cobra.ShellCompDirectiveNoFileComp
}
