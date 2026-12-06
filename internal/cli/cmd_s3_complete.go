package cli

import (
	"context"
	"os"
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

func (rt *s3Runtime) completeS3Only(maxArgs int) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) >= maxArgs {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		if !strings.HasPrefix(toComplete, "s3://") {
			if strings.HasPrefix("s3://", toComplete) {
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
		if !strings.HasPrefix(toComplete, "s3://") {
			return nil, cobra.ShellCompDirectiveDefault
		}
		return rt.completeS3URI(cmd, toComplete)
	}
}

func (rt *s3Runtime) completeS3URI(cmd *cobra.Command, toComplete string) ([]string, cobra.ShellCompDirective) {
	baseCtx := cmd.Context()
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, s3CompletionTimeout)
	defer cancel()

	cfg, err := ResolveS3ClientConfig(cmd.Flags(), rt.flags, os.LookupEnv)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	client, hc, err := newS3Client(ctx, cfg)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer hc.CloseIdleConnections()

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
		if name != "" && strings.HasPrefix(name, bucketPrefix) {
			matches = append(matches, "s3://"+name+"/")
		}
	}
	sort.Strings(matches)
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

	matches := make([]string, 0, len(resp.CommonPrefixes)+len(resp.Contents))
	for _, cp := range resp.CommonPrefixes {
		if p := aws.ToString(cp.Prefix); p != "" {
			matches = append(matches, "s3://"+bucket+"/"+p)
		}
	}
	for _, obj := range resp.Contents {
		if k := aws.ToString(obj.Key); k != "" {
			matches = append(matches, "s3://"+bucket+"/"+k)
		}
	}
	sort.Strings(matches)
	return matches, cobra.ShellCompDirectiveNoSpace | cobra.ShellCompDirectiveNoFileComp
}
