package cli

import (
	"fmt"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/spf13/cobra"
)

type bucketEncryptionResult struct {
	Bucket       string `json:"bucket" yaml:"bucket"`
	SSEAlgorithm string `json:"sse_algorithm" yaml:"sse_algorithm"`
}

func newBucketEncryptionCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "encryption",
		Short: "Manage default S3 server-side encryption (SSE-S3) on a bucket",
	}
	cmd.AddCommand(
		newBucketEncryptionGetCmd(),
		newBucketEncryptionEnableCmd(),
		newBucketEncryptionDeleteCmd(),
	)
	return cmd
}

func newBucketEncryptionGetCmd() *cobra.Command {
	var sFlags s3FlagValues

	cmd := &cobra.Command{
		Use:   "get <bucket>",
		Short: "Show default server-side encryption configuration for a bucket",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveBucketS3OutputFormat(cmd, &sFlags)
			if err != nil {
				return err
			}
			_, client, cleanup, err := connectBucketS3(cmd, &sFlags)
			if err != nil {
				return err
			}
			defer cleanup()

			resp, err := client.GetBucketEncryption(cmd.Context(), &s3.GetBucketEncryptionInput{
				Bucket: aws.String(args[0]),
			})
			if err != nil {
				return formatS3ErrorValue(err)
			}

			var alg string
			if resp.ServerSideEncryptionConfiguration != nil {
				for _, rule := range resp.ServerSideEncryptionConfiguration.Rules {
					if rule.ApplyServerSideEncryptionByDefault != nil && rule.ApplyServerSideEncryptionByDefault.SSEAlgorithm != "" {
						alg = string(rule.ApplyServerSideEncryptionByDefault.SSEAlgorithm)
						break
					}
				}
			}

			return renderBucketEncryptionResult(cmd, format, bucketEncryptionResult{
				Bucket:       args[0],
				SSEAlgorithm: alg,
			})
		},
	}

	sFlags.bind(cmd.Flags())
	return cmd
}

func newBucketEncryptionEnableCmd() *cobra.Command {
	var sFlags s3FlagValues

	cmd := &cobra.Command{
		Use:   "enable <bucket>",
		Short: "Enable default AES256 (SSE-S3) server-side encryption on a bucket",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveBucketS3OutputFormat(cmd, &sFlags)
			if err != nil {
				return err
			}
			_, client, cleanup, err := connectBucketS3(cmd, &sFlags)
			if err != nil {
				return err
			}
			defer cleanup()

			if _, err := client.PutBucketEncryption(cmd.Context(), &s3.PutBucketEncryptionInput{
				Bucket: aws.String(args[0]),
				ServerSideEncryptionConfiguration: &types.ServerSideEncryptionConfiguration{
					Rules: []types.ServerSideEncryptionRule{
						{
							ApplyServerSideEncryptionByDefault: &types.ServerSideEncryptionByDefault{
								SSEAlgorithm: types.ServerSideEncryptionAes256,
							},
						},
					},
				},
			}); err != nil {
				return formatS3ErrorValue(err)
			}

			return renderBucketEncryptionResult(cmd, format, bucketEncryptionResult{
				Bucket:       args[0],
				SSEAlgorithm: string(types.ServerSideEncryptionAes256),
			})
		},
	}

	sFlags.bind(cmd.Flags())
	return cmd
}

func newBucketEncryptionDeleteCmd() *cobra.Command {
	var sFlags s3FlagValues
	var yes bool

	cmd := &cobra.Command{
		Use:   "delete <bucket>",
		Short: "Disable and remove default server-side encryption configuration on a bucket",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveBucketS3OutputFormat(cmd, &sFlags)
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Delete default encryption configuration on bucket %q?", args[0])); err != nil {
				return err
			}

			_, client, cleanup, err := connectBucketS3(cmd, &sFlags)
			if err != nil {
				return err
			}
			defer cleanup()

			if _, err := client.DeleteBucketEncryption(cmd.Context(), &s3.DeleteBucketEncryptionInput{
				Bucket: aws.String(args[0]),
			}); err != nil {
				return formatS3ErrorValue(err)
			}

			if format != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), format, map[string]any{
					"bucket":  args[0],
					"deleted": true,
				})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted encryption configuration for bucket %s.\n", sanitizeDisplayText(args[0]))
			return err
		},
	}

	sFlags.bind(cmd.Flags())
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func renderBucketEncryptionResult(cmd *cobra.Command, format OutputFormat, res bucketEncryptionResult) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), os.LookupEnv, [][2]string{
		{"BUCKET", sanitizeDisplayText(res.Bucket)},
		{"SSE_ALGORITHM", sanitizeDisplayText(res.SSEAlgorithm)},
	})
}
