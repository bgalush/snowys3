package cli

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/spf13/cobra"
)

type bucketLockConfigResult struct {
	Bucket            string `json:"bucket" yaml:"bucket"`
	ObjectLockEnabled string `json:"object_lock_enabled" yaml:"object_lock_enabled"`
	DefaultMode       string `json:"default_mode,omitempty" yaml:"default_mode,omitempty"`
	DefaultDays       int32  `json:"default_days,omitempty" yaml:"default_days,omitempty"`
	DefaultYears      int32  `json:"default_years,omitempty" yaml:"default_years,omitempty"`
}

func newBucketLockCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "lock",
		Short: "Manage S3 Object Lock (WORM) configuration on a bucket",
	}
	cmd.AddCommand(
		newBucketLockGetCmd(),
		newBucketLockEnableCmd(),
		newBucketLockSetDefaultCmd(),
	)
	return cmd
}

func newBucketLockGetCmd() *cobra.Command {
	var sFlags s3FlagValues

	cmd := &cobra.Command{
		Use:   "get <bucket>",
		Short: "Display the S3 Object Lock configuration for a bucket",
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

			resp, err := client.GetObjectLockConfiguration(cmd.Context(), &s3.GetObjectLockConfigurationInput{
				Bucket: aws.String(args[0]),
			})
			if err != nil {
				return formatS3ErrorValue(err)
			}

			res := bucketLockConfigResult{Bucket: args[0]}
			if resp.ObjectLockConfiguration != nil {
				res.ObjectLockEnabled = string(resp.ObjectLockConfiguration.ObjectLockEnabled)
				if resp.ObjectLockConfiguration.Rule != nil && resp.ObjectLockConfiguration.Rule.DefaultRetention != nil {
					dr := resp.ObjectLockConfiguration.Rule.DefaultRetention
					res.DefaultMode = string(dr.Mode)
					res.DefaultDays = aws.ToInt32(dr.Days)
					res.DefaultYears = aws.ToInt32(dr.Years)
				}
			}
			return renderBucketLockConfig(cmd, format, res)
		},
	}

	sFlags.bind(cmd.Flags())
	return cmd
}

func newBucketLockEnableCmd() *cobra.Command {
	var sFlags s3FlagValues

	cmd := &cobra.Command{
		Use:   "enable <bucket>",
		Short: "Enable S3 Object Lock on an existing versioned bucket",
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

			if _, err := client.PutObjectLockConfiguration(cmd.Context(), &s3.PutObjectLockConfigurationInput{
				Bucket: aws.String(args[0]),
				ObjectLockConfiguration: &types.ObjectLockConfiguration{
					ObjectLockEnabled: types.ObjectLockEnabledEnabled,
				},
				ChecksumAlgorithm: types.ChecksumAlgorithmCrc32,
			}); err != nil {
				return formatS3ErrorValue(err)
			}

			return renderBucketLockConfig(cmd, format, bucketLockConfigResult{
				Bucket:            args[0],
				ObjectLockEnabled: string(types.ObjectLockEnabledEnabled),
			})
		},
	}

	sFlags.bind(cmd.Flags())
	return cmd
}

func newBucketLockSetDefaultCmd() *cobra.Command {
	var sFlags s3FlagValues
	var modeRaw string
	var days, years int32

	cmd := &cobra.Command{
		Use:   "set-default <bucket> --mode GOVERNANCE|COMPLIANCE (--days N | --years N)",
		Short: "Configure bucket-level default Object Lock retention",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveBucketS3OutputFormat(cmd, &sFlags)
			if err != nil {
				return err
			}
			mode, err := parseObjectLockRetentionMode("--mode", modeRaw)
			if err != nil {
				return err
			}
			dr, err := buildDefaultRetention(mode, cmd.Flags().Changed("days"), days, cmd.Flags().Changed("years"), years)
			if err != nil {
				return err
			}

			_, client, cleanup, err := connectBucketS3(cmd, &sFlags)
			if err != nil {
				return err
			}
			defer cleanup()

			if _, err := client.PutObjectLockConfiguration(cmd.Context(), &s3.PutObjectLockConfigurationInput{
				Bucket: aws.String(args[0]),
				ObjectLockConfiguration: &types.ObjectLockConfiguration{
					ObjectLockEnabled: types.ObjectLockEnabledEnabled,
					Rule: &types.ObjectLockRule{
						DefaultRetention: dr,
					},
				},
				ChecksumAlgorithm: types.ChecksumAlgorithmCrc32,
			}); err != nil {
				return formatS3ErrorValue(err)
			}

			return renderBucketLockConfig(cmd, format, bucketLockConfigResult{
				Bucket:            args[0],
				ObjectLockEnabled: string(types.ObjectLockEnabledEnabled),
				DefaultMode:       string(dr.Mode),
				DefaultDays:       aws.ToInt32(dr.Days),
				DefaultYears:      aws.ToInt32(dr.Years),
			})
		},
	}

	sFlags.bind(cmd.Flags())
	cmd.Flags().StringVar(&modeRaw, "mode", "", "Default retention mode: GOVERNANCE or COMPLIANCE")
	cmd.Flags().Int32Var(&days, "days", 0, "Default retention period in days (mutually exclusive with --years)")
	cmd.Flags().Int32Var(&years, "years", 0, "Default retention period in years (mutually exclusive with --days)")
	_ = cmd.RegisterFlagCompletionFunc("mode", completeObjectLockModes)
	return cmd
}

func buildDefaultRetention(mode types.ObjectLockRetentionMode, hasDays bool, days int32, hasYears bool, years int32) (*types.DefaultRetention, error) {
	if hasDays && hasYears {
		return nil, errors.New("--days and --years are mutually exclusive")
	}
	if !hasDays && !hasYears {
		return nil, errors.New("exactly one of --days or --years is required")
	}
	dr := &types.DefaultRetention{Mode: mode}
	if hasDays {
		if days <= 0 {
			return nil, errors.New("--days must be greater than 0")
		}
		dr.Days = aws.Int32(days)
	} else {
		if years <= 0 {
			return nil, errors.New("--years must be greater than 0")
		}
		dr.Years = aws.Int32(years)
	}
	return dr, nil
}

func renderBucketLockConfig(cmd *cobra.Command, format OutputFormat, res bucketLockConfigResult) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	pairs := [][2]string{
		{"BUCKET", sanitizeDisplayText(res.Bucket)},
		{"OBJECT_LOCK", sanitizeDisplayText(res.ObjectLockEnabled)},
	}
	if res.DefaultMode != "" {
		pairs = append(pairs, [2]string{"DEFAULT_MODE", sanitizeDisplayText(res.DefaultMode)})
		if res.DefaultDays > 0 {
			pairs = append(pairs, [2]string{"DEFAULT_DAYS", strconv.FormatInt(int64(res.DefaultDays), 10)})
		}
		if res.DefaultYears > 0 {
			pairs = append(pairs, [2]string{"DEFAULT_YEARS", strconv.FormatInt(int64(res.DefaultYears), 10)})
		}
	} else {
		pairs = append(pairs, [2]string{"DEFAULT_RETENTION", "none"})
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), os.LookupEnv, pairs)
}

func parseObjectLockRetentionMode(flagName, raw string) (types.ObjectLockRetentionMode, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "GOVERNANCE":
		return types.ObjectLockRetentionModeGovernance, nil
	case "COMPLIANCE":
		return types.ObjectLockRetentionModeCompliance, nil
	default:
		return "", fmt.Errorf("invalid %s %q: expected GOVERNANCE or COMPLIANCE", flagName, raw)
	}
}

func parseObjectLockMode(flagName, raw string) (types.ObjectLockMode, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "GOVERNANCE":
		return types.ObjectLockModeGovernance, nil
	case "COMPLIANCE":
		return types.ObjectLockModeCompliance, nil
	default:
		return "", fmt.Errorf("invalid %s %q: expected GOVERNANCE or COMPLIANCE", flagName, raw)
	}
}

func parseObjectLockLegalHoldStatus(flagName, raw string) (types.ObjectLockLegalHoldStatus, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "ON":
		return types.ObjectLockLegalHoldStatusOn, nil
	case "OFF":
		return types.ObjectLockLegalHoldStatusOff, nil
	default:
		return "", fmt.Errorf("invalid %s %q: expected ON or OFF", flagName, raw)
	}
}

func parseObjectLockRetainUntil(flagName, raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, fmt.Errorf("%s is required (expected RFC3339 timestamp)", flagName)
	}
	ts, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid %s %q: expected RFC3339 timestamp (e.g. 2027-01-01T00:00:00Z)", flagName, raw)
	}
	return ts.UTC(), nil
}

func completeObjectLockModes(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	return []string{"GOVERNANCE", "COMPLIANCE"}, cobra.ShellCompDirectiveNoFileComp
}

func completeLegalHoldStatuses(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	return []string{"ON", "OFF"}, cobra.ShellCompDirectiveNoFileComp
}
