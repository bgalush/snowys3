package cli

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/storage"
)

type apiBucketLockDefaultRetention struct {
	Mode  storage.LockMode `json:"mode" yaml:"mode"`
	Days  int              `json:"days,omitempty" yaml:"days,omitempty"`
	Years int              `json:"years,omitempty" yaml:"years,omitempty"`
}

type apiBucketLock struct {
	Bucket           string                         `json:"bucket" yaml:"bucket"`
	Enabled          bool                           `json:"enabled" yaml:"enabled"`
	DefaultRetention *apiBucketLockDefaultRetention `json:"default_retention,omitempty" yaml:"default_retention,omitempty"`
}

func newBucketLockCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "lock",
		Short: "Manage S3 Object Lock (WORM) configuration on a bucket",
		Long:  "Inspect, enable, set default retention, or clear default retention for S3 Object Lock on a bucket via the Control Plane.",
		Example: "  snowy bucket lock get backups\n" +
			"  snowy bucket lock enable existing-versioned\n" +
			"  snowy bucket lock set-default backups --mode GOVERNANCE --days 30\n" +
			"  snowy bucket lock clear-default backups",
	}
	cmd.AddCommand(
		newBucketLockGetCmd(),
		newBucketLockEnableCmd(),
		newBucketLockSetDefaultCmd(),
		newBucketLockClearDefaultCmd(),
	)
	return cmd
}

func newBucketLockGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <bucket>",
		Short: "Display the S3 Object Lock configuration for a bucket",
		Long:  "Fetch a bucket's Object Lock status and optional default retention rule via the Control Plane.",
		Example: "  snowy bucket lock get backups\n" +
			"  snowy bucket lock get backups -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			var res apiBucketLock
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/lock"
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &res); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), strconv.FormatBool(res.Enabled))
				return err
			}
			return renderBucketLockConfig(cmd, cfg.Output, res)
		},
	}
}

func newBucketLockEnableCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "enable <bucket>",
		Short: "Enable S3 Object Lock on an existing versioned bucket",
		Long: "Enable S3 Object Lock (WORM) on an existing versioned cas or memory bucket via the Control Plane.\n" +
			"Preserves any existing default retention configuration if Object Lock is already enabled.",
		Example: "  snowy bucket lock enable existing-versioned\n" +
			"  snowy bucket lock enable existing-versioned -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/lock"
			var cur apiBucketLock
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &cur); err != nil {
				return err
			}
			if cur.Enabled {
				if cfg.Output == OutputTable && cfg.Quiet {
					return nil
				}
				return renderBucketLockConfig(cmd, cfg.Output, cur)
			}
			payload := map[string]any{"enabled": true}
			var res apiBucketLock
			if _, err := client.DoJSON(cmd.Context(), http.MethodPut, path, payload, &res); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				return nil
			}
			return renderBucketLockConfig(cmd, cfg.Output, res)
		},
	}
}

func newBucketLockSetDefaultCmd() *cobra.Command {
	var modeRaw string
	var days, years int
	var yes bool

	cmd := &cobra.Command{
		Use:   "set-default <bucket>",
		Short: "Configure bucket-level default Object Lock retention",
		Long: "Set a bucket's default Object Lock retention mode (GOVERNANCE or COMPLIANCE) and\n" +
			"retention duration (--days or --years) via the Control Plane. Irreversible COMPLIANCE\n" +
			"retention requires interactive confirmation or -y/--yes.",
		Example: "  snowy bucket lock set-default backups --mode GOVERNANCE --days 30\n" +
			"  snowy bucket lock set-default archive --mode COMPLIANCE --years 7 -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			mode, err := parseStorageLockMode("--mode", modeRaw)
			if err != nil {
				return err
			}
			dr, err := buildAPIDefaultRetention(mode, cmd.Flags().Changed("days"), days, cmd.Flags().Changed("years"), years)
			if err != nil {
				return err
			}

			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			if mode == storage.RetentionModeCompliance {
				prompt := fmt.Sprintf("Set irreversible COMPLIANCE default retention on bucket %q?", args[0])
				if err := ConfirmDestructive(cmd, yes, prompt); err != nil {
					return err
				}
			}
			payload := map[string]any{
				"enabled":           true,
				"default_retention": dr,
			}
			var res apiBucketLock
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/lock"
			if _, err := client.DoJSON(cmd.Context(), http.MethodPut, path, payload, &res); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				return nil
			}
			return renderBucketLockConfig(cmd, cfg.Output, res)
		},
	}

	cmd.Flags().StringVar(&modeRaw, "mode", "", "Default retention mode: GOVERNANCE or COMPLIANCE")
	cmd.Flags().IntVar(&days, "days", 0, "Default retention period in days (mutually exclusive with --years)")
	cmd.Flags().IntVar(&years, "years", 0, "Default retention period in years (mutually exclusive with --days)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm irreversible COMPLIANCE default retention without interactive prompt")
	_ = cmd.RegisterFlagCompletionFunc("mode", completeObjectLockModes)
	return cmd
}

func newBucketLockClearDefaultCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "clear-default <bucket>",
		Short: "Clear bucket-level default Object Lock retention",
		Long:  "Clear a bucket's default Object Lock retention rule while keeping Object Lock enabled via PUT /snowy/api/v1/buckets/{bucket}/lock.",
		Example: "  snowy bucket lock clear-default backups\n" +
			"  snowy bucket lock clear-default backups -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/lock"
			var cur apiBucketLock
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &cur); err != nil {
				return err
			}
			if !cur.Enabled {
				return usageErrorf("Object Lock is not enabled on bucket %q", args[0])
			}
			payload := map[string]any{"enabled": true}
			var res apiBucketLock
			if _, err := client.DoJSON(cmd.Context(), http.MethodPut, path, payload, &res); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				return nil
			}
			return renderBucketLockConfig(cmd, cfg.Output, res)
		},
	}
}

func buildAPIDefaultRetention(mode storage.LockMode, hasDays bool, days int, hasYears bool, years int) (*apiBucketLockDefaultRetention, error) {
	if hasDays && hasYears {
		return nil, usageError("--days and --years are mutually exclusive")
	}
	if !hasDays && !hasYears {
		return nil, usageError("exactly one of --days or --years is required")
	}
	dr := &apiBucketLockDefaultRetention{Mode: mode}
	if hasDays {
		if days <= 0 {
			return nil, usageError("--days must be greater than 0")
		}
		dr.Days = days
	} else {
		if years <= 0 {
			return nil, usageError("--years must be greater than 0")
		}
		dr.Years = years
	}
	return dr, nil
}

func renderBucketLockConfig(cmd *cobra.Command, format OutputFormat, res apiBucketLock) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	if isQuiet(cmd) {
		return nil
	}
	pairs := [][2]string{
		{"BUCKET", sanitizeDisplayText(res.Bucket)},
		{"OBJECT_LOCK", strconv.FormatBool(res.Enabled)},
	}
	if res.DefaultRetention != nil && res.DefaultRetention.Mode != "" {
		pairs = append(pairs, [2]string{"DEFAULT_MODE", sanitizeDisplayText(string(res.DefaultRetention.Mode))})
		if res.DefaultRetention.Days > 0 {
			pairs = append(pairs, [2]string{"DEFAULT_DAYS", strconv.Itoa(res.DefaultRetention.Days)})
		}
		if res.DefaultRetention.Years > 0 {
			pairs = append(pairs, [2]string{"DEFAULT_YEARS", strconv.Itoa(res.DefaultRetention.Years)})
		}
	} else {
		pairs = append(pairs, [2]string{"DEFAULT_RETENTION", "-"})
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), pairs)
}

func parseStorageLockMode(flagName, raw string) (storage.LockMode, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "GOVERNANCE":
		return storage.RetentionModeGovernance, nil
	case "COMPLIANCE":
		return storage.RetentionModeCompliance, nil
	default:
		return "", usageErrorf("invalid %s %q: expected GOVERNANCE or COMPLIANCE", flagName, raw)
	}
}

func parseObjectLockRetentionMode(flagName, raw string) (types.ObjectLockRetentionMode, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "GOVERNANCE":
		return types.ObjectLockRetentionModeGovernance, nil
	case "COMPLIANCE":
		return types.ObjectLockRetentionModeCompliance, nil
	default:
		return "", usageErrorf("invalid %s %q: expected GOVERNANCE or COMPLIANCE", flagName, raw)
	}
}

func parseObjectLockMode(flagName, raw string) (types.ObjectLockMode, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "GOVERNANCE":
		return types.ObjectLockModeGovernance, nil
	case "COMPLIANCE":
		return types.ObjectLockModeCompliance, nil
	default:
		return "", usageErrorf("invalid %s %q: expected GOVERNANCE or COMPLIANCE", flagName, raw)
	}
}

func parseObjectLockLegalHoldStatus(flagName, raw string) (types.ObjectLockLegalHoldStatus, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "ON":
		return types.ObjectLockLegalHoldStatusOn, nil
	case "OFF":
		return types.ObjectLockLegalHoldStatusOff, nil
	default:
		return "", usageErrorf("invalid %s %q: expected ON or OFF", flagName, raw)
	}
}

func parseObjectLockRetainUntil(flagName, raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, usageErrorf("%s is required (expected RFC3339 timestamp)", flagName)
	}
	ts, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, usageErrorf("invalid %s %q: expected RFC3339 timestamp (e.g. 2027-01-01T00:00:00Z)", flagName, raw)
	}
	return ts.UTC(), nil
}

func completeObjectLockModes(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	return []string{"GOVERNANCE", "COMPLIANCE"}, cobra.ShellCompDirectiveNoFileComp
}

func completeLegalHoldStatuses(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	return []string{"ON", "OFF"}, cobra.ShellCompDirectiveNoFileComp
}
