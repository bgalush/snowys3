package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/storage"
)

const maxCLINotificationFileBytes = 64 * 1024

type apiBucketNotifications struct {
	Bucket string                     `json:"bucket" yaml:"bucket"`
	Rules  []storage.NotificationRule `json:"rules" yaml:"rules"`
}

func newBucketNotificationCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "notification",
		Short: "Manage S3 bucket event notification rules",
		Long:  "Inspect, set, add, remove, or clear webhook event notification rules on a bucket via the Control Plane.",
		Example: "  snowy bucket notification set uploads --target indexer --event s3:ObjectCreated:*\n" +
			"  snowy bucket notification add uploads --id on-put --target indexer --event s3:ObjectCreated:Put\n" +
			"  snowy bucket notification get uploads\n" +
			"  snowy bucket notification remove uploads on-put -y\n" +
			"  snowy bucket notification delete uploads -y",
	}
	cmd.AddCommand(
		newBucketNotificationGetCmd(),
		newBucketNotificationSetCmd(),
		newBucketNotificationAddCmd(),
		newBucketNotificationRemoveCmd(),
		newBucketNotificationDeleteCmd(),
	)
	return cmd
}

func newBucketNotificationGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <bucket>",
		Short: "Show event notification rules configured on a bucket",
		Long:  "Show a bucket's configured webhook event notification rules via the Control Plane.",
		Example: "  snowy bucket notification get uploads\n" +
			"  snowy bucket notification get uploads -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			var res apiBucketNotifications
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/notifications"
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &res); err != nil {
				return err
			}
			return renderBucketNotificationsResult(cmd, cfg.Output, cfg.Quiet, res)
		},
	}
}

func newBucketNotificationSetCmd() *cobra.Command {
	var (
		ruleID     string
		targetName string
		events     []string
		prefix     string
		suffix     string
		configFile string
	)

	cmd := &cobra.Command{
		Use:   "set <bucket>",
		Short: "Replace event notification rules on a bucket",
		Long: "Replace a bucket's webhook event notification rules using inline flags or a JSON\n" +
			"configuration file (-f/--file, or '-' for stdin).",
		Example: "  snowy bucket notification set uploads --target indexer --event s3:ObjectCreated:* --prefix incoming/\n" +
			"  snowy bucket notification set uploads -f notifications.json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			fs := cmd.Flags()
			payload, err := buildNotificationSetPayload(
				cmd.InOrStdin(),
				fs.Changed("file"), configFile,
				fs.Changed("id"), ruleID,
				fs.Changed("target"), targetName,
				fs.Changed("event"), events,
				fs.Changed("prefix"), prefix,
				fs.Changed("suffix"), suffix,
			)
			if err != nil {
				return err
			}

			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}

			var res apiBucketNotifications
			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/notifications"
			if _, err := client.DoJSON(cmd.Context(), http.MethodPut, path, payload, &res); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				return nil
			}
			return renderBucketNotificationsResult(cmd, cfg.Output, cfg.Quiet, res)
		},
	}

	cmd.Flags().StringVar(&ruleID, "id", "", "Optional rule ID (auto-assigned if omitted)")
	cmd.Flags().StringVar(&targetName, "target", "", "Enabled admin-managed webhook target name")
	cmd.Flags().StringArrayVar(&events, "event", nil, "S3 event pattern (repeatable or comma-separated, e.g. s3:ObjectCreated:*)")
	cmd.Flags().StringVar(&prefix, "prefix", "", "Optional object key prefix filter")
	cmd.Flags().StringVar(&suffix, "suffix", "", "Optional object key suffix filter")
	cmd.Flags().StringVarP(&configFile, "file", "f", "", "Path to a JSON notification config file ({\"rules\":[...]}) or '-' for stdin")
	_ = cmd.RegisterFlagCompletionFunc("id", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("target", completeWebhooks)
	_ = cmd.RegisterFlagCompletionFunc("event", completeNotificationEvents)
	_ = cmd.RegisterFlagCompletionFunc("prefix", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("suffix", cobra.NoFileCompletions)
	_ = cmd.MarkFlagFilename("file", "json")
	return cmd
}

func buildNotificationSetPayload(
	in io.Reader,
	hasFile bool, filePath string,
	hasID bool, ruleID string,
	hasTarget bool, targetName string,
	hasEvents bool, rawEvents []string,
	hasPrefix bool, prefix string,
	hasSuffix bool, suffix string,
) (storage.NotificationConfig, error) {
	if hasFile {
		if hasID || hasTarget || hasEvents || hasPrefix || hasSuffix {
			return storage.NotificationConfig{}, usageError("--file cannot be combined with --id, --target, --event, --prefix, or --suffix")
		}
		var (
			raw []byte
			err error
		)
		if strings.TrimSpace(filePath) == "-" {
			raw, err = io.ReadAll(io.LimitReader(in, maxCLINotificationFileBytes+1))
		} else {
			clean := filepath.Clean(strings.TrimSpace(filePath))
			var f *os.File
			f, err = os.Open(clean) //nolint:gosec // G304: user-supplied CLI config file path
			if err == nil {
				raw, err = io.ReadAll(io.LimitReader(f, maxCLINotificationFileBytes+1))
				_ = f.Close()
			}
		}
		if err != nil {
			return storage.NotificationConfig{}, fmt.Errorf("read notification config file: %w", err)
		}
		if len(raw) > maxCLINotificationFileBytes {
			return storage.NotificationConfig{}, usageError("notification config file exceeds 64 KiB limit")
		}

		var cfg storage.NotificationConfig
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return storage.NotificationConfig{}, usageErrorf("parse notification config JSON: %v", err)
		}
		if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			return storage.NotificationConfig{}, usageError("unexpected trailing JSON content in notification config file")
		}
		norm, err := storage.NormalizeAndValidateNotificationConfig(cfg)
		if err != nil {
			return storage.NotificationConfig{}, usageError(err.Error())
		}
		return norm, nil
	}

	if !hasTarget || strings.TrimSpace(targetName) == "" {
		return storage.NotificationConfig{}, usageError("specify --target and --event, or --file")
	}
	rule, err := parseInlineNotificationRule(hasTarget, targetName, rawEvents, ruleID, prefix, suffix)
	if err != nil {
		return storage.NotificationConfig{}, err
	}
	norm, err := storage.NormalizeAndValidateNotificationConfig(storage.NotificationConfig{
		Rules: []storage.NotificationRule{rule},
	})
	if err != nil {
		return storage.NotificationConfig{}, usageError(err.Error())
	}
	return norm, nil
}

func parseInlineNotificationRule(hasTarget bool, targetName string, rawEvents []string, ruleID, prefix, suffix string) (storage.NotificationRule, error) {
	if !hasTarget || strings.TrimSpace(targetName) == "" {
		return storage.NotificationRule{}, usageError("specify --target and --event")
	}
	var parsedEvents []string
	for _, entry := range rawEvents {
		for part := range strings.SplitSeq(entry, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				parsedEvents = append(parsedEvents, trimmed)
			}
		}
	}
	if len(parsedEvents) == 0 {
		return storage.NotificationRule{}, usageError("at least one --event must be specified")
	}
	rule := storage.NotificationRule{
		ID:         strings.TrimSpace(ruleID),
		TargetName: strings.TrimSpace(targetName),
		Events:     parsedEvents,
		Prefix:     prefix,
		Suffix:     suffix,
	}
	// Validate standalone fields before merging so invalid patterns fail fast.
	if _, err := storage.NormalizeAndValidateNotificationConfig(storage.NotificationConfig{
		Rules: []storage.NotificationRule{rule},
	}); err != nil {
		return storage.NotificationRule{}, usageError(err.Error())
	}
	return rule, nil
}

func newBucketNotificationAddCmd() *cobra.Command {
	var (
		ruleID     string
		targetName string
		events     []string
		prefix     string
		suffix     string
	)

	cmd := &cobra.Command{
		Use:   "add <bucket>",
		Short: "Add or update an event notification rule on a bucket",
		Long: "Add a webhook event notification rule to a bucket without replacing existing rules.\n" +
			"If --id matches an existing rule ID, that rule is updated in place; otherwise the\n" +
			"new rule is appended (auto-assigning an ID when --id is omitted).",
		Example: "  snowy bucket notification add uploads --id on-put --target alerts --event s3:ObjectCreated:Put\n" +
			"  snowy bucket notification add uploads --target alerts --event s3:ObjectRemoved:* --prefix archive/ -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			rule, err := parseInlineNotificationRule(cmd.Flags().Changed("target"), targetName, events, ruleID, prefix, suffix)
			if err != nil {
				return err
			}
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}

			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/notifications"
			var current apiBucketNotifications
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &current); err != nil {
				return err
			}

			updated := mergeNotificationRule(current.Rules, rule)
			norm, err := storage.NormalizeAndValidateNotificationConfig(storage.NotificationConfig{Rules: updated})
			if err != nil {
				return usageError(err.Error())
			}

			var res apiBucketNotifications
			if _, err := client.DoJSON(cmd.Context(), http.MethodPut, path, norm, &res); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				return nil
			}
			return renderBucketNotificationsResult(cmd, cfg.Output, cfg.Quiet, res)
		},
	}

	cmd.Flags().StringVar(&ruleID, "id", "", "Optional rule ID (updates existing rule if matched, auto-assigned if omitted)")
	cmd.Flags().StringVar(&targetName, "target", "", "Enabled admin-managed webhook target name")
	cmd.Flags().StringArrayVar(&events, "event", nil, "S3 event pattern (repeatable or comma-separated, e.g. s3:ObjectCreated:*)")
	cmd.Flags().StringVar(&prefix, "prefix", "", "Optional object key prefix filter")
	cmd.Flags().StringVar(&suffix, "suffix", "", "Optional object key suffix filter")
	_ = cmd.RegisterFlagCompletionFunc("id", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("target", completeWebhooks)
	_ = cmd.RegisterFlagCompletionFunc("event", completeNotificationEvents)
	_ = cmd.RegisterFlagCompletionFunc("prefix", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("suffix", cobra.NoFileCompletions)
	return cmd
}

func mergeNotificationRule(existing []storage.NotificationRule, rule storage.NotificationRule) []storage.NotificationRule {
	out := make([]storage.NotificationRule, len(existing))
	copy(out, existing)
	if rule.ID != "" {
		for i, r := range out {
			if r.ID == rule.ID {
				out[i] = rule
				return out
			}
		}
	}
	return append(out, rule)
}

func newBucketNotificationRemoveCmd() *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:   "remove <bucket> <id>",
		Short: "Remove a single event notification rule by ID",
		Long: "Remove one webhook event notification rule from a bucket while preserving all\n" +
			"other configured rules. Fails with exit code 4 if no rule with <id> exists.",
		Example: "  snowy bucket notification remove uploads on-put -y\n" +
			"  snowy bucket notification remove uploads on-put -y -o json",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: completeBucketNotificationRemoveArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ruleID := strings.TrimSpace(args[1])
			if ruleID == "" {
				return usageError("rule ID must not be empty")
			}
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}

			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/notifications"
			var current apiBucketNotifications
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &current); err != nil {
				return err
			}

			remaining, found := removeNotificationRuleByID(current.Rules, ruleID)
			if !found {
				return notFoundErrorf("notification rule %q not found on bucket %q", ruleID, args[0])
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Remove event notification rule %q from bucket %q?", ruleID, args[0])); err != nil {
				return err
			}

			var res apiBucketNotifications
			if _, err := client.DoJSON(cmd.Context(), http.MethodPut, path, storage.NotificationConfig{Rules: remaining}, &res); err != nil {
				return err
			}
			if res.Rules == nil {
				res.Rules = []storage.NotificationRule{}
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{
					"bucket":  args[0],
					"id":      ruleID,
					"deleted": true,
					"rules":   res.Rules,
				})
			}
			if cfg.Quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Removed event notification rule %s from bucket %s.\n", sanitizeDisplayText(ruleID), sanitizeDisplayText(args[0]))
			return err
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm removal without interactive prompt")
	return cmd
}

func removeNotificationRuleByID(existing []storage.NotificationRule, id string) ([]storage.NotificationRule, bool) {
	remaining := make([]storage.NotificationRule, 0, len(existing))
	found := false
	for _, r := range existing {
		if r.ID == id {
			found = true
			continue
		}
		remaining = append(remaining, r)
	}
	return remaining, found
}

func completeBucketNotificationRemoveArgs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	switch len(args) {
	case 0:
		return completeBuckets(cmd, args, toComplete)
	case 1:
		ctx, cancel, client, ok := completionClient(cmd)
		if !ok {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		defer cancel()
		var current apiBucketNotifications
		path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/notifications"
		if _, err := client.DoJSON(ctx, http.MethodGet, path, nil, &current); err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		entries := make([]completionEntry, 0, len(current.Rules))
		for _, r := range current.Rules {
			entries = append(entries, completionEntry{
				value: r.ID,
				desc:  r.TargetName + ": " + strings.Join(r.Events, ","),
			})
		}
		return filterSortedCompletions(entries, toComplete)
	default:
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
}

func newBucketNotificationDeleteCmd() *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <bucket>",
		Aliases: []string{"rm"},
		Short:   "Clear all event notification rules from a bucket",
		Long:    "Remove all event notification rules configured on a bucket.",
		Example: "  snowy bucket notification delete uploads -y\n" +
			"  snowy bucket notification rm uploads -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBuckets),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Delete all event notification rules on bucket %q?", args[0])); err != nil {
				return err
			}

			path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/notifications"
			if _, err := client.DoJSON(cmd.Context(), http.MethodDelete, path, nil, nil); err != nil {
				return err
			}

			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{
					"bucket":  args[0],
					"deleted": true,
				})
			}
			if cfg.Quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted event notification configuration for bucket %s.\n", sanitizeDisplayText(args[0]))
			return err
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func renderBucketNotificationsResult(cmd *cobra.Command, format OutputFormat, quiet bool, res apiBucketNotifications) error {
	if res.Rules == nil {
		res.Rules = []storage.NotificationRule{}
	}
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	if len(res.Rules) == 0 {
		if quiet {
			return nil
		}
		return WriteEmptyList(cmd, OutputTable, "event notification rules")
	}
	if quiet {
		ids := make([]string, len(res.Rules))
		for i, r := range res.Rules {
			ids[i] = r.ID
		}
		return WriteQuietList(cmd.OutOrStdout(), ids)
	}
	rows := make([][]string, len(res.Rules))
	for i, r := range res.Rules {
		pref := "-"
		if r.Prefix != "" {
			pref = sanitizeDisplayText(r.Prefix)
		}
		suf := "-"
		if r.Suffix != "" {
			suf = sanitizeDisplayText(r.Suffix)
		}
		rows[i] = []string{
			sanitizeDisplayText(r.ID),
			sanitizeDisplayText(r.TargetName),
			sanitizeDisplayText(strings.Join(r.Events, ",")),
			pref,
			suf,
		}
	}
	return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"ID", "TARGET", "EVENTS", "PREFIX", "SUFFIX"}, rows)
}
