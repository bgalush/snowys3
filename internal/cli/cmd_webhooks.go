package cli

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

type apiWebhook struct {
	Name         string  `json:"name" yaml:"name"`
	ARN          string  `json:"arn" yaml:"arn"`
	URL          *string `json:"url,omitempty" yaml:"url,omitempty"`
	Enabled      bool    `json:"enabled" yaml:"enabled"`
	HasSecret    *bool   `json:"has_secret,omitempty" yaml:"has_secret,omitempty"`
	HasAuthToken *bool   `json:"has_auth_token,omitempty" yaml:"has_auth_token,omitempty"`
	CreatedAt    string  `json:"created_at" yaml:"created_at"`
	UpdatedAt    string  `json:"updated_at" yaml:"updated_at"`
}

type apiWebhookTestResult struct {
	Delivered  bool   `json:"delivered" yaml:"delivered"`
	StatusCode int    `json:"status_code" yaml:"status_code"`
	LatencyMS  int64  `json:"latency_ms" yaml:"latency_ms"`
	Error      string `json:"error" yaml:"error"`
}

type apiWebhookDelivery struct {
	DeliveryID     string `json:"delivery_id" yaml:"delivery_id"`
	WebhookName    string `json:"webhook_name" yaml:"webhook_name"`
	Bucket         string `json:"bucket" yaml:"bucket"`
	EventName      string `json:"event_name" yaml:"event_name"`
	ObjectKey      string `json:"object_key" yaml:"object_key"`
	Status         string `json:"status" yaml:"status"`
	Attempts       int    `json:"attempts" yaml:"attempts"`
	LastHTTPStatus int    `json:"last_http_status" yaml:"last_http_status"`
	LastError      string `json:"last_error" yaml:"last_error"`
	CreatedAt      string `json:"created_at" yaml:"created_at"`
	LastAttemptAt  string `json:"last_attempt_at" yaml:"last_attempt_at"`
}

func newWebhookCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "webhook",
		Short: "Manage admin-configured outbound webhook targets",
		Long:  "Register, test, inspect deliveries for, update, and delete outbound bucket-event webhook targets.",
		Example: "  snowy webhook create indexer --url https://hooks.internal/s3 --secret-file ./wh.secret\n" +
			"  snowy webhook test indexer\n" +
			"  snowy webhook deliveries indexer",
	}
	bindClientFlags(cmd, true)
	cmd.AddCommand(
		newWebhookListCmd(),
		newWebhookGetCmd(),
		newWebhookCreateCmd(),
		newWebhookUpdateCmd(),
		newWebhookDeleteCmd(),
		newWebhookTestCmd(),
		newWebhookDeliveriesCmd(),
	)
	return cmd
}

func newWebhookListCmd() *cobra.Command {
	var pageFlags paginationFlags

	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List configured webhook targets",
		Long: "List outbound webhook targets (admins see full details; non-admin principals see redacted catalog rows).\n" +
			"Auto-paginates all pages by default; pass --limit or --cursor to fetch a single page.",
		Example: "  snowy webhook list\n" +
			"  snowy webhook list --limit 25 -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			page, singlePage, err := fetchControlPlaneList[apiWebhook](cmd, client, "/snowy/api/v1/webhooks", &pageFlags)
			if err != nil {
				return err
			}
			return renderControlPlaneList(cmd, cfg, page, singlePage, "webhooks",
				func(w apiWebhook) string { return w.Name },
				func(targets []apiWebhook) error {
					return renderWebhookListTable(cmd, targets)
				},
			)
		},
	}

	pageFlags.bind(cmd, "webhooks")
	return cmd
}

func renderWebhookListTable(cmd *cobra.Command, targets []apiWebhook) error {
	if targets[0].URL != nil {
		rows := make([][]string, len(targets))
		for i, w := range targets {
			rows[i] = []string{
				w.Name,
				w.ARN,
				sanitizeDisplayText(derefString(w.URL)),
				strconv.FormatBool(w.Enabled),
				formatOptionalBool(w.HasSecret),
				formatOptionalBool(w.HasAuthToken),
				FormatTimestamp(w.CreatedAt),
			}
		}
		return WriteTable(
			cmd.OutOrStdout(),
			lookupEnv(cmd),
			[]string{"NAME", "ARN", "URL", "ENABLED", "HAS_SECRET", "HAS_AUTH_TOKEN", "CREATED"},
			rows,
		)
	}

	rows := make([][]string, len(targets))
	for i, w := range targets {
		rows[i] = []string{
			w.Name,
			w.ARN,
			strconv.FormatBool(w.Enabled),
			FormatTimestamp(w.CreatedAt),
		}
	}
	return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"NAME", "ARN", "ENABLED", "CREATED"}, rows)
}

func newWebhookGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <name>",
		Short: "Show details for a webhook target",
		Long:  "Fetch configuration and credential presence metadata for a named webhook target.",
		Example: "  snowy webhook get indexer\n" +
			"  snowy webhook get indexer -o yaml",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeWebhooks),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			var target apiWebhook
			path := "/snowy/api/v1/webhooks/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &target); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), target.Name)
				return err
			}
			return renderWebhookDetail(cmd, cfg.Output, cfg.Quiet, target)
		},
	}
}

func newWebhookCreateCmd() *cobra.Command {
	var targetURL, secret, secretFile, authToken, authTokenFile string
	var enabled, disabled bool

	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create an admin-managed webhook target",
		Long: "Register a named outbound webhook target (admin only) with optional Standard Webhooks\n" +
			"HMAC signing secret and Bearer authorization token loaded from flags or secret files.",
		Example: "  snowy webhook create indexer --url https://hooks.example/s3 --secret-file ./wh.secret\n" +
			"  snowy webhook create audit-sink --url https://hooks.example/s3 --auth-token-file ./tok --disabled",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}

			if strings.TrimSpace(targetURL) == "" {
				return usageError("--url is required")
			}
			if cmd.Flags().Changed("enabled") && cmd.Flags().Changed("disabled") {
				return usageError("--enabled and --disabled cannot be set together")
			}

			resolvedSecret, hasSecret, err := resolveWebhookCredentialFlag(cmd, "secret", "secret-file", secret, secretFile)
			if err != nil {
				return err
			}
			resolvedToken, hasToken, err := resolveWebhookCredentialFlag(cmd, "auth-token", "auth-token-file", authToken, authTokenFile)
			if err != nil {
				return err
			}

			payload := map[string]any{
				"name": args[0],
				"url":  targetURL,
			}
			if hasSecret {
				payload["secret"] = resolvedSecret
			}
			if hasToken {
				payload["auth_token"] = resolvedToken
			}
			if cmd.Flags().Changed("disabled") {
				payload["enabled"] = !disabled
			} else if cmd.Flags().Changed("enabled") {
				payload["enabled"] = enabled
			}

			var target apiWebhook
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, "/snowy/api/v1/webhooks", payload, &target); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), target.Name)
				return err
			}
			return renderWebhookDetail(cmd, cfg.Output, cfg.Quiet, target)
		},
	}

	cmd.Flags().StringVar(&targetURL, "url", "", "Destination HTTP(S) webhook URL (required)")
	cmd.Flags().StringVar(&secret, "secret", "", "Optional Standard Webhooks signing secret (raw or whsec_<base64>)")
	cmd.Flags().StringVar(&secretFile, "secret-file", "", "Read signing secret from a file (mutually exclusive with --secret)")
	cmd.Flags().StringVar(&authToken, "auth-token", "", "Optional Bearer authorization token")
	cmd.Flags().StringVar(&authTokenFile, "auth-token-file", "", "Read Bearer authorization token from a file (mutually exclusive with --auth-token)")
	cmd.Flags().BoolVar(&enabled, "enabled", true, "Enable the webhook target")
	cmd.Flags().BoolVar(&disabled, "disabled", false, "Create the webhook target in a disabled state")
	_ = cmd.RegisterFlagCompletionFunc("url", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("secret", cobra.NoFileCompletions)
	_ = cmd.MarkFlagFilename("secret-file")
	_ = cmd.RegisterFlagCompletionFunc("auth-token", cobra.NoFileCompletions)
	_ = cmd.MarkFlagFilename("auth-token-file")
	return cmd
}

func newWebhookUpdateCmd() *cobra.Command {
	var opts webhookUpdateFlags

	cmd := &cobra.Command{
		Use:   "update <name>",
		Short: "Update a webhook target's URL, state, or credentials",
		Long:  "Update an existing webhook target's URL, enabled state, or stored signing/Bearer credentials.",
		Example: "  snowy webhook update indexer --disabled\n" +
			"  snowy webhook update indexer --secret-file ./new-wh.secret --clear-auth-token",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeWebhooks),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			payload, err := buildWebhookUpdatePayload(cmd, opts)
			if err != nil {
				return err
			}
			var target apiWebhook
			path := "/snowy/api/v1/webhooks/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodPatch, path, payload, &target); err != nil {
				return err
			}
			return renderWebhookDetail(cmd, cfg.Output, cfg.Quiet, target)
		},
	}

	cmd.Flags().StringVar(&opts.targetURL, "url", "", "Updated destination HTTP(S) webhook URL")
	cmd.Flags().StringVar(&opts.secret, "secret", "", "Replacement Standard Webhooks signing secret")
	cmd.Flags().StringVar(&opts.secretFile, "secret-file", "", "Read replacement signing secret from a file")
	cmd.Flags().BoolVar(&opts.clearSecret, "clear-secret", false, "Remove any stored signing secret")
	cmd.Flags().StringVar(&opts.authToken, "auth-token", "", "Replacement Bearer authorization token")
	cmd.Flags().StringVar(&opts.authTokenFile, "auth-token-file", "", "Read replacement Bearer token from a file")
	cmd.Flags().BoolVar(&opts.clearAuthToken, "clear-auth-token", false, "Remove any stored Bearer authorization token")
	cmd.Flags().BoolVar(&opts.enabled, "enabled", false, "Enable (true) or disable (false) the webhook target")
	cmd.Flags().BoolVar(&opts.disabled, "disabled", false, "Disable (true) or enable (false) the webhook target")
	_ = cmd.RegisterFlagCompletionFunc("url", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("secret", cobra.NoFileCompletions)
	_ = cmd.MarkFlagFilename("secret-file")
	_ = cmd.RegisterFlagCompletionFunc("auth-token", cobra.NoFileCompletions)
	_ = cmd.MarkFlagFilename("auth-token-file")
	return cmd
}

type webhookUpdateFlags struct {
	targetURL      string
	secret         string
	secretFile     string
	authToken      string
	authTokenFile  string
	clearSecret    bool
	clearAuthToken bool
	enabled        bool
	disabled       bool
}

func buildWebhookUpdatePayload(cmd *cobra.Command, opts webhookUpdateFlags) (map[string]any, error) {
	fs := cmd.Flags()
	if fs.Changed("enabled") && fs.Changed("disabled") {
		return nil, usageError("--enabled and --disabled cannot be set together")
	}
	if (fs.Changed("secret") || fs.Changed("secret-file")) && opts.clearSecret {
		return nil, usageError("--clear-secret cannot be combined with --secret or --secret-file")
	}
	if (fs.Changed("auth-token") || fs.Changed("auth-token-file")) && opts.clearAuthToken {
		return nil, usageError("--clear-auth-token cannot be combined with --auth-token or --auth-token-file")
	}

	resolvedSecret, hasSecret, err := resolveWebhookCredentialFlag(cmd, "secret", "secret-file", opts.secret, opts.secretFile)
	if err != nil {
		return nil, err
	}
	resolvedToken, hasToken, err := resolveWebhookCredentialFlag(cmd, "auth-token", "auth-token-file", opts.authToken, opts.authTokenFile)
	if err != nil {
		return nil, err
	}

	payload := make(map[string]any)
	if fs.Changed("url") {
		payload["url"] = opts.targetURL
	}
	if fs.Changed("disabled") {
		payload["enabled"] = !opts.disabled
	} else if fs.Changed("enabled") {
		payload["enabled"] = opts.enabled
	}
	if hasSecret {
		payload["secret"] = resolvedSecret
	} else if opts.clearSecret {
		payload["clear_secret"] = true
	}
	if hasToken {
		payload["auth_token"] = resolvedToken
	} else if opts.clearAuthToken {
		payload["clear_auth_token"] = true
	}
	if len(payload) == 0 {
		return nil, usageError("at least one of --url, --enabled, --disabled, --secret, --secret-file, --clear-secret, --auth-token, --auth-token-file, or --clear-auth-token must be specified")
	}
	return payload, nil
}

func newWebhookDeleteCmd() *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <name>",
		Aliases: []string{"rm"},
		Short:   "Delete a webhook target",
		Long:    "Delete a webhook target (fails with exit code 5 if still referenced by bucket notification rules).",
		Example: "  snowy webhook delete indexer -y\n" +
			"  snowy webhook rm indexer -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeWebhooks),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Delete webhook %q?", args[0])); err != nil {
				return err
			}
			path := "/snowy/api/v1/webhooks/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodDelete, path, nil, nil); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{"deleted": true, "name": args[0]})
			}
			if cfg.Quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted webhook %s.\n", args[0])
			return err
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func newWebhookTestCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "test <name>",
		Short: "Send a live s3:TestEvent ping to a webhook target",
		Long:  "Send a synchronous s3:TestEvent HTTP POST to the target and report delivery status and latency.",
		Example: "  snowy webhook test indexer\n" +
			"  snowy webhook test indexer -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeWebhooks),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			var res apiWebhookTestResult
			path := "/snowy/api/v1/webhooks/" + url.PathEscape(args[0]) + "/test"
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, path, nil, &res); err != nil {
				return err
			}
			if !res.Delivered {
				failErr := fmt.Errorf("webhook test delivery failed (HTTP %d)", res.StatusCode)
				if res.Error != "" {
					failErr = fmt.Errorf("webhook test delivery failed: %s", sanitizeDisplayText(res.Error))
				}
				if cfg.Output != OutputTable {
					return withErrorDetails(failErr, res)
				}
				if !cfg.Quiet {
					if renderErr := renderWebhookTestTable(cmd, res); renderErr != nil {
						return renderErr
					}
				}
				return failErr
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, res)
			}
			if cfg.Quiet {
				return nil
			}
			return renderWebhookTestTable(cmd, res)
		},
	}
}

func newWebhookDeliveriesCmd() *cobra.Command {
	var pageFlags paginationFlags

	cmd := &cobra.Command{
		Use:   "deliveries <name>",
		Short: "List recent in-memory event deliveries for a webhook target",
		Long: "Display the recent in-memory delivery history (status, HTTP codes, attempts, and errors) for a webhook target.\n" +
			"Auto-paginates all pages by default; pass --limit or --cursor to fetch a single page.",
		Example: "  snowy webhook deliveries indexer\n" +
			"  snowy webhook deliveries indexer --limit 25 -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeWebhooks),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			path := "/snowy/api/v1/webhooks/" + url.PathEscape(args[0]) + "/deliveries"
			page, singlePage, err := fetchControlPlaneList[apiWebhookDelivery](cmd, client, path, &pageFlags)
			if err != nil {
				return err
			}
			return renderControlPlaneList(cmd, cfg, page, singlePage, "deliveries",
				func(d apiWebhookDelivery) string { return d.DeliveryID },
				func(items []apiWebhookDelivery) error {
					return renderWebhookDeliveriesTable(cmd, items)
				},
			)
		},
	}

	pageFlags.bind(cmd, "deliveries")
	return cmd
}

func renderWebhookDeliveriesTable(cmd *cobra.Command, items []apiWebhookDelivery) error {
	rows := make([][]string, len(items))
	for i, d := range items {
		httpStatus := "-"
		if d.LastHTTPStatus > 0 {
			httpStatus = strconv.Itoa(d.LastHTTPStatus)
		}
		errText := "-"
		if d.LastError != "" {
			errText = sanitizeDisplayText(d.LastError)
		}
		rows[i] = []string{
			sanitizeDisplayText(d.DeliveryID),
			sanitizeDisplayText(d.Bucket),
			sanitizeDisplayText(d.EventName),
			sanitizeDisplayText(d.ObjectKey),
			sanitizeDisplayText(d.Status),
			strconv.Itoa(d.Attempts),
			httpStatus,
			FormatTimestamp(d.CreatedAt),
			FormatTimestamp(d.LastAttemptAt),
			errText,
		}
	}
	return WriteTable(
		cmd.OutOrStdout(),
		lookupEnv(cmd),
		[]string{"DELIVERY_ID", "BUCKET", "EVENT", "KEY", "STATUS", "ATTEMPTS", "HTTP_STATUS", "CREATED", "LAST_ATTEMPT", "ERROR"},
		rows,
	)
}

func resolveWebhookCredentialFlag(cmd *cobra.Command, valFlag, fileFlag, valRaw, fileRaw string) (string, bool, error) {
	valChanged := cmd.Flags().Changed(valFlag)
	fileChanged := cmd.Flags().Changed(fileFlag)
	if valChanged && fileChanged {
		return "", false, usageErrorf("--%s and --%s cannot be set together", valFlag, fileFlag)
	}
	if fileChanged {
		v, err := readSecretKeyFile("--"+fileFlag, fileRaw)
		if err != nil {
			return "", false, err
		}
		return v, true, nil
	}
	if valChanged {
		return valRaw, true, nil
	}
	return "", false, nil
}

func renderWebhookTestTable(cmd *cobra.Command, res apiWebhookTestResult) error {
	rows := [][2]string{
		{"DELIVERED", strconv.FormatBool(res.Delivered)},
		{"STATUS_CODE", strconv.Itoa(res.StatusCode)},
		{"LATENCY_MS", strconv.FormatInt(res.LatencyMS, 10)},
	}
	if res.Error != "" {
		rows = append(rows, [2]string{"ERROR", sanitizeDisplayText(res.Error)})
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), rows)
}

func renderWebhookDetail(cmd *cobra.Command, format OutputFormat, quiet bool, w apiWebhook) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, w)
	}
	if quiet {
		return nil
	}
	rows := [][2]string{
		{"NAME", w.Name},
		{"ARN", w.ARN},
	}
	if w.URL != nil {
		rows = append(rows, [2]string{"URL", sanitizeDisplayText(*w.URL)})
	}
	rows = append(rows, [2]string{"ENABLED", strconv.FormatBool(w.Enabled)})
	if w.HasSecret != nil {
		rows = append(rows, [2]string{"HAS_SECRET", strconv.FormatBool(*w.HasSecret)})
	}
	if w.HasAuthToken != nil {
		rows = append(rows, [2]string{"HAS_AUTH_TOKEN", strconv.FormatBool(*w.HasAuthToken)})
	}
	rows = append(rows,
		[2]string{"CREATED", FormatTimestamp(w.CreatedAt)},
		[2]string{"UPDATED", FormatTimestamp(w.UpdatedAt)},
	)
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), rows)
}

func derefString(s *string) string {
	if s == nil {
		return "-"
	}
	return *s
}

func formatOptionalBool(b *bool) string {
	if b == nil {
		return "-"
	}
	return strconv.FormatBool(*b)
}
