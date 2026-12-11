package cli

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

func newUserCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "user",
		Short: "Manage SnowyS3 human and service principals",
		Long:  "Create, inspect, update, and delete SnowyS3 human and service principals via the Control-Plane API.",
		Example: "  snowy user list\n" +
			"  snowy user create deploy-bot --kind service --role member\n" +
			"  snowy user update alice --role admin",
	}
	bindClientFlags(cmd, true)
	cmd.AddCommand(
		newUserListCmd(),
		newUserGetCmd(),
		newUserCreateCmd(),
		newUserUpdateCmd(),
		newUserDeleteCmd(),
	)
	return cmd
}

func newUserListCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List all principals",
		Long:    "List all human and service principals configured on the SnowyS3 server.",
		Example: "  snowy user list\n" +
			"  snowy user list -q\n" +
			"  snowy user list -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			users, err := listAllPages[apiUser](cmd.Context(), client, "/snowy/api/v1/users")
			if err != nil {
				return err
			}
			if len(users) == 0 {
				return WriteEmptyList(cmd, cfg.Output, "users")
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, users)
			}
			if cfg.Quiet {
				ids := make([]string, len(users))
				for i, u := range users {
					ids[i] = u.Username
				}
				return WriteQuietList(cmd.OutOrStdout(), ids)
			}
			rows := make([][]string, len(users))
			for i, u := range users {
				rows[i] = []string{
					u.Username,
					u.Kind,
					u.Role,
					userStatusString(u),
					FormatTimestamp(u.CreatedAt),
				}
			}
			return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"NAME", "KIND", "ROLE", "STATUS", "CREATED"}, rows)
		},
	}
}

func newUserGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <user>",
		Short: "Show details for a principal",
		Long:  "Fetch and display details for a single human or service principal.",
		Example: "  snowy user get alice\n" +
			"  snowy user get deploy-bot -o yaml",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeUsers),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			var user apiUser
			path := "/snowy/api/v1/users/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &user); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), user.Username)
				return err
			}
			return renderUserDetail(cmd, cfg.Output, user)
		},
	}
}

func newUserCreateCmd() *cobra.Command {
	var kind, role, password string

	cmd := &cobra.Command{
		Use:   "create <user>",
		Short: "Create a human or service principal",
		Long: "Create a new human or service principal (admin only).\n" +
			"Human principals require --password (>= 8 characters); service principals cannot have passwords.",
		Example: "  snowy user create alice --kind human --role member --password secretpass\n" +
			"  snowy user create ci-uploader --kind service --role member",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			payload := map[string]any{
				"username": args[0],
				"kind":     strings.TrimSpace(kind),
				"role":     strings.TrimSpace(role),
			}
			if password != "" {
				payload["password"] = password
			}
			var user apiUser
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, "/snowy/api/v1/users", payload, &user); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), user.Username)
				return err
			}
			return renderUserDetail(cmd, cfg.Output, user)
		},
	}

	cmd.Flags().StringVar(&kind, "kind", "human", "Principal kind: human or service")
	cmd.Flags().StringVar(&role, "role", "member", "Principal role: admin, member, or auditor")
	cmd.Flags().StringVar(&password, "password", "", "Password for human principals")
	_ = cmd.RegisterFlagCompletionFunc("kind", completeUserKinds)
	_ = cmd.RegisterFlagCompletionFunc("role", completeUserRoles)
	_ = cmd.RegisterFlagCompletionFunc("password", cobra.NoFileCompletions)
	return cmd
}

func newUserUpdateCmd() *cobra.Command {
	var role, password string
	var enabled, disabled bool

	cmd := &cobra.Command{
		Use:   "update <user>",
		Short: "Update a principal's role, password, or enabled status",
		Long:  "Update an existing principal's role, password, or active/disabled state.",
		Example: "  snowy user update alice --role admin\n" +
			"  snowy user update alice --disabled\n" +
			"  snowy user update alice --enabled",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeUsers),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("enabled") && cmd.Flags().Changed("disabled") {
				return usageError("--enabled and --disabled cannot be set together")
			}
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			payload := make(map[string]any)
			if cmd.Flags().Changed("role") {
				payload["role"] = strings.TrimSpace(role)
			}
			if cmd.Flags().Changed("password") {
				payload["password"] = password
			}
			if cmd.Flags().Changed("disabled") {
				payload["disabled"] = disabled
			} else if cmd.Flags().Changed("enabled") {
				payload["disabled"] = !enabled
			}
			if len(payload) == 0 {
				return usageError("at least one of --role, --password, --enabled, or --disabled must be specified")
			}

			var user apiUser
			path := "/snowy/api/v1/users/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodPatch, path, payload, &user); err != nil {
				return err
			}
			return renderUserDetail(cmd, cfg.Output, user)
		},
	}

	cmd.Flags().StringVar(&role, "role", "", "New role: admin, member, or auditor")
	cmd.Flags().StringVar(&password, "password", "", "New password for human principals")
	cmd.Flags().BoolVar(&enabled, "enabled", false, "Enable (true) or disable (false) the principal")
	cmd.Flags().BoolVar(&disabled, "disabled", false, "Disable (true) or re-enable (false) the principal")
	_ = cmd.RegisterFlagCompletionFunc("role", completeUserRoles)
	_ = cmd.RegisterFlagCompletionFunc("password", cobra.NoFileCompletions)
	cmd.MarkFlagsMutuallyExclusive("enabled", "disabled")
	return cmd
}

func newUserDeleteCmd() *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <user>",
		Aliases: []string{"rm"},
		Short:   "Delete a principal",
		Long:    "Permanently delete a principal and revoke its Control-Plane tokens and S3 access keys.",
		Example: "  snowy user delete alice -y\n" +
			"  snowy user rm deploy-bot -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeUsers),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Delete user %q?", args[0])); err != nil {
				return err
			}
			path := "/snowy/api/v1/users/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodDelete, path, nil, nil); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{"deleted": true, "username": args[0]})
			}
			if cfg.Quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted user %s.\n", args[0])
			return err
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func authenticatedClient(cmd *cobra.Command) (ClientConfig, *ControlPlaneClient, error) {
	cfg, err := resolveClientConfigFromCmd(cmd, false)
	if err != nil {
		return ClientConfig{}, nil, err
	}
	if err := requireAuthToken(cfg); err != nil {
		return ClientConfig{}, nil, err
	}
	client, err := NewControlPlaneClient(cfg)
	if err != nil {
		return ClientConfig{}, nil, err
	}
	return cfg, client, nil
}

func userStatusString(u apiUser) string {
	if u.DisabledAt != nil && *u.DisabledAt != "" {
		return "disabled"
	}
	return "active"
}

func userDetailRows(u apiUser) [][2]string {
	return [][2]string{
		{"NAME", u.Username},
		{"ID", strconv.FormatInt(u.ID, 10)},
		{"KIND", u.Kind},
		{"ROLE", u.Role},
		{"STATUS", userStatusString(u)},
		{"DISABLED_AT", FormatOptionalTimestamp(u.DisabledAt)},
		{"CREATED", FormatTimestamp(u.CreatedAt)},
		{"UPDATED", FormatTimestamp(u.UpdatedAt)},
	}
}

func renderUserDetail(cmd *cobra.Command, format OutputFormat, u apiUser) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, u)
	}
	if isQuiet(cmd) {
		return nil
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), userDetailRows(u))
}
