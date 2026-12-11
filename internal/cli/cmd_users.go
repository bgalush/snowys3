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
	var pageFlags paginationFlags

	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List all principals",
		Long:    "List human and service principals configured on the SnowyS3 server.\nAuto-paginates all pages by default; pass --limit or --cursor to fetch a single page.",
		Example: "  snowy user list\n" +
			"  snowy user list -q\n" +
			"  snowy user list --limit 25 -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			page, singlePage, err := fetchControlPlaneList[apiUser](cmd, client, "/snowy/api/v1/users", &pageFlags)
			if err != nil {
				return err
			}
			return renderControlPlaneList(cmd, cfg, page, singlePage, "users",
				func(u apiUser) string { return u.Username },
				func(users []apiUser) error {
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
			)
		},
	}

	pageFlags.bind(cmd, "users")
	return cmd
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
			return renderUserDetail(cmd, cfg.Output, cfg.Quiet, user)
		},
	}
}

func newUserCreateCmd() *cobra.Command {
	var kind, role, password, passwordFile string
	var passwordStdin bool

	cmd := &cobra.Command{
		Use:   "create <user>",
		Short: "Create a human or service principal",
		Long: "Create a new human or service principal (admin only).\n" +
			"Human principals require a password (>= 8 characters) via --password,\n" +
			"--password-stdin, --password-file, or an interactive TTY prompt;\n" +
			"service principals cannot have passwords.",
		Example: "  snowy user create alice --kind human --role member --password-stdin\n" +
			"  snowy user create ci-uploader --kind service --role member",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedPassword, hasPassword, err := resolvePasswordInput(cmd, password, passwordStdin, passwordFile)
			if err != nil {
				return err
			}
			trimmedKind := strings.TrimSpace(kind)
			if !hasPassword && strings.EqualFold(trimmedKind, "human") {
				resolvedPassword, err = promptSecretFn(cmd, "Password")
				if err != nil {
					return usageError("--password is required for human principals in non-interactive mode (or use --password-stdin / --password-file)")
				}
				hasPassword = true
			}

			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			payload := map[string]any{
				"username": args[0],
				"kind":     trimmedKind,
				"role":     strings.TrimSpace(role),
			}
			if hasPassword && resolvedPassword != "" {
				payload["password"] = resolvedPassword
			}
			var user apiUser
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, "/snowy/api/v1/users", payload, &user); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), user.Username)
				return err
			}
			return renderUserDetail(cmd, cfg.Output, cfg.Quiet, user)
		},
	}

	cmd.Flags().StringVar(&kind, "kind", "human", "Principal kind: human or service")
	cmd.Flags().StringVar(&role, "role", "member", "Principal role: admin, member, or auditor")
	cmd.Flags().StringVar(&password, "password", "", "Password for human principals")
	cmd.Flags().BoolVar(&passwordStdin, "password-stdin", false, "Read password for human principals from stdin")
	cmd.Flags().StringVar(&passwordFile, "password-file", "", "Read password for human principals from a file")
	_ = cmd.RegisterFlagCompletionFunc("kind", completeUserKinds)
	_ = cmd.RegisterFlagCompletionFunc("role", completeUserRoles)
	_ = cmd.RegisterFlagCompletionFunc("password", cobra.NoFileCompletions)
	_ = cmd.MarkFlagFilename("password-file")
	cmd.MarkFlagsMutuallyExclusive("password", "password-stdin", "password-file")
	return cmd
}

func newUserUpdateCmd() *cobra.Command {
	var role, password, passwordFile string
	var passwordStdin, enabled, disabled bool

	cmd := &cobra.Command{
		Use:   "update <user>",
		Short: "Update a principal's role, password, or enabled status",
		Long:  "Update an existing principal's role, password (via --password, --password-stdin, or --password-file), or active/disabled state.",
		Example: "  snowy user update alice --role admin\n" +
			"  snowy user update alice --password-file ./new-pass.txt\n" +
			"  snowy user update alice --disabled",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeUsers),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("enabled") && cmd.Flags().Changed("disabled") {
				return usageError("--enabled and --disabled cannot be set together")
			}
			resolvedPassword, hasPassword, err := resolvePasswordInput(cmd, password, passwordStdin, passwordFile)
			if err != nil {
				return err
			}
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			payload := make(map[string]any)
			if cmd.Flags().Changed("role") {
				payload["role"] = strings.TrimSpace(role)
			}
			if hasPassword {
				payload["password"] = resolvedPassword
			}
			if cmd.Flags().Changed("disabled") {
				payload["disabled"] = disabled
			} else if cmd.Flags().Changed("enabled") {
				payload["disabled"] = !enabled
			}
			if len(payload) == 0 {
				return usageError("at least one of --role, --password, --password-stdin, --password-file, --enabled, or --disabled must be specified")
			}

			var user apiUser
			path := "/snowy/api/v1/users/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodPatch, path, payload, &user); err != nil {
				return err
			}
			return renderUserDetail(cmd, cfg.Output, cfg.Quiet, user)
		},
	}

	cmd.Flags().StringVar(&role, "role", "", "New role: admin, member, or auditor")
	cmd.Flags().StringVar(&password, "password", "", "New password for human principals")
	cmd.Flags().BoolVar(&passwordStdin, "password-stdin", false, "Read new password for human principals from stdin")
	cmd.Flags().StringVar(&passwordFile, "password-file", "", "Read new password for human principals from a file")
	cmd.Flags().BoolVar(&enabled, "enabled", false, "Enable (true) or disable (false) the principal")
	cmd.Flags().BoolVar(&disabled, "disabled", false, "Disable (true) or re-enable (false) the principal")
	_ = cmd.RegisterFlagCompletionFunc("role", completeUserRoles)
	_ = cmd.RegisterFlagCompletionFunc("password", cobra.NoFileCompletions)
	_ = cmd.MarkFlagFilename("password-file")
	cmd.MarkFlagsMutuallyExclusive("enabled", "disabled")
	cmd.MarkFlagsMutuallyExclusive("password", "password-stdin", "password-file")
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

func renderUserDetail(cmd *cobra.Command, format OutputFormat, quiet bool, u apiUser) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, u)
	}
	if quiet {
		return nil
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), userDetailRows(u))
}
