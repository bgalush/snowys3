package cli

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

func newUserCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "user",
		Short: "Manage SnowyS3 human and service principals",
	}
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
	var cFlags clientFlagValues

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List all principals",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			var users []apiUser
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, "/snowy/api/v1/users", nil, &users); err != nil {
				return err
			}
			if len(users) == 0 {
				return WriteEmptyList(cmd, cfg.Output, "users")
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, users)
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
			return WriteTable(cmd.OutOrStdout(), os.LookupEnv, []string{"NAME", "KIND", "ROLE", "STATUS", "CREATED"}, rows)
		},
	}

	cFlags.bind(cmd.Flags())
	return cmd
}

func newUserGetCmd() *cobra.Command {
	var cFlags clientFlagValues

	cmd := &cobra.Command{
		Use:   "get <user>",
		Short: "Get details for a principal",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			var user apiUser
			path := "/snowy/api/v1/users/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &user); err != nil {
				return err
			}
			return renderUserDetail(cmd, cfg.Output, user)
		},
	}

	cFlags.bind(cmd.Flags())
	return cmd
}

func newUserCreateCmd() *cobra.Command {
	var cFlags clientFlagValues
	var kind, role, password string

	cmd := &cobra.Command{
		Use:   "create <user>",
		Short: "Create a human or service principal",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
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
			return renderUserDetail(cmd, cfg.Output, user)
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().StringVar(&kind, "kind", "human", "Principal kind: human or service")
	cmd.Flags().StringVar(&role, "role", "member", "Principal role: admin, member, or auditor")
	cmd.Flags().StringVar(&password, "password", "", "Password for human principals")
	return cmd
}

func newUserUpdateCmd() *cobra.Command {
	var cFlags clientFlagValues
	var role, password string
	var disabled bool

	cmd := &cobra.Command{
		Use:   "update <user>",
		Short: "Update a principal's role, password, or disabled status",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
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
			}
			if len(payload) == 0 {
				return errors.New("at least one of --role, --password, or --disabled must be specified")
			}

			var user apiUser
			path := "/snowy/api/v1/users/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodPatch, path, payload, &user); err != nil {
				return err
			}
			return renderUserDetail(cmd, cfg.Output, user)
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().StringVar(&role, "role", "", "New role: admin, member, or auditor")
	cmd.Flags().StringVar(&password, "password", "", "New password for human principals")
	cmd.Flags().BoolVar(&disabled, "disabled", false, "Disable (true) or re-enable (false) the principal")
	return cmd
}

func newUserDeleteCmd() *cobra.Command {
	var cFlags clientFlagValues
	var yes bool

	cmd := &cobra.Command{
		Use:   "delete <user>",
		Short: "Delete a principal",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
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
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{"deleted": args[0]})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted user %s.\n", args[0])
			return err
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func authenticatedClient(cmd *cobra.Command, cFlags *clientFlagValues) (ClientConfig, *ControlPlaneClient, error) {
	cfg, err := ResolveClientConfig(cmd.Flags(), cFlags, os.LookupEnv, false)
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

func renderUserDetail(cmd *cobra.Command, format OutputFormat, u apiUser) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, u)
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), os.LookupEnv, [][2]string{
		{"NAME", u.Username},
		{"ID", strconv.FormatInt(u.ID, 10)},
		{"KIND", u.Kind},
		{"ROLE", u.Role},
		{"STATUS", userStatusString(u)},
		{"CREATED", FormatTimestamp(u.CreatedAt)},
		{"UPDATED", FormatTimestamp(u.UpdatedAt)},
	})
}
