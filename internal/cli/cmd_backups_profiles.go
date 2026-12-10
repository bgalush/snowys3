package cli

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/naming"
)

type apiBackupInfo struct {
	Name      string `json:"name" yaml:"name"`
	Size      int64  `json:"size" yaml:"size"`
	CreatedAt string `json:"created_at" yaml:"created_at"`
}

type profileListRow struct {
	Name            string `json:"name" yaml:"name"`
	Active          bool   `json:"active" yaml:"active"`
	Addr            string `json:"addr" yaml:"addr"`
	HasToken        bool   `json:"has_token" yaml:"has_token"`
	AccessKeyID     string `json:"access_key_id,omitempty" yaml:"access_key_id,omitempty"`
	HasSecretKey    bool   `json:"has_secret_access_key" yaml:"has_secret_access_key"`
	HasSessionToken bool   `json:"has_session_token" yaml:"has_session_token"`
	CACert          string `json:"ca_cert,omitempty" yaml:"ca_cert,omitempty"`
	Insecure        bool   `json:"insecure" yaml:"insecure"`
}

func newBackupCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Manage online SQLite metadata backups (admin only)",
	}
	cmd.AddCommand(
		newBackupListCmd(),
		newBackupCreateCmd(),
		newBackupDownloadCmd(),
		newBackupDeleteCmd(),
	)
	return cmd
}

func newBackupListCmd() *cobra.Command {
	var cFlags clientFlagValues

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List online SQLite backup snapshots",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			var backups []apiBackupInfo
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, "/snowy/api/v1/backups", nil, &backups); err != nil {
				return err
			}
			if len(backups) == 0 {
				return WriteEmptyList(cmd, cfg.Output, "backups")
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, backups)
			}
			rows := make([][]string, len(backups))
			for i, b := range backups {
				rows[i] = []string{
					b.Name,
					FormatIECBytes(b.Size),
					FormatTimestamp(b.CreatedAt),
				}
			}
			return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"NAME", "SIZE", "CREATED"}, rows)
		},
	}

	cFlags.bind(cmd.Flags())
	return cmd
}

func newBackupCreateCmd() *cobra.Command {
	var cFlags clientFlagValues

	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a new online SQLite backup snapshot",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			var backup apiBackupInfo
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, "/snowy/api/v1/backups", nil, &backup); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, backup)
			}
			return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
				{"NAME", backup.Name},
				{"SIZE", FormatIECBytes(backup.Size)},
				{"CREATED", FormatTimestamp(backup.CreatedAt)},
			})
		},
	}

	cFlags.bind(cmd.Flags())
	return cmd
}

func newBackupDownloadCmd() *cobra.Command {
	var cFlags clientFlagValues

	cmd := &cobra.Command{
		Use:   "download <backup> <dest-file>",
		Short: "Stream-download a SQLite backup snapshot to a local file",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			path := "/snowy/api/v1/backups/" + url.PathEscape(args[0])
			n, err := client.DownloadToFile(cmd.Context(), path, args[1])
			if err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{
					"name":  args[0],
					"dest":  args[1],
					"bytes": n,
				})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Downloaded %s (%s) to %s.\n", args[0], FormatIECBytes(n), args[1])
			return err
		},
	}

	cFlags.bind(cmd.Flags())
	return cmd
}

func newBackupDeleteCmd() *cobra.Command {
	var cFlags clientFlagValues
	var yes bool

	cmd := &cobra.Command{
		Use:   "delete <backup>",
		Short: "Delete an online SQLite backup snapshot",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Delete backup %q?", args[0])); err != nil {
				return err
			}
			path := "/snowy/api/v1/backups/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodDelete, path, nil, nil); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{"deleted": args[0]})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted backup %s.\n", args[0])
			return err
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func newProfileCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "profile",
		Short: "Manage local CLI connection profiles in profiles.yaml",
	}
	cmd.AddCommand(
		newProfileListCmd(),
		newProfileGetCmd(),
		newProfileUseCmd(),
		newProfileUpdateCmd(),
		newProfileDeleteCmd(),
	)
	return cmd
}

func resolveProfileOutput(cmd *cobra.Command, raw string) (OutputFormat, error) {
	chosen := pickClientString(cmd.Flags(), lookupEnv(cmd), "output", "SNOWY_OUTPUT", raw, string(OutputTable))
	return ParseOutputFormat(chosen)
}

func newProfileListCmd() *cobra.Command {
	var outputRaw string

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List configured CLI profiles",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			outFmt, err := resolveProfileOutput(cmd, outputRaw)
			if err != nil {
				return err
			}
			pf, err := LoadProfiles(lookupEnv(cmd))
			if err != nil {
				return err
			}
			if len(pf.Profiles) == 0 {
				return WriteEmptyList(cmd, outFmt, "profiles")
			}

			names := make([]string, 0, len(pf.Profiles))
			for name := range pf.Profiles {
				names = append(names, name)
			}
			sort.Strings(names)

			items := make([]profileListRow, len(names))
			for i, name := range names {
				items[i] = buildProfileRow(name, pf.ActiveProfile == name, pf.Profiles[name])
			}
			if outFmt != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), outFmt, items)
			}

			rows := make([][]string, len(items))
			for i, item := range items {
				active := "no"
				if item.Active {
					active = "yes"
				}
				rows[i] = []string{item.Name, active, profileAuthSummary(item), item.Addr}
			}
			return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"NAME", "ACTIVE", "AUTH", "ADDR"}, rows)
		},
	}

	cmd.Flags().StringVarP(&outputRaw, "output", "o", "", "Output format: table, json, or yaml (SNOWY_OUTPUT)")
	return cmd
}

func newProfileGetCmd() *cobra.Command {
	var outputRaw string

	cmd := &cobra.Command{
		Use:   "get <name>",
		Short: "Show details for a named CLI profile",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			outFmt, err := resolveProfileOutput(cmd, outputRaw)
			if err != nil {
				return err
			}
			name := args[0]
			if !naming.ValidResourceSlug(name) {
				return fmt.Errorf("invalid profile name %q", name)
			}
			pf, err := LoadProfiles(lookupEnv(cmd))
			if err != nil {
				return err
			}
			prof, ok := pf.Profiles[name]
			if !ok {
				return fmt.Errorf("profile %q not found", name)
			}
			row := buildProfileRow(name, pf.ActiveProfile == name, prof)
			return renderProfileDetail(cmd, outFmt, row)
		},
	}

	cmd.Flags().StringVarP(&outputRaw, "output", "o", "", "Output format: table, json, or yaml (SNOWY_OUTPUT)")
	return cmd
}

func newProfileUseCmd() *cobra.Command {
	var outputRaw string

	cmd := &cobra.Command{
		Use:   "use <name>",
		Short: "Set the active CLI profile",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			outFmt, err := resolveProfileOutput(cmd, outputRaw)
			if err != nil {
				return err
			}
			name := args[0]
			if !naming.ValidResourceSlug(name) {
				return fmt.Errorf("invalid profile name %q", name)
			}
			pf, err := LoadProfiles(lookupEnv(cmd))
			if err != nil {
				return err
			}
			if _, ok := pf.Profiles[name]; !ok {
				return fmt.Errorf("profile %q not found", name)
			}
			pf.ActiveProfile = name
			if err := SaveProfiles(lookupEnv(cmd), pf); err != nil {
				return err
			}
			if outFmt != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), outFmt, map[string]any{"active_profile": name})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Switched active profile to %s.\n", name)
			return err
		},
	}

	cmd.Flags().StringVarP(&outputRaw, "output", "o", "", "Output format: table, json, or yaml (SNOWY_OUTPUT)")
	return cmd
}

func newProfileUpdateCmd() *cobra.Command {
	var outputRaw string
	var addr, token, accessKeyID, secretAccessKey, sessionToken, caCert string
	var insecure bool

	cmd := &cobra.Command{
		Use:   "update <name>",
		Short: "Create or update fields of a CLI profile in profiles.yaml",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			outFmt, err := resolveProfileOutput(cmd, outputRaw)
			if err != nil {
				return err
			}
			name := args[0]
			if !naming.ValidResourceSlug(name) {
				return fmt.Errorf("invalid profile name %q", name)
			}

			pf, err := LoadProfiles(lookupEnv(cmd))
			if err != nil {
				return err
			}
			prof := pf.Profiles[name]

			changed := applyProfileFlagUpdates(cmd, &prof, addr, token, accessKeyID, secretAccessKey, sessionToken, caCert, insecure)
			if !changed {
				return errors.New("at least one profile field flag must be specified")
			}

			pf.Profiles[name] = prof
			if pf.ActiveProfile == "" {
				pf.ActiveProfile = name
			}
			if err := SaveProfiles(lookupEnv(cmd), pf); err != nil {
				return err
			}

			row := buildProfileRow(name, pf.ActiveProfile == name, prof)
			return renderProfileDetail(cmd, outFmt, row)
		},
	}

	cmd.Flags().StringVarP(&outputRaw, "output", "o", "", "Output format: table, json, or yaml (SNOWY_OUTPUT)")
	cmd.Flags().StringVar(&addr, "addr", "", "Server base URL")
	cmd.Flags().StringVar(&token, "token", "", "Control-Plane Bearer API token")
	cmd.Flags().StringVar(&accessKeyID, "access-key-id", "", "S3 access key ID")
	cmd.Flags().StringVar(&secretAccessKey, "secret-access-key", "", "S3 secret access key")
	cmd.Flags().StringVar(&sessionToken, "session-token", "", "Optional S3 session token")
	cmd.Flags().StringVar(&caCert, "ca-cert", "", "Path to custom CA certificate PEM file")
	cmd.Flags().BoolVar(&insecure, "insecure", false, "Skip TLS certificate verification")
	return cmd
}

func applyProfileFlagUpdates(cmd *cobra.Command, prof *Profile, addr, token, accessKeyID, secretAccessKey, sessionToken, caCert string, insecure bool) bool {
	changed := false
	fs := cmd.Flags()
	if fs.Changed("addr") {
		prof.Addr = strings.TrimRight(strings.TrimSpace(addr), "/")
		changed = true
	}
	if fs.Changed("token") {
		prof.Token = strings.TrimSpace(token)
		changed = true
	}
	if fs.Changed("access-key-id") {
		prof.AccessKeyID = strings.TrimSpace(accessKeyID)
		changed = true
	}
	if fs.Changed("secret-access-key") {
		prof.SecretAccessKey = strings.TrimSpace(secretAccessKey)
		changed = true
	}
	if fs.Changed("session-token") {
		prof.SessionToken = strings.TrimSpace(sessionToken)
		changed = true
	}
	if fs.Changed("ca-cert") {
		prof.CACert = strings.TrimSpace(caCert)
		changed = true
	}
	if fs.Changed("insecure") {
		prof.Insecure = insecure
		changed = true
	}
	return changed
}

func newProfileDeleteCmd() *cobra.Command {
	var outputRaw string
	var yes bool

	cmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete a CLI profile from profiles.yaml",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			outFmt, err := resolveProfileOutput(cmd, outputRaw)
			if err != nil {
				return err
			}
			name := args[0]
			if !naming.ValidResourceSlug(name) {
				return fmt.Errorf("invalid profile name %q", name)
			}
			pf, err := LoadProfiles(lookupEnv(cmd))
			if err != nil {
				return err
			}
			if _, ok := pf.Profiles[name]; !ok {
				return fmt.Errorf("profile %q not found", name)
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Delete profile %q?", name)); err != nil {
				return err
			}
			delete(pf.Profiles, name)
			if pf.ActiveProfile == name {
				pf.ActiveProfile = ""
			}
			if err := SaveProfiles(lookupEnv(cmd), pf); err != nil {
				return err
			}
			if outFmt != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), outFmt, map[string]any{"deleted": name})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted profile %s.\n", name)
			return err
		},
	}

	cmd.Flags().StringVarP(&outputRaw, "output", "o", "", "Output format: table, json, or yaml (SNOWY_OUTPUT)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func buildProfileRow(name string, active bool, p Profile) profileListRow {
	return profileListRow{
		Name:            name,
		Active:          active,
		Addr:            p.Addr,
		HasToken:        p.Token != "",
		AccessKeyID:     p.AccessKeyID,
		HasSecretKey:    p.SecretAccessKey != "",
		HasSessionToken: p.SessionToken != "",
		CACert:          p.CACert,
		Insecure:        p.Insecure,
	}
}

func profileAuthSummary(r profileListRow) string {
	var parts []string
	if r.HasToken {
		parts = append(parts, "token")
	}
	if r.AccessKeyID != "" && r.HasSecretKey {
		parts = append(parts, "s3")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ",")
}

func renderProfileDetail(cmd *cobra.Command, format OutputFormat, r profileListRow) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, r)
	}
	masked := func(set bool) string {
		if set {
			return "***"
		}
		return "-"
	}
	valOrDash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
		{"NAME", r.Name},
		{"ACTIVE", strconv.FormatBool(r.Active)},
		{"ADDR", valOrDash(r.Addr)},
		{"TOKEN", masked(r.HasToken)},
		{"ACCESS_KEY_ID", valOrDash(r.AccessKeyID)},
		{"SECRET_ACCESS_KEY", masked(r.HasSecretKey)},
		{"SESSION_TOKEN", masked(r.HasSessionToken)},
		{"CA_CERT", valOrDash(r.CACert)},
		{"INSECURE", strconv.FormatBool(r.Insecure)},
	})
}
