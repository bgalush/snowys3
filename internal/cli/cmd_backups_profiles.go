package cli

import (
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
		Long:  "List, trigger, stream-download, and delete online SQLite VACUUM INTO metadata snapshots (admin only).",
		Example: "  snowy backup list\n" +
			"  snowy backup create\n" +
			"  snowy backup download snowy-20261205T140000Z.sqlite ./offbox.sqlite",
	}
	bindClientFlags(cmd, true)
	cmd.AddCommand(
		newBackupListCmd(),
		newBackupCreateCmd(),
		newBackupDownloadCmd(),
		newBackupDeleteCmd(),
	)
	return cmd
}

func newBackupListCmd() *cobra.Command {
	var pageFlags paginationFlags

	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List online SQLite backup snapshots",
		Long: "List SQLite backup snapshots stored in the server's backup directory.\n" +
			"Auto-paginates all pages by default; pass --limit or --cursor to fetch a single page.",
		Example: "  snowy backup list\n" +
			"  snowy backup list --limit 25 -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			page, singlePage, err := fetchControlPlaneList[apiBackupInfo](cmd, client, "/snowy/api/v1/backups", &pageFlags)
			if err != nil {
				return err
			}
			return renderControlPlaneList(cmd, cfg, page, singlePage, "backups",
				func(b apiBackupInfo) string { return b.Name },
				func(backups []apiBackupInfo) error {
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
			)
		},
	}

	pageFlags.bind(cmd, "backups")
	return cmd
}

func newBackupCreateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "create",
		Short: "Create a new online SQLite backup snapshot",
		Long:  "Trigger an immediate online SQLite VACUUM INTO snapshot on the server.",
		Example: "  snowy backup create\n" +
			"  snowy backup create -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			var backup apiBackupInfo
			if _, err := client.DoJSONLong(cmd.Context(), http.MethodPost, "/snowy/api/v1/backups", nil, &backup); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, backup)
			}
			if cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), backup.Name)
				return err
			}
			return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
				{"NAME", backup.Name},
				{"SIZE", FormatIECBytes(backup.Size)},
				{"CREATED", FormatTimestamp(backup.CreatedAt)},
			})
		},
	}
}

func newBackupDownloadCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "download <backup> <dest-file|->",
		Short: "Stream-download a SQLite backup snapshot to file or stdout",
		Long:  "Stream a SQLite backup snapshot from the server and write it atomically to a local file (mode 0600) or '-' for stdout.",
		Example: "  snowy backup download snowy-20261205T140000Z.sqlite ./snap.sqlite\n" +
			"  snowy backup download snowy-20261205T140000Z.sqlite - > ./snap.sqlite\n" +
			"  snowy backup download snowy-20261205T140000Z.sqlite ./snap.sqlite -o json",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: completeBackupThenLocalFile,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			dest := args[1]
			toStdout := dest == "-"
			if toStdout && cfg.Output != OutputTable {
				return usageErrorf("cannot combine -o %s with stdout destination '-'", cfg.Output)
			}

			path := "/snowy/api/v1/backups/" + url.PathEscape(args[0])
			prog := newTTYProgress(cmd, cfg.Output, cfg.Quiet)
			onProgress := func(done, total int64) {
				if total > 0 {
					prog.Update(fmt.Sprintf("Downloading %s: %s / %s...", args[0], FormatIECBytes(done), FormatIECBytes(total)))
				} else {
					prog.Update(fmt.Sprintf("Downloading %s: %s...", args[0], FormatIECBytes(done)))
				}
			}
			var n int64
			if toStdout {
				n, err = client.DownloadToWriterWithProgress(cmd.Context(), path, cmd.OutOrStdout(), onProgress)
			} else {
				n, err = client.DownloadToFileWithProgress(cmd.Context(), path, dest, onProgress)
			}
			prog.Done()
			if err != nil {
				return err
			}
			if toStdout {
				return nil
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{
					"name":  args[0],
					"dest":  dest,
					"bytes": n,
				})
			}
			if cfg.Quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Downloaded %s (%s) to %s.\n", args[0], FormatIECBytes(n), dest)
			return err
		},
	}
}

func newBackupDeleteCmd() *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <backup>",
		Aliases: []string{"rm"},
		Short:   "Delete an online SQLite backup snapshot",
		Long:    "Remove a stored SQLite backup snapshot from the server.",
		Example: "  snowy backup delete snowy-20261205T140000Z.sqlite -y\n" +
			"  snowy backup rm snowy-20261205T140000Z.sqlite -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeBackups),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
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
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{"deleted": true, "backup": args[0]})
			}
			if cfg.Quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted backup %s.\n", args[0])
			return err
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func newProfileCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "profile",
		Short: "Manage local CLI connection profiles in profiles.yaml",
		Long: "Create, inspect, export, switch, update, and delete named SnowyS3 server profiles in\n" +
			"$XDG_CONFIG_HOME/snowy/profiles.yaml (or SNOWY_PROFILES_FILE; 0700 dir, 0600 file).",
		Example: "  snowy profile list\n" +
			"  snowy profile current\n" +
			"  snowy profile get\n" +
			"  snowy profile env --format aws\n" +
			"  snowy profile create prod --addr https://s3.example --ca-cert ./ca.pem --use\n" +
			"  snowy profile update prod --access-key SNOWY... --secret-key SECRET...",
	}
	bindOutputAndQuietFlags(cmd, true)
	cmd.AddCommand(
		newProfileListCmd(),
		newProfileCurrentCmd(),
		newProfileGetCmd(),
		newProfileEnvCmd(),
		newProfileCreateCmd(),
		newProfileUseCmd(),
		newProfileUpdateCmd(),
		newProfileDeleteCmd(),
	)
	return cmd
}

func newProfileListCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List configured CLI profiles",
		Long:    "List all named connection profiles stored in profiles.yaml.",
		Example: "  snowy profile list\n" +
			"  snowy profile list -q\n" +
			"  snowy profile list -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			outFmt, err := resolveCmdOutputFormat(cmd)
			if err != nil {
				return err
			}
			quiet, err := resolveCmdQuiet(cmd)
			if err != nil {
				return err
			}
			pf, err := LoadProfiles(lookupEnv(cmd))
			if err != nil {
				return err
			}
			if len(pf.Profiles) == 0 {
				if outFmt == OutputTable && quiet {
					return nil
				}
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
			if quiet {
				return WriteQuietList(cmd.OutOrStdout(), names)
			}

			rows := make([][]string, len(items))
			for i, item := range items {
				addr := item.Addr
				if addr == "" {
					addr = "-"
				}
				rows[i] = []string{item.Name, strconv.FormatBool(item.Active), profileAuthSummary(item), addr}
			}
			return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"NAME", "ACTIVE", "AUTH", "ADDR"}, rows)
		},
	}
}

type profileCurrentOutput struct {
	Profile string `json:"profile" yaml:"profile"`
	Addr    string `json:"addr" yaml:"addr"`
}

func newProfileCurrentCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "current",
		Short: "Show the currently active CLI profile",
		Long:  "Print the active CLI profile name (or structured profile name and address in JSON/YAML).",
		Example: "  snowy profile current\n" +
			"  snowy profile current -q\n" +
			"  snowy profile current -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			outFmt, err := resolveCmdOutputFormat(cmd)
			if err != nil {
				return err
			}
			if _, err := resolveCmdQuiet(cmd); err != nil {
				return err
			}
			pf, err := LoadProfiles(lookupEnv(cmd))
			if err != nil {
				return err
			}
			name, prof, err := resolveTargetProfile(pf, nil)
			if err != nil {
				return err
			}
			if outFmt != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), outFmt, profileCurrentOutput{
					Profile: name,
					Addr:    prof.Addr,
				})
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), name)
			return err
		},
	}
}

func newProfileGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get [name]",
		Short: "Show details for a CLI profile",
		Long:  "Show connection, TLS, and redacted credential status for a named profile or the active profile in profiles.yaml.",
		Example: "  snowy profile get\n" +
			"  snowy profile get prod\n" +
			"  snowy profile get prod -o json",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: completeProfileArg,
		RunE: func(cmd *cobra.Command, args []string) error {
			outFmt, err := resolveCmdOutputFormat(cmd)
			if err != nil {
				return err
			}
			quiet, err := resolveCmdQuiet(cmd)
			if err != nil {
				return err
			}
			pf, err := LoadProfiles(lookupEnv(cmd))
			if err != nil {
				return err
			}
			name, prof, err := resolveTargetProfile(pf, args)
			if err != nil {
				return err
			}
			row := buildProfileRow(name, pf.ActiveProfile == name, prof)
			if outFmt == OutputTable && quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), name)
				return err
			}
			return renderProfileDetail(cmd, outFmt, quiet, row)
		},
	}
}

func newProfileEnvCmd() *cobra.Command {
	var format string

	cmd := &cobra.Command{
		Use:   "env [name]",
		Short: "Export profile credentials as shell environment variables",
		Long: "Print POSIX sh-safe export statements (or a JSON/YAML map) for a named profile\n" +
			"or the active profile so external tools such as awscli or scripts can reuse its\n" +
			"endpoint and credentials.\n\n" +
			"Output includes raw credentials stored in the selected profile.",
		Example: "  snowy profile env\n" +
			"  snowy profile env prod --format aws\n" +
			"  snowy profile env prod --format snowy -o json",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: completeProfileArg,
		RunE: func(cmd *cobra.Command, args []string) error {
			outFmt, err := resolveCmdOutputFormat(cmd)
			if err != nil {
				return err
			}
			if _, err := resolveCmdQuiet(cmd); err != nil {
				return err
			}
			normFmt := strings.ToLower(strings.TrimSpace(format))
			if normFmt != "snowy" && normFmt != "aws" {
				return usageErrorf("invalid --format %q: expected snowy or aws", format)
			}
			pf, err := LoadProfiles(lookupEnv(cmd))
			if err != nil {
				return err
			}
			_, prof, err := resolveTargetProfile(pf, args)
			if err != nil {
				return err
			}
			pairs := buildProfileEnvPairs(prof, normFmt)
			if outFmt != OutputTable {
				envMap := make(map[string]string, len(pairs))
				for _, kv := range pairs {
					envMap[kv[0]] = kv[1]
				}
				return WriteStructured(cmd.OutOrStdout(), outFmt, envMap)
			}
			for _, kv := range pairs {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "export %s=%s\n", kv[0], shellSingleQuote(kv[1])); err != nil {
					return err
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&format, "format", "snowy", "Export variable format: snowy or aws")
	_ = cmd.RegisterFlagCompletionFunc("format", completeEnum("snowy", "aws"))
	return cmd
}

func resolveTargetProfile(pf ProfilesFile, args []string) (string, Profile, error) {
	if len(args) > 0 {
		name := args[0]
		if !naming.ValidResourceSlug(name) {
			return "", Profile{}, usageErrorf("invalid profile name %q", name)
		}
		prof, ok := pf.Profiles[name]
		if !ok {
			return "", Profile{}, profileNotFoundError(name, pf.Profiles)
		}
		return name, prof, nil
	}
	name := strings.TrimSpace(pf.ActiveProfile)
	if name == "" {
		return "", Profile{}, notFoundError("no active profile is set (run 'snowy profile use <name>' or pass a profile name)")
	}
	prof, ok := pf.Profiles[name]
	if !ok {
		return "", Profile{}, notFoundErrorf("active profile %q not found in profiles.yaml", name)
	}
	return name, prof, nil
}

func buildProfileEnvPairs(prof Profile, format string) [][2]string {
	var pairs [][2]string
	add := func(k, v string) {
		if v != "" {
			pairs = append(pairs, [2]string{k, v})
		}
	}
	if format == "aws" {
		add("AWS_ENDPOINT_URL", prof.Addr)
		add("AWS_ACCESS_KEY_ID", prof.AccessKeyID)
		add("AWS_SECRET_ACCESS_KEY", prof.SecretAccessKey)
		add("AWS_SESSION_TOKEN", prof.SessionToken)
		return pairs
	}
	add("SNOWY_ADDR", prof.Addr)
	add("SNOWY_TOKEN", prof.Token)
	add("SNOWY_ACCESS_KEY_ID", prof.AccessKeyID)
	add("SNOWY_SECRET_ACCESS_KEY", prof.SecretAccessKey)
	add("SNOWY_SESSION_TOKEN", prof.SessionToken)
	add("SNOWY_CA_CERT", prof.CACert)
	if prof.Insecure {
		add("SNOWY_INSECURE", "true")
	}
	return pairs
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type profileFieldFlags struct {
	addr         string
	token        string
	accessKey    string
	secretKey    string
	sessionToken string
	caCert       string
	insecure     bool
}

func (f *profileFieldFlags) bind(cmd *cobra.Command) {
	fs := cmd.Flags()
	fs.StringVar(&f.addr, "addr", "", "Server base URL")
	fs.StringVar(&f.token, "token", "", "Control-Plane Bearer API token")
	fs.StringVar(&f.accessKey, "access-key", "", "S3 access key ID")
	fs.StringVar(&f.secretKey, "secret-key", "", "S3 secret access key")
	fs.StringVar(&f.sessionToken, "session-token", "", "Optional S3 session token")
	fs.StringVar(&f.caCert, "ca-cert", "", "Path to custom CA certificate PEM file")
	fs.BoolVar(&f.insecure, "insecure", false, "Skip TLS certificate verification")
	_ = cmd.RegisterFlagCompletionFunc("addr", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("token", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("access-key", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("secret-key", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("session-token", cobra.NoFileCompletions)
	_ = cmd.MarkFlagFilename("ca-cert", "pem", "crt", "cer")
}

func newProfileCreateCmd() *cobra.Command {
	var fields profileFieldFlags
	var makeActive bool

	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a new CLI profile in profiles.yaml",
		Long: "Create a new named connection profile in profiles.yaml. Fails with exit code 5\n" +
			"if the profile already exists (use `snowy profile update` to modify an existing profile).",
		Example: "  snowy profile create staging --addr https://staging.s3.internal --ca-cert ./ca.pem\n" +
			"  snowy profile create local --addr http://127.0.0.1:9000 --access-key SNOWY... --secret-key SECRET... --use",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, args []string) error {
			outFmt, err := resolveCmdOutputFormat(cmd)
			if err != nil {
				return err
			}
			name := args[0]
			if !naming.ValidResourceSlug(name) {
				return usageErrorf("invalid profile name %q", name)
			}
			pf, err := LoadProfiles(lookupEnv(cmd))
			if err != nil {
				return err
			}
			if _, exists := pf.Profiles[name]; exists {
				return conflictErrorf("profile %q already exists (use 'snowy profile update %s' to modify it)", name, name)
			}

			var prof Profile
			changed := applyProfileFieldFlags(cmd, &prof, &fields)
			if !changed {
				return usageError("at least one profile field flag must be specified")
			}

			pf.Profiles[name] = prof
			if makeActive || pf.ActiveProfile == "" {
				pf.ActiveProfile = name
			}
			if err := SaveProfiles(lookupEnv(cmd), pf); err != nil {
				return err
			}

			quiet, err := resolveCmdQuiet(cmd)
			if err != nil {
				return err
			}
			row := buildProfileRow(name, pf.ActiveProfile == name, prof)
			if outFmt == OutputTable && quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), name)
				return err
			}
			return renderProfileDetail(cmd, outFmt, quiet, row)
		},
	}

	fields.bind(cmd)
	cmd.Flags().BoolVar(&makeActive, "use", false, "Set the newly created profile as the active profile")
	return cmd
}

func newProfileUseCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "use <name>",
		Short: "Set the active CLI profile",
		Long:  "Switch the active profile in profiles.yaml used by default for Control-Plane and S3 commands.",
		Example: "  snowy profile use prod\n" +
			"  snowy profile use staging -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeProfileArg,
		RunE: func(cmd *cobra.Command, args []string) error {
			outFmt, err := resolveCmdOutputFormat(cmd)
			if err != nil {
				return err
			}
			name := args[0]
			if !naming.ValidResourceSlug(name) {
				return usageErrorf("invalid profile name %q", name)
			}
			pf, err := LoadProfiles(lookupEnv(cmd))
			if err != nil {
				return err
			}
			if _, ok := pf.Profiles[name]; !ok {
				return notFoundErrorf("profile %q not found", name)
			}
			pf.ActiveProfile = name
			if err := SaveProfiles(lookupEnv(cmd), pf); err != nil {
				return err
			}
			if outFmt != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), outFmt, map[string]any{"active_profile": name})
			}
			quiet, err := resolveCmdQuiet(cmd)
			if err != nil {
				return err
			}
			if quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Switched active profile to %s.\n", name)
			return err
		},
	}
}

func newProfileUpdateCmd() *cobra.Command {
	var fields profileFieldFlags
	var clearAddr, clearToken, clearAccessKey, clearSecretKey, clearSessionToken, clearCACert bool

	cmd := &cobra.Command{
		Use:   "update <name>",
		Short: "Update or clear fields on a CLI profile",
		Long: "Modify fields of an existing profile in profiles.yaml. Fails with exit code 4\n" +
			"if the profile does not exist (use `snowy profile create` to create one).",
		Example: "  snowy profile update prod --ca-cert /etc/ssl/snowy-ca.pem\n" +
			"  snowy profile update prod --clear-session-token --insecure=false",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeProfileArg,
		RunE: func(cmd *cobra.Command, args []string) error {
			outFmt, err := resolveCmdOutputFormat(cmd)
			if err != nil {
				return err
			}
			name := args[0]
			if !naming.ValidResourceSlug(name) {
				return usageErrorf("invalid profile name %q", name)
			}
			if err := validateProfileClearConflicts(cmd, clearAddr, clearToken, clearAccessKey, clearSecretKey, clearSessionToken, clearCACert); err != nil {
				return err
			}

			pf, err := LoadProfiles(lookupEnv(cmd))
			if err != nil {
				return err
			}
			prof, ok := pf.Profiles[name]
			if !ok {
				return notFoundErrorf("profile %q not found (use 'snowy profile create %s' to create it)", name, name)
			}

			changed := applyProfileFieldFlags(cmd, &prof, &fields)
			changed = applyProfileClearFlags(&prof, clearAddr, clearToken, clearAccessKey, clearSecretKey, clearSessionToken, clearCACert) || changed
			if !changed {
				return usageError("at least one profile field or --clear-* flag must be specified")
			}

			pf.Profiles[name] = prof
			if err := SaveProfiles(lookupEnv(cmd), pf); err != nil {
				return err
			}

			quiet, err := resolveCmdQuiet(cmd)
			if err != nil {
				return err
			}
			row := buildProfileRow(name, pf.ActiveProfile == name, prof)
			return renderProfileDetail(cmd, outFmt, quiet, row)
		},
	}

	fields.bind(cmd)
	cmd.Flags().BoolVar(&clearAddr, "clear-addr", false, "Clear the stored server base URL")
	cmd.Flags().BoolVar(&clearToken, "clear-token", false, "Clear the stored Control-Plane Bearer token")
	cmd.Flags().BoolVar(&clearAccessKey, "clear-access-key", false, "Clear the stored S3 access key ID")
	cmd.Flags().BoolVar(&clearSecretKey, "clear-secret-key", false, "Clear the stored S3 secret access key")
	cmd.Flags().BoolVar(&clearSessionToken, "clear-session-token", false, "Clear the stored S3 session token")
	cmd.Flags().BoolVar(&clearCACert, "clear-ca-cert", false, "Clear the stored custom CA certificate path")
	return cmd
}

func validateProfileClearConflicts(cmd *cobra.Command, clearAddr, clearToken, clearAccessKey, clearSecretKey, clearSessionToken, clearCACert bool) error {
	fs := cmd.Flags()
	checks := []struct {
		clearFlag string
		setFlag   string
		clearSet  bool
	}{
		{"clear-addr", "addr", clearAddr},
		{"clear-token", "token", clearToken},
		{"clear-access-key", "access-key", clearAccessKey},
		{"clear-secret-key", "secret-key", clearSecretKey},
		{"clear-session-token", "session-token", clearSessionToken},
		{"clear-ca-cert", "ca-cert", clearCACert},
	}
	for _, c := range checks {
		if c.clearSet && fs.Changed(c.setFlag) {
			return usageErrorf("--%s cannot be combined with --%s", c.clearFlag, c.setFlag)
		}
	}
	return nil
}

func applyProfileFieldFlags(cmd *cobra.Command, prof *Profile, fields *profileFieldFlags) bool {
	changed := false
	fs := cmd.Flags()
	if fs.Changed("addr") {
		prof.Addr = strings.TrimRight(strings.TrimSpace(fields.addr), "/")
		changed = true
	}
	if fs.Changed("token") {
		prof.Token = strings.TrimSpace(fields.token)
		changed = true
	}
	if fs.Changed("access-key") {
		prof.AccessKeyID = strings.TrimSpace(fields.accessKey)
		changed = true
	}
	if fs.Changed("secret-key") {
		prof.SecretAccessKey = strings.TrimSpace(fields.secretKey)
		changed = true
	}
	if fs.Changed("session-token") {
		prof.SessionToken = strings.TrimSpace(fields.sessionToken)
		changed = true
	}
	if fs.Changed("ca-cert") {
		prof.CACert = strings.TrimSpace(fields.caCert)
		changed = true
	}
	if fs.Changed("insecure") {
		prof.Insecure = fields.insecure
		changed = true
	}
	return changed
}

func applyProfileClearFlags(prof *Profile, clearAddr, clearToken, clearAccessKey, clearSecretKey, clearSessionToken, clearCACert bool) bool {
	changed := false
	if clearAddr {
		prof.Addr = ""
		changed = true
	}
	if clearToken {
		prof.Token = ""
		changed = true
	}
	if clearAccessKey {
		prof.AccessKeyID = ""
		changed = true
	}
	if clearSecretKey {
		prof.SecretAccessKey = ""
		changed = true
	}
	if clearSessionToken {
		prof.SessionToken = ""
		changed = true
	}
	if clearCACert {
		prof.CACert = ""
		changed = true
	}
	return changed
}

func newProfileDeleteCmd() *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <name>",
		Aliases: []string{"rm"},
		Short:   "Delete a CLI profile from profiles.yaml",
		Long:    "Remove a named connection profile from profiles.yaml (and clear active_profile if it was active).",
		Example: "  snowy profile delete staging -y\n" +
			"  snowy profile rm staging -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeProfileArg,
		RunE: func(cmd *cobra.Command, args []string) error {
			outFmt, err := resolveCmdOutputFormat(cmd)
			if err != nil {
				return err
			}
			name := args[0]
			if !naming.ValidResourceSlug(name) {
				return usageErrorf("invalid profile name %q", name)
			}
			pf, err := LoadProfiles(lookupEnv(cmd))
			if err != nil {
				return err
			}
			if _, ok := pf.Profiles[name]; !ok {
				return notFoundErrorf("profile %q not found", name)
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
				return WriteStructured(cmd.OutOrStdout(), outFmt, map[string]any{"deleted": true, "name": name})
			}
			quiet, err := resolveCmdQuiet(cmd)
			if err != nil {
				return err
			}
			if quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted profile %s.\n", name)
			return err
		},
	}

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
		return "-"
	}
	return strings.Join(parts, ",")
}

func renderProfileDetail(cmd *cobra.Command, format OutputFormat, quiet bool, r profileListRow) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, r)
	}
	if quiet {
		return nil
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
