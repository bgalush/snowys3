package cli

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/naming"
)

type apiUser struct {
	ID          int64   `json:"id" yaml:"id"`
	Username    string  `json:"username" yaml:"username"`
	Kind        string  `json:"kind" yaml:"kind"`
	Role        string  `json:"role" yaml:"role"`
	DisabledAt  *string `json:"disabled_at" yaml:"disabled_at"`
	CreatedByID *int64  `json:"created_by_id" yaml:"created_by_id"`
	CreatedAt   string  `json:"created_at" yaml:"created_at"`
	UpdatedAt   string  `json:"updated_at" yaml:"updated_at"`
}

type apiToken struct {
	UserID     int64   `json:"user_id" yaml:"user_id"`
	TokenID    string  `json:"token_id" yaml:"token_id"`
	Name       string  `json:"name" yaml:"name"`
	LastUsedAt *string `json:"last_used_at" yaml:"last_used_at"`
	ExpiresAt  *string `json:"expires_at" yaml:"expires_at"`
	CreatedAt  string  `json:"created_at" yaml:"created_at"`
	UpdatedAt  string  `json:"updated_at" yaml:"updated_at"`
}

type authSessionResponse struct {
	User      apiUser  `json:"user" yaml:"user"`
	Token     string   `json:"token" yaml:"token"`
	TokenInfo apiToken `json:"token_info" yaml:"token_info"`
}

type apiScrubberSummary struct {
	State             string  `json:"state" yaml:"state"`
	LastRunAt         *string `json:"last_run_at" yaml:"last_run_at"`
	LastVerifiedAt    *string `json:"last_verified_at" yaml:"last_verified_at"`
	UnverifiableBlobs int64   `json:"unverifiable_blobs,omitempty" yaml:"unverifiable_blobs,omitempty"`
}

type apiAuditSummary struct {
	Enabled         bool     `json:"enabled" yaml:"enabled"`
	Level           string   `json:"level" yaml:"level"`
	Mode            string   `json:"mode" yaml:"mode"`
	RedactPII       string   `json:"redact_pii" yaml:"redact_pii"`
	Sinks           []string `json:"sinks" yaml:"sinks"`
	Healthy         bool     `json:"healthy" yaml:"healthy"`
	DroppedTotal    uint64   `json:"dropped_total" yaml:"dropped_total"`
	SinkErrorsTotal uint64   `json:"sink_errors_total" yaml:"sink_errors_total"`
}

type apiStatusResponse struct {
	Status           string             `json:"status" yaml:"status"`
	Version          string             `json:"version" yaml:"version"`
	LaravelVersion   string             `json:"laravel_version" yaml:"laravel_version"`
	BucketsCount     int64              `json:"buckets_count" yaml:"buckets_count"`
	CorruptedObjects int64              `json:"corrupted_objects" yaml:"corrupted_objects"`
	CorruptedBlobs   int64              `json:"corrupted_blobs" yaml:"corrupted_blobs"`
	Scrubber         apiScrubberSummary `json:"scrubber" yaml:"scrubber"`
	Audit            apiAuditSummary    `json:"audit" yaml:"audit"`
}

func newInitCmd() *cobra.Command {
	var setupToken, username, password string
	var noSave, saveTLS bool

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Bootstrap a fresh SnowyS3 server with the initial admin account",
		Long: "Redeem a server's single-use setup token to create the initial human admin\n" +
			"account and mint a Control-Plane Bearer token.\n\n" +
			"Unless --no-save is passed, the address and minted token are saved into\n" +
			"profiles.yaml. One-off --ca-cert and --insecure flags are not persisted\n" +
			"unless --save-tls is also passed.",
		Example: "  # Bootstrap a freshly started server interactively\n" +
			"  snowy init --addr http://127.0.0.1:9000\n\n" +
			"  # Non-interactive bootstrap storing into a named profile\n" +
			"  snowy init --addr https://s3.internal:9000 --profile prod --save-tls \\\n" +
			"    --ca-cert ./ca.pem --setup-token snowy_setup_... --username admin --password secretpass",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := resolveClientConfigFromCmd(cmd, true)
			if err != nil {
				return err
			}
			profileName := cfg.ProfileName
			if profileName == "" {
				profileName = "default"
			}
			if !naming.ValidResourceSlug(profileName) {
				return usageErrorf("invalid profile name %q", profileName)
			}

			if strings.TrimSpace(setupToken) == "" {
				setupToken, err = promptSecret(cmd, "Setup token")
				if err != nil {
					return usageError("--setup-token is required in non-interactive mode")
				}
			}
			if strings.TrimSpace(username) == "" {
				username, err = promptLine(cmd, "Admin username")
				if err != nil {
					return usageError("--username is required in non-interactive mode")
				}
			}
			if password == "" {
				password, err = promptSecret(cmd, "Admin password")
				if err != nil {
					return usageError("--password is required in non-interactive mode")
				}
			}

			client, err := NewControlPlaneClient(cfg)
			if err != nil {
				return err
			}

			payload := map[string]string{
				"setup_token": strings.TrimSpace(setupToken),
				"username":    strings.TrimSpace(username),
				"password":    password,
			}
			var resp authSessionResponse
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, "/snowy/api/v1/bootstrap", payload, &resp); err != nil {
				return err
			}

			savedProfile := ""
			if !noSave {
				if err := saveSessionProfile(lookupEnv(cmd), profileName, cfg, resp.Token, saveTLS); err != nil {
					return err
				}
				savedProfile = profileName
			}

			return renderAuthSession(cmd, cfg.Output, cfg.Quiet, resp, cfg.Addr, savedProfile)
		},
	}

	bindClientFlags(cmd, false)
	cmd.Flags().StringVar(&setupToken, "setup-token", "", "One-time server bootstrap setup token")
	cmd.Flags().StringVar(&username, "username", "", "Initial admin username")
	cmd.Flags().StringVar(&password, "password", "", "Initial admin password")
	cmd.Flags().BoolVar(&noSave, "no-save", false, "Do not save session token to profiles.yaml")
	cmd.Flags().BoolVar(&saveTLS, "save-tls", false, "Persist --ca-cert and --insecure settings into profiles.yaml")
	return cmd
}

func newLoginCmd() *cobra.Command {
	var username, password, tokenName, expires string
	var noSave, saveTLS bool

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate with SnowyS3 and store a Control-Plane Bearer token",
		Long: "Authenticate a human principal with username and password to mint a\n" +
			"Control-Plane Bearer token.\n\n" +
			"Unless --no-save is passed, the server address and token are written to the\n" +
			"selected (or default) profile in profiles.yaml. One-off --ca-cert and --insecure\n" +
			"flags are not persisted unless --save-tls is passed.",
		Example: "  # Interactive login against a local server\n" +
			"  snowy login --addr http://127.0.0.1:9000 --username admin\n\n" +
			"  # Mint a 24h CI token without modifying profiles.yaml\n" +
			"  snowy login --addr https://s3.example --username ci --password \"$PASS\" \\\n" +
			"    --token-name ci-run --expires 24h --no-save -q",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := resolveClientConfigFromCmd(cmd, true)
			if err != nil {
				return err
			}
			profileName := cfg.ProfileName
			if profileName == "" {
				profileName = "default"
			}
			if !naming.ValidResourceSlug(profileName) {
				return usageErrorf("invalid profile name %q", profileName)
			}

			if strings.TrimSpace(username) == "" {
				username, err = promptLine(cmd, "Username")
				if err != nil {
					return usageError("--username is required in non-interactive mode")
				}
			}
			if password == "" {
				password, err = promptSecret(cmd, "Password")
				if err != nil {
					return usageError("--password is required in non-interactive mode")
				}
			}

			expAt, err := parseExpiresFlag(expires)
			if err != nil {
				return usageError(err.Error())
			}

			client, err := NewControlPlaneClient(cfg)
			if err != nil {
				return err
			}

			payload := map[string]any{
				"username": strings.TrimSpace(username),
				"password": password,
			}
			if strings.TrimSpace(tokenName) != "" {
				payload["token_name"] = strings.TrimSpace(tokenName)
			}
			if expAt != nil {
				payload["expires_at"] = *expAt
			}

			var resp authSessionResponse
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, "/snowy/api/v1/login", payload, &resp); err != nil {
				return err
			}

			savedProfile := ""
			if !noSave {
				if err := saveSessionProfile(lookupEnv(cmd), profileName, cfg, resp.Token, saveTLS); err != nil {
					return err
				}
				savedProfile = profileName
			}

			return renderAuthSession(cmd, cfg.Output, cfg.Quiet, resp, cfg.Addr, savedProfile)
		},
	}

	bindClientFlags(cmd, false)
	cmd.Flags().StringVar(&username, "username", "", "Account username")
	cmd.Flags().StringVar(&password, "password", "", "Account password")
	cmd.Flags().StringVar(&tokenName, "token-name", "", "Optional label for the minted API token")
	cmd.Flags().StringVar(&expires, "expires", "", "Optional token expiration (RFC3339 or duration like 24h, 7d)")
	cmd.Flags().BoolVar(&noSave, "no-save", false, "Do not save session token to profiles.yaml")
	cmd.Flags().BoolVar(&saveTLS, "save-tls", false, "Persist --ca-cert and --insecure settings into profiles.yaml")
	return cmd
}

func newLogoutCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "logout",
		Short: "Revoke the active Control-Plane Bearer token and clear it from profiles.yaml",
		Long: "Revoke the current Control-Plane Bearer token on the server and clear it from\n" +
			"the matching profile in profiles.yaml.",
		Example: "  snowy logout\n" +
			"  snowy logout --profile staging -o json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, "/snowy/api/v1/logout", nil, nil); err != nil {
				return err
			}

			if cfg.ProfileName != "" {
				if err := clearMatchingProfileToken(lookupEnv(cmd), cfg.ProfileName, cfg.Token); err != nil {
					return err
				}
			}

			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{"status": "logged_out"})
			}
			if cfg.Quiet {
				return nil
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "Logged out.")
			return err
		},
	}

	bindClientFlags(cmd, false)
	return cmd
}

func newWhoamiCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "whoami",
		Short: "Show the currently authenticated SnowyS3 principal",
		Long:  "Fetch and display the principal record associated with the active Control-Plane Bearer token.",
		Example: "  snowy whoami\n" +
			"  snowy whoami -o json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			var user apiUser
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, "/snowy/api/v1/whoami", nil, &user); err != nil {
				return err
			}
			if cfg.Output == OutputTable && cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), user.Username)
				return err
			}
			return renderUserDetail(cmd, cfg.Output, user)
		},
	}

	bindClientFlags(cmd, false)
	return cmd
}

func newStatusCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show SnowyS3 server status, version, and storage integrity summary",
		Long: "Query GET /snowy/api/v1/status to inspect server health, version, bucket count,\n" +
			"corruption totals, background scrubber status, and audit sink health.",
		Example: "  snowy status\n" +
			"  snowy status --addr http://127.0.0.1:9000 -o json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := resolveClientConfigFromCmd(cmd, false)
			if err != nil {
				return err
			}
			client, err := NewControlPlaneClient(cfg)
			if err != nil {
				return err
			}
			var status apiStatusResponse
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, "/snowy/api/v1/status", nil, &status); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, status)
			}
			if cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), status.Status)
				return err
			}
			auditLevel := status.Audit.Level
			if auditLevel == "" {
				auditLevel = "-"
			}
			auditMode := status.Audit.Mode
			if auditMode == "" {
				auditMode = "-"
			}
			auditRedactPII := status.Audit.RedactPII
			if auditRedactPII == "" {
				auditRedactPII = "-"
			}
			auditSinks := "-"
			if len(status.Audit.Sinks) > 0 {
				auditSinks = strings.Join(status.Audit.Sinks, ",")
			}
			rows := [][2]string{
				{"STATUS", status.Status},
				{"VERSION", status.Version},
				{"BUCKETS", strconv.FormatInt(status.BucketsCount, 10)},
				{"CORRUPTED_OBJECTS", strconv.FormatInt(status.CorruptedObjects, 10)},
				{"CORRUPTED_BLOBS", strconv.FormatInt(status.CorruptedBlobs, 10)},
				{"SCRUBBER_STATE", status.Scrubber.State},
				{"SCRUBBER_LAST_RUN", FormatOptionalTimestamp(status.Scrubber.LastRunAt)},
				{"SCRUBBER_LAST_VERIFIED", FormatOptionalTimestamp(status.Scrubber.LastVerifiedAt)},
			}
			if status.Scrubber.UnverifiableBlobs > 0 {
				rows = append(rows, [2]string{"SCRUBBER_UNVERIFIABLE_BLOBS", strconv.FormatInt(status.Scrubber.UnverifiableBlobs, 10)})
			}
			rows = append(rows,
				[2]string{"AUDIT_LEVEL", auditLevel},
				[2]string{"AUDIT_MODE", auditMode},
				[2]string{"AUDIT_REDACT_PII", auditRedactPII},
				[2]string{"AUDIT_SINKS", auditSinks},
				[2]string{"AUDIT_HEALTHY", strconv.FormatBool(status.Audit.Healthy)},
				[2]string{"AUDIT_DROPPED", strconv.FormatUint(status.Audit.DroppedTotal, 10)},
				[2]string{"AUDIT_SINK_ERRORS", strconv.FormatUint(status.Audit.SinkErrorsTotal, 10)},
			)
			return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), rows)
		},
	}

	bindClientFlags(cmd, false)
	return cmd
}

func saveSessionProfile(lookup envLookup, profileName string, cfg ClientConfig, token string, saveTLS bool) error {
	pf, err := LoadProfiles(lookup)
	if err != nil {
		return err
	}
	prof := pf.Profiles[profileName]
	prof.Addr = cfg.Addr
	prof.Token = token
	if saveTLS {
		prof.CACert = cfg.CACert
		prof.Insecure = cfg.Insecure
	}
	pf.Profiles[profileName] = prof
	pf.ActiveProfile = profileName
	return SaveProfiles(lookup, pf)
}

func clearMatchingProfileToken(lookup envLookup, profileName, token string) error {
	pf, err := LoadProfiles(lookup)
	if err != nil {
		return err
	}
	prof, ok := pf.Profiles[profileName]
	if !ok || prof.Token != token {
		return nil
	}
	prof.Token = ""
	pf.Profiles[profileName] = prof
	return SaveProfiles(lookup, pf)
}

func renderAuthSession(cmd *cobra.Command, format OutputFormat, quiet bool, resp authSessionResponse, addr, savedProfile string) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, resp)
	}
	if quiet {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), resp.Token)
		return err
	}
	profileDisplay := "(not saved)"
	if savedProfile != "" {
		profileDisplay = savedProfile
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
		{"USER", resp.User.Username},
		{"ROLE", resp.User.Role},
		{"TOKEN_ID", resp.TokenInfo.TokenID},
		{"EXPIRES", FormatOptionalTimestamp(resp.TokenInfo.ExpiresAt)},
		{"PROFILE", profileDisplay},
		{"ADDR", addr},
	})
}
