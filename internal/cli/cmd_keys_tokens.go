package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

type apiCredentialGrant struct {
	Bucket    string   `json:"bucket" yaml:"bucket"`
	KeyPrefix string   `json:"key_prefix,omitempty" yaml:"key_prefix,omitempty"`
	Actions   []string `json:"actions" yaml:"actions"`
}

type apiS3Credential struct {
	UserID            int64   `json:"user_id" yaml:"user_id"`
	Name              string  `json:"name" yaml:"name"`
	AccessKeyID       string  `json:"access_key_id" yaml:"access_key_id"`
	Grants            any     `json:"grants" yaml:"grants"`
	DefaultBucketType *string `json:"default_bucket_type" yaml:"default_bucket_type"`
	ExpiresAt         *string `json:"expires_at" yaml:"expires_at"`
	LastUsedAt        *string `json:"last_used_at" yaml:"last_used_at"`
	CreatedAt         string  `json:"created_at" yaml:"created_at"`
	UpdatedAt         string  `json:"updated_at" yaml:"updated_at"`
}

type apiCreateS3KeyResponse struct {
	Credential      apiS3Credential `json:"credential" yaml:"credential"`
	SecretAccessKey string          `json:"secret_access_key" yaml:"secret_access_key"`
}

type apiCreateTokenResponse struct {
	Token     string   `json:"token" yaml:"token"`
	TokenInfo apiToken `json:"token_info" yaml:"token_info"`
}

func newKeyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "key",
		Short: "Manage S3 access keys",
	}
	cmd.AddCommand(
		newKeyListCmd(),
		newKeyGetCmd(),
		newKeyCreateCmd(),
		newKeyUpdateCmd(),
		newKeyDeleteCmd(),
	)
	return cmd
}

func newKeyListCmd() *cobra.Command {
	var cFlags clientFlagValues
	var user string

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List S3 access keys",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			path := "/snowy/api/v1/keys"
			if strings.TrimSpace(user) != "" {
				path += "?" + url.Values{"user": {strings.TrimSpace(user)}}.Encode()
			}
			var keys []apiS3Credential
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &keys); err != nil {
				return err
			}
			if len(keys) == 0 {
				return WriteEmptyList(cmd, cfg.Output, "keys")
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, keys)
			}
			rows := make([][]string, len(keys))
			for i, k := range keys {
				rows[i] = []string{
					k.AccessKeyID,
					k.Name,
					summarizeGrants(k.Grants),
					FormatOptionalTimestamp(k.ExpiresAt),
					FormatTimestamp(k.CreatedAt),
				}
			}
			return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"ACCESS_KEY", "NAME", "GRANTS", "EXPIRES", "CREATED"}, rows)
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().StringVar(&user, "user", "", "Filter keys by owning username (admin only for other users)")
	return cmd
}

func newKeyGetCmd() *cobra.Command {
	var cFlags clientFlagValues

	cmd := &cobra.Command{
		Use:   "get <key>",
		Short: "Get metadata for an S3 access key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			var cred apiS3Credential
			path := "/snowy/api/v1/keys/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &cred); err != nil {
				return err
			}
			return renderKeyDetail(cmd, cfg.Output, cred)
		},
	}

	cFlags.bind(cmd.Flags())
	return cmd
}

func newKeyCreateCmd() *cobra.Command {
	var cFlags clientFlagValues
	var user, grantsRaw, expires, defaultBucketType string
	var save bool

	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create an S3 access key pair",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			grantsVal, err := parseGrantsFlag(grantsRaw)
			if err != nil {
				return err
			}
			expAt, err := parseExpiresFlag(expires)
			if err != nil {
				return err
			}

			payload := map[string]any{
				"name":   args[0],
				"grants": grantsVal,
			}
			if strings.TrimSpace(user) != "" {
				payload["user"] = strings.TrimSpace(user)
			}
			if expAt != nil {
				payload["expires_at"] = *expAt
			}
			if cmd.Flags().Changed("default-bucket-type") && strings.TrimSpace(defaultBucketType) != "" {
				payload["default_bucket_type"] = strings.TrimSpace(defaultBucketType)
			}

			var resp apiCreateS3KeyResponse
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, "/snowy/api/v1/keys", payload, &resp); err != nil {
				return err
			}

			if save {
				profileName, err := saveKeyToActiveProfile(lookupEnv(cmd), cfg, resp.Credential.AccessKeyID, resp.SecretAccessKey)
				if err != nil {
					return err
				}
				if cfg.Output == OutputTable {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Saved S3 credentials to profile %q.\n", profileName)
				}
			}

			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, resp)
			}
			return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
				{"ACCESS_KEY", resp.Credential.AccessKeyID},
				{"SECRET_ACCESS_KEY", resp.SecretAccessKey},
				{"NAME", resp.Credential.Name},
				{"GRANTS", summarizeGrants(resp.Credential.Grants)},
				{"DEFAULT_BUCKET_TYPE", optionalString(resp.Credential.DefaultBucketType)},
				{"EXPIRES", FormatOptionalTimestamp(resp.Credential.ExpiresAt)},
				{"CREATED", FormatTimestamp(resp.Credential.CreatedAt)},
			})
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().StringVar(&user, "user", "", "Target principal username (admin only for other users)")
	cmd.Flags().StringVar(&grantsRaw, "grants", "inherit", "Key grants: 'inherit', JSON array, or 'bucket[/prefix]:action1,action2'")
	cmd.Flags().StringVar(&expires, "expires", "", "Optional expiration (RFC3339 or duration like 30d)")
	cmd.Flags().StringVar(&defaultBucketType, "default-bucket-type", "", "Default bucket type for S3 CreateBucket: cas, filetree, or memory")
	cmd.Flags().BoolVar(&save, "save", false, "Save the new access_key_id and secret_access_key into the active profile")
	return cmd
}

func newKeyUpdateCmd() *cobra.Command {
	var cFlags clientFlagValues
	var name, grantsRaw, expires, defaultBucketType string

	cmd := &cobra.Command{
		Use:   "update <key>",
		Short: "Update an S3 access key's metadata, grants, or expiration",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			payload := make(map[string]any)
			if cmd.Flags().Changed("name") {
				payload["name"] = strings.TrimSpace(name)
			}
			if cmd.Flags().Changed("grants") {
				g, err := parseGrantsFlag(grantsRaw)
				if err != nil {
					return err
				}
				payload["grants"] = g
			}
			if cmd.Flags().Changed("expires") {
				expAt, err := parseExpiresFlag(expires)
				if err != nil {
					return err
				}
				if expAt == nil {
					payload["expires_at"] = nil
				} else {
					payload["expires_at"] = *expAt
				}
			}
			if cmd.Flags().Changed("default-bucket-type") {
				if strings.TrimSpace(defaultBucketType) == "" {
					payload["default_bucket_type"] = nil
				} else {
					payload["default_bucket_type"] = strings.TrimSpace(defaultBucketType)
				}
			}
			if len(payload) == 0 {
				return errors.New("at least one of --name, --grants, --expires, or --default-bucket-type must be specified")
			}

			var cred apiS3Credential
			path := "/snowy/api/v1/keys/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodPatch, path, payload, &cred); err != nil {
				return err
			}
			return renderKeyDetail(cmd, cfg.Output, cred)
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().StringVar(&name, "name", "", "New key name")
	cmd.Flags().StringVar(&grantsRaw, "grants", "", "New grants: 'inherit', JSON array, or 'bucket[/prefix]:action1,action2'")
	cmd.Flags().StringVar(&expires, "expires", "", "New expiration (RFC3339, duration, or empty string to clear)")
	cmd.Flags().StringVar(&defaultBucketType, "default-bucket-type", "", "Default bucket type (cas, filetree, memory, or empty to clear)")
	return cmd
}

func newKeyDeleteCmd() *cobra.Command {
	var cFlags clientFlagValues
	var yes bool

	cmd := &cobra.Command{
		Use:   "delete <key>",
		Short: "Revoke and delete an S3 access key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Delete S3 key %q?", args[0])); err != nil {
				return err
			}
			path := "/snowy/api/v1/keys/" + url.PathEscape(args[0])
			if _, err := client.DoJSON(cmd.Context(), http.MethodDelete, path, nil, nil); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{"deleted": args[0]})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted key %s.\n", args[0])
			return err
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func newTokenCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Manage Control-Plane Bearer API tokens",
	}
	cmd.AddCommand(
		newTokenListCmd(),
		newTokenCreateCmd(),
		newTokenUpdateCmd(),
		newTokenDeleteCmd(),
	)
	return cmd
}

func newTokenListCmd() *cobra.Command {
	var cFlags clientFlagValues
	var user string

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List Control-Plane API tokens",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			path := "/snowy/api/v1/auth/tokens"
			if strings.TrimSpace(user) != "" {
				path += "?" + url.Values{"user": {strings.TrimSpace(user)}}.Encode()
			}
			var tokens []apiToken
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &tokens); err != nil {
				return err
			}
			if len(tokens) == 0 {
				return WriteEmptyList(cmd, cfg.Output, "tokens")
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, tokens)
			}
			rows := make([][]string, len(tokens))
			for i, t := range tokens {
				rows[i] = []string{
					t.TokenID,
					t.Name,
					FormatOptionalTimestamp(t.ExpiresAt),
					FormatOptionalTimestamp(t.LastUsedAt),
					FormatTimestamp(t.CreatedAt),
				}
			}
			return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), []string{"TOKEN_ID", "NAME", "EXPIRES", "LAST_USED", "CREATED"}, rows)
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().StringVar(&user, "user", "", "Target principal username (admin only for other users)")
	return cmd
}

func newTokenCreateCmd() *cobra.Command {
	var cFlags clientFlagValues
	var user, expires string

	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a Control-Plane Bearer API token",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			expAt, err := parseExpiresFlag(expires)
			if err != nil {
				return err
			}
			payload := map[string]any{"name": args[0]}
			if strings.TrimSpace(user) != "" {
				payload["user"] = strings.TrimSpace(user)
			}
			if expAt != nil {
				payload["expires_at"] = *expAt
			}
			var resp apiCreateTokenResponse
			if _, err := client.DoJSON(cmd.Context(), http.MethodPost, "/snowy/api/v1/auth/tokens", payload, &resp); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, resp)
			}
			return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
				{"TOKEN_ID", resp.TokenInfo.TokenID},
				{"NAME", resp.TokenInfo.Name},
				{"TOKEN", resp.Token},
				{"EXPIRES", FormatOptionalTimestamp(resp.TokenInfo.ExpiresAt)},
				{"CREATED", FormatTimestamp(resp.TokenInfo.CreatedAt)},
			})
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().StringVar(&user, "user", "", "Target principal username (admin only for other users)")
	cmd.Flags().StringVar(&expires, "expires", "", "Optional expiration (RFC3339 or duration like 30d)")
	return cmd
}

func newTokenUpdateCmd() *cobra.Command {
	var cFlags clientFlagValues
	var user, name, expires string

	cmd := &cobra.Command{
		Use:   "update <token>",
		Short: "Update a Control-Plane API token's name or expiration",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			payload := make(map[string]any)
			if cmd.Flags().Changed("name") {
				payload["name"] = strings.TrimSpace(name)
			}
			if cmd.Flags().Changed("expires") {
				expAt, err := parseExpiresFlag(expires)
				if err != nil {
					return err
				}
				if expAt == nil {
					payload["expires_at"] = nil
				} else {
					payload["expires_at"] = *expAt
				}
			}
			if len(payload) == 0 {
				return errors.New("at least one of --name or --expires must be specified")
			}

			path := "/snowy/api/v1/auth/tokens/" + url.PathEscape(args[0])
			if strings.TrimSpace(user) != "" {
				path += "?" + url.Values{"user": {strings.TrimSpace(user)}}.Encode()
			}
			var tok apiToken
			if _, err := client.DoJSON(cmd.Context(), http.MethodPatch, path, payload, &tok); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, tok)
			}
			return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
				{"TOKEN_ID", tok.TokenID},
				{"NAME", tok.Name},
				{"EXPIRES", FormatOptionalTimestamp(tok.ExpiresAt)},
				{"LAST_USED", FormatOptionalTimestamp(tok.LastUsedAt)},
				{"CREATED", FormatTimestamp(tok.CreatedAt)},
			})
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().StringVar(&user, "user", "", "Target principal username (admin only for other users)")
	cmd.Flags().StringVar(&name, "name", "", "New token name")
	cmd.Flags().StringVar(&expires, "expires", "", "New expiration (RFC3339, duration, or empty string to clear)")
	return cmd
}

func newTokenDeleteCmd() *cobra.Command {
	var cFlags clientFlagValues
	var user string
	var yes bool

	cmd := &cobra.Command{
		Use:   "delete <token>",
		Short: "Revoke and delete a Control-Plane API token",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd, &cFlags)
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Delete API token %q?", args[0])); err != nil {
				return err
			}
			path := "/snowy/api/v1/auth/tokens/" + url.PathEscape(args[0])
			if strings.TrimSpace(user) != "" {
				path += "?" + url.Values{"user": {strings.TrimSpace(user)}}.Encode()
			}
			if _, err := client.DoJSON(cmd.Context(), http.MethodDelete, path, nil, nil); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{"deleted": args[0]})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted token %s.\n", args[0])
			return err
		},
	}

	cFlags.bind(cmd.Flags())
	cmd.Flags().StringVar(&user, "user", "", "Target principal username (admin only for other users)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func parseGrantsFlag(raw string) (any, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "inherit" {
		return "inherit", nil
	}
	if strings.HasPrefix(s, "[") {
		var grants []apiCredentialGrant
		if err := json.Unmarshal([]byte(s), &grants); err != nil {
			return nil, fmt.Errorf("invalid --grants JSON: %w", err)
		}
		if len(grants) == 0 {
			return nil, errors.New("invalid --grants: grant list must not be empty")
		}
		return grants, nil
	}

	// Shorthand: "bucket[/prefix]:read,write;bucket2:list"
	var grants []apiCredentialGrant
	for entry := range strings.SplitSeq(s, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		target, actionsRaw, ok := strings.Cut(entry, ":")
		if !ok {
			return nil, fmt.Errorf("invalid --grants entry %q: expected 'inherit', JSON array, or 'bucket[/prefix]:actions'", entry)
		}
		bucket, prefix, _ := strings.Cut(strings.TrimSpace(target), "/")
		actions := parseCSV(actionsRaw)
		if bucket == "" || len(actions) == 0 {
			return nil, fmt.Errorf("invalid --grants entry %q: bucket and actions are required", entry)
		}
		grants = append(grants, apiCredentialGrant{
			Bucket:    bucket,
			KeyPrefix: prefix,
			Actions:   actions,
		})
	}
	if len(grants) == 0 {
		return nil, errors.New("invalid --grants: expected 'inherit', JSON array, or 'bucket[/prefix]:actions'")
	}
	return grants, nil
}

func summarizeGrants(grants any) string {
	if s, ok := grants.(string); ok {
		return s
	}
	raw, err := json.Marshal(grants)
	if err != nil {
		return fmt.Sprintf("%v", grants)
	}
	var parsed []apiCredentialGrant
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed) == 0 {
		return string(raw)
	}
	parts := make([]string, len(parsed))
	for i, g := range parsed {
		target := g.Bucket
		if g.KeyPrefix != "" {
			target += "/" + g.KeyPrefix
		}
		parts[i] = target + ":" + strings.Join(g.Actions, ",")
	}
	return strings.Join(parts, ";")
}

func saveKeyToActiveProfile(lookup envLookup, cfg ClientConfig, accessKeyID, secretAccessKey string) (string, error) {
	pf, err := LoadProfiles(lookup)
	if err != nil {
		return "", err
	}
	profileName := cfg.ProfileName
	if profileName == "" {
		profileName = pf.ActiveProfile
	}
	if profileName == "" {
		profileName = "default"
	}
	prof := pf.Profiles[profileName]
	if prof.Addr == "" && cfg.Addr != "" {
		prof.Addr = cfg.Addr
	}
	prof.AccessKeyID = accessKeyID
	prof.SecretAccessKey = secretAccessKey
	pf.Profiles[profileName] = prof
	if pf.ActiveProfile == "" {
		pf.ActiveProfile = profileName
	}
	if err := SaveProfiles(lookup, pf); err != nil {
		return "", err
	}
	return profileName, nil
}

func renderKeyDetail(cmd *cobra.Command, format OutputFormat, cred apiS3Credential) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, cred)
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
		{"ACCESS_KEY", cred.AccessKeyID},
		{"NAME", cred.Name},
		{"GRANTS", summarizeGrants(cred.Grants)},
		{"DEFAULT_BUCKET_TYPE", optionalString(cred.DefaultBucketType)},
		{"EXPIRES", FormatOptionalTimestamp(cred.ExpiresAt)},
		{"LAST_USED", FormatOptionalTimestamp(cred.LastUsedAt)},
		{"CREATED", FormatTimestamp(cred.CreatedAt)},
	})
}
