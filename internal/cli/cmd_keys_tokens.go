package cli

import (
	"encoding/json"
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
	Username          string  `json:"username,omitempty" yaml:"username,omitempty"`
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
		Long:  "Create, inspect, update, and revoke S3 SigV4 access keys for `snowy s3` and external S3 clients.",
		Example: "  snowy key list\n" +
			"  snowy key create cli --grants inherit --save\n" +
			"  snowy key create restic --grants 'backups/restic/:read,write,list;backups/restic/locks/:delete'",
	}
	bindClientFlags(cmd, true)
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
	var user string
	var all bool
	var pageFlags paginationFlags

	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List S3 access keys",
		Long: "List S3 access keys belonging to the current principal (or another user / all users when called by an admin or auditor).\n" +
			"Auto-paginates all pages by default; pass --limit or --cursor to fetch a single page.",
		Example: "  snowy key list\n" +
			"  snowy key list --all\n" +
			"  snowy key list --user deploy-bot --limit 25 -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			trimmedUser := strings.TrimSpace(user)
			if all && trimmedUser != "" {
				return usageError("--all cannot be combined with --user")
			}
			path := "/snowy/api/v1/keys"
			if all {
				path += "?all=true"
			} else if trimmedUser != "" {
				path += "?" + url.Values{"user": {trimmedUser}}.Encode()
			}
			page, singlePage, err := fetchControlPlaneList[apiS3Credential](cmd, client, path, &pageFlags)
			if err != nil {
				return err
			}
			return renderControlPlaneList(cmd, cfg, page, singlePage, "keys",
				func(k apiS3Credential) string { return k.AccessKeyID },
				func(keys []apiS3Credential) error {
					return renderKeyListTable(cmd, keys, all || hasMultipleKeyOwners(keys))
				},
			)
		},
	}

	cmd.Flags().StringVar(&user, "user", "", "Filter keys by owning username (admin/auditor only for other users)")
	cmd.Flags().BoolVar(&all, "all", false, "List keys across all users (admin/auditor only)")
	_ = cmd.RegisterFlagCompletionFunc("user", completeUsers)
	pageFlags.bind(cmd, "keys")
	return cmd
}

func newKeyGetCmd() *cobra.Command {
	var user string

	cmd := &cobra.Command{
		Use:   "get <access-key-id>",
		Short: "Show metadata for an S3 access key",
		Long:  "Show grants, default bucket type, and timestamps for an S3 access key by access key ID or per-user name.",
		Example: "  snowy key get SNOWYABC123\n" +
			"  snowy key get ci-key\n" +
			"  snowy key get ci-key --user deploy-bot -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeKeys),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			var cred apiS3Credential
			path := appendUserQuery("/snowy/api/v1/keys/"+url.PathEscape(args[0]), user)
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &cred); err != nil {
				return err
			}
			return renderKeyDetail(cmd, cfg.Output, cfg.Quiet, cred, true)
		},
	}

	cmd.Flags().StringVar(&user, "user", "", "Target principal username when resolving by key name (admin/auditor only for other users)")
	_ = cmd.RegisterFlagCompletionFunc("user", completeUsers)
	return cmd
}

func newKeyCreateCmd() *cobra.Command {
	var user, grantsRaw, expires, defaultBucketType string
	var save bool

	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create an S3 access key pair",
		Long: "Mint a new S3 access key pair and print the secret access key once.\n" +
			"Pass --save to store the new access key and secret key into the active profile for `snowy s3`.",
		Example: "  # Mint an inherited key and save it into the active profile\n" +
			"  snowy key create cli --save\n\n" +
			"  # Mint a prefix-scoped key expiring in 30 days\n" +
			"  snowy key create backup-bot --user deploy-bot --grants 'backups/:read,write,list' --expires 30d",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			grantsVal, err := parseGrantsFlag(grantsRaw)
			if err != nil {
				return err
			}
			expAt, err := parseExpiresFlag(expires)
			if err != nil {
				return usageError(err.Error())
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
				if cfg.Output == OutputTable && !cfg.Quiet {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Saved S3 credentials to profile %q.\n", profileName)
				}
			}

			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, resp)
			}
			if cfg.Quiet {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\n", resp.Credential.AccessKeyID, resp.SecretAccessKey)
				return err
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

	cmd.Flags().StringVar(&user, "user", "", "Target principal username (admin only for other users)")
	cmd.Flags().StringVar(&grantsRaw, "grants", "inherit", "Key grants: 'inherit', JSON array, or 'bucket[/prefix]:action1,action2'")
	cmd.Flags().StringVar(&expires, "expires", "", "Optional expiration (RFC3339 or duration like 30d)")
	cmd.Flags().StringVar(&defaultBucketType, "default-bucket-type", "", "Default bucket type for S3 CreateBucket: cas, filetree, or memory")
	cmd.Flags().BoolVar(&save, "save", false, "Save the new access_key_id and secret_access_key into the active profile")
	_ = cmd.RegisterFlagCompletionFunc("user", completeUsers)
	_ = cmd.RegisterFlagCompletionFunc("grants", completeKeyGrants)
	_ = cmd.RegisterFlagCompletionFunc("expires", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("default-bucket-type", completeBucketTypes)
	return cmd
}

func newKeyUpdateCmd() *cobra.Command {
	var user, name, grantsRaw, expires, defaultBucketType string
	var clearExpires, clearDefaultBucketType bool

	cmd := &cobra.Command{
		Use:   "update <access-key-id>",
		Short: "Update an S3 access key's metadata, grants, or expiration",
		Long:  "Update an S3 access key's label, capability grants, expiration, or default bucket type by access key ID or per-user name.",
		Example: "  snowy key update SNOWYABC123 --grants 'docs/:read,list'\n" +
			"  snowy key update ci-key --expires 90d --default-bucket-type filetree\n" +
			"  snowy key update ci-key --clear-expires --clear-default-bucket-type",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeKeys),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			payload, err := buildKeyUpdatePayload(cmd, name, grantsRaw, expires, defaultBucketType, clearExpires, clearDefaultBucketType)
			if err != nil {
				return err
			}

			var cred apiS3Credential
			path := appendUserQuery("/snowy/api/v1/keys/"+url.PathEscape(args[0]), user)
			if _, err := client.DoJSON(cmd.Context(), http.MethodPatch, path, payload, &cred); err != nil {
				return err
			}
			return renderKeyDetail(cmd, cfg.Output, cfg.Quiet, cred, false)
		},
	}

	cmd.Flags().StringVar(&user, "user", "", "Target principal username when resolving by key name (admin only for other users)")
	cmd.Flags().StringVar(&name, "name", "", "New key name")
	cmd.Flags().StringVar(&grantsRaw, "grants", "", "New grants: 'inherit', JSON array, or 'bucket[/prefix]:action1,action2'")
	cmd.Flags().StringVar(&expires, "expires", "", "New expiration (RFC3339 or duration like 30d)")
	cmd.Flags().BoolVar(&clearExpires, "clear-expires", false, "Clear expiration so the key does not expire")
	cmd.Flags().StringVar(&defaultBucketType, "default-bucket-type", "", "Default bucket type: cas, filetree, or memory")
	cmd.Flags().BoolVar(&clearDefaultBucketType, "clear-default-bucket-type", false, "Clear default bucket type override")
	_ = cmd.RegisterFlagCompletionFunc("user", completeUsers)
	_ = cmd.RegisterFlagCompletionFunc("name", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("grants", completeKeyGrants)
	_ = cmd.RegisterFlagCompletionFunc("expires", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("default-bucket-type", completeBucketTypes)
	return cmd
}

func newKeyDeleteCmd() *cobra.Command {
	var user string
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <access-key-id>",
		Aliases: []string{"rm"},
		Short:   "Revoke and delete an S3 access key",
		Long:    "Permanently revoke and delete an S3 access key pair by access key ID or per-user name.",
		Example: "  snowy key delete SNOWYABC123 -y\n" +
			"  snowy key rm ci-key --user deploy-bot -y -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeKeys),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Delete S3 key %q?", args[0])); err != nil {
				return err
			}
			path := appendUserQuery("/snowy/api/v1/keys/"+url.PathEscape(args[0]), user)
			if _, err := client.DoJSON(cmd.Context(), http.MethodDelete, path, nil, nil); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{"deleted": true, "key": args[0]})
			}
			if cfg.Quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted key %s.\n", args[0])
			return err
		},
	}

	cmd.Flags().StringVar(&user, "user", "", "Target principal username when resolving by key name (admin only for other users)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	_ = cmd.RegisterFlagCompletionFunc("user", completeUsers)
	return cmd
}

func newTokenCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Manage Control-Plane Bearer API tokens",
		Long:  "List, inspect, mint, update, and revoke Control-Plane Bearer API tokens.",
		Example: "  snowy token list\n" +
			"  snowy token create automation --expires 30d\n" +
			"  snowy token get tok_abc123",
	}
	bindClientFlags(cmd, true)
	cmd.PersistentFlags().String("user", "", "Target principal username (admin only for other users)")
	_ = cmd.RegisterFlagCompletionFunc("user", completeUsers)
	cmd.AddCommand(
		newTokenListCmd(),
		newTokenGetCmd(),
		newTokenCreateCmd(),
		newTokenUpdateCmd(),
		newTokenDeleteCmd(),
	)
	return cmd
}

func tokenUserFlag(cmd *cobra.Command) string {
	if f := lookupCmdFlagAny(cmd, "user"); f != nil {
		return f.Value.String()
	}
	return ""
}

func newTokenListCmd() *cobra.Command {
	var pageFlags paginationFlags

	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List Control-Plane API tokens",
		Long: "List Control-Plane Bearer API tokens belonging to the current principal (or another user for admins).\n" +
			"Auto-paginates all pages by default; pass --limit or --cursor to fetch a single page.",
		Example: "  snowy token list\n" +
			"  snowy token list --user deploy-bot --limit 25 -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			path := "/snowy/api/v1/auth/tokens"
			if u := strings.TrimSpace(tokenUserFlag(cmd)); u != "" {
				path += "?" + url.Values{"user": {u}}.Encode()
			}
			page, singlePage, err := fetchControlPlaneList[apiToken](cmd, client, path, &pageFlags)
			if err != nil {
				return err
			}
			return renderControlPlaneList(cmd, cfg, page, singlePage, "tokens",
				func(t apiToken) string { return t.TokenID },
				func(tokens []apiToken) error {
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
			)
		},
	}

	pageFlags.bind(cmd, "tokens")
	return cmd
}

func newTokenGetCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "get <token-id>",
		Short: "Show metadata for a Control-Plane API token",
		Long:  "Show a Control-Plane Bearer API token's label, expiration, and last-used timestamps by token ID or name.",
		Example: "  snowy token get tok_abc123\n" +
			"  snowy token get tok_abc123 --user deploy-bot -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeTokens),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			path := "/snowy/api/v1/auth/tokens/" + url.PathEscape(args[0])
			if u := strings.TrimSpace(tokenUserFlag(cmd)); u != "" {
				path += "?" + url.Values{"user": {u}}.Encode()
			}
			var tok apiToken
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, path, nil, &tok); err != nil {
				return err
			}
			return renderTokenDetail(cmd, cfg.Output, cfg.Quiet, tok, true)
		},
	}

	return cmd
}

func newTokenCreateCmd() *cobra.Command {
	var expires string

	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a Control-Plane Bearer API token",
		Long:  "Mint a new Control-Plane Bearer API token and print the raw token secret once.",
		Example: "  snowy token create deploy-ci --expires 30d\n" +
			"  snowy token create svc-token --user deploy-bot -q",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			expAt, err := parseExpiresFlag(expires)
			if err != nil {
				return usageError(err.Error())
			}
			payload := map[string]any{"name": args[0]}
			if u := strings.TrimSpace(tokenUserFlag(cmd)); u != "" {
				payload["user"] = u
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
			if cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), resp.Token)
				return err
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

	cmd.Flags().StringVar(&expires, "expires", "", "Optional expiration (RFC3339 or duration like 30d)")
	_ = cmd.RegisterFlagCompletionFunc("expires", cobra.NoFileCompletions)
	return cmd
}

func newTokenUpdateCmd() *cobra.Command {
	var name, expires string
	var clearExpires bool

	cmd := &cobra.Command{
		Use:   "update <token-id>",
		Short: "Update a Control-Plane API token's name or expiration",
		Long:  "Rename a Control-Plane API token or update/clear its expiration timestamp by token ID or name.",
		Example: "  snowy token update tok_abc123 --name nightly-backup\n" +
			"  snowy token update tok_abc123 --expires 90d\n" +
			"  snowy token update tok_abc123 --clear-expires",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeTokens),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			if clearExpires && cmd.Flags().Changed("expires") {
				return usageError("--clear-expires cannot be combined with --expires")
			}
			payload := make(map[string]any)
			if cmd.Flags().Changed("name") {
				payload["name"] = strings.TrimSpace(name)
			}
			if clearExpires {
				payload["expires_at"] = nil
			} else if cmd.Flags().Changed("expires") {
				expAt, err := parseRequiredExpiresFlag(expires)
				if err != nil {
					return err
				}
				payload["expires_at"] = expAt
			}
			if len(payload) == 0 {
				return usageError("at least one of --name, --expires, or --clear-expires must be specified")
			}

			path := appendUserQuery("/snowy/api/v1/auth/tokens/"+url.PathEscape(args[0]), tokenUserFlag(cmd))
			var tok apiToken
			if _, err := client.DoJSON(cmd.Context(), http.MethodPatch, path, payload, &tok); err != nil {
				return err
			}
			return renderTokenDetail(cmd, cfg.Output, cfg.Quiet, tok, false)
		},
	}

	cmd.Flags().StringVar(&name, "name", "", "New token name")
	cmd.Flags().StringVar(&expires, "expires", "", "New expiration (RFC3339 or duration like 30d)")
	cmd.Flags().BoolVar(&clearExpires, "clear-expires", false, "Clear expiration so the token does not expire")
	_ = cmd.RegisterFlagCompletionFunc("name", cobra.NoFileCompletions)
	_ = cmd.RegisterFlagCompletionFunc("expires", cobra.NoFileCompletions)
	return cmd
}

func newTokenDeleteCmd() *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:     "delete <token-id>",
		Aliases: []string{"rm"},
		Short:   "Revoke and delete a Control-Plane API token",
		Long:    "Permanently revoke a Control-Plane Bearer API token by token ID or name.",
		Example: "  snowy token delete tok_abc123 -y\n" +
			"  snowy token rm tok_abc123 --user deploy-bot -y",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSingleArg(completeTokens),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			if err := ConfirmDestructive(cmd, yes, fmt.Sprintf("Delete API token %q?", args[0])); err != nil {
				return err
			}
			path := "/snowy/api/v1/auth/tokens/" + url.PathEscape(args[0])
			if u := strings.TrimSpace(tokenUserFlag(cmd)); u != "" {
				path += "?" + url.Values{"user": {u}}.Encode()
			}
			if _, err := client.DoJSON(cmd.Context(), http.MethodDelete, path, nil, nil); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, map[string]any{"deleted": true, "token": args[0]})
			}
			if cfg.Quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted token %s.\n", args[0])
			return err
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm deletion without interactive prompt")
	return cmd
}

func renderTokenDetail(cmd *cobra.Command, format OutputFormat, quiet bool, tok apiToken, printIDOnQuiet bool) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, tok)
	}
	if quiet {
		if printIDOnQuiet {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), tok.TokenID)
			return err
		}
		return nil
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
		{"TOKEN_ID", tok.TokenID},
		{"NAME", tok.Name},
		{"EXPIRES", FormatOptionalTimestamp(tok.ExpiresAt)},
		{"LAST_USED", FormatOptionalTimestamp(tok.LastUsedAt)},
		{"CREATED", FormatTimestamp(tok.CreatedAt)},
		{"UPDATED", FormatTimestamp(tok.UpdatedAt)},
	})
}

func parseGrantsFlag(raw string) (any, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "inherit" {
		return "inherit", nil
	}
	if strings.HasPrefix(s, "[") {
		var grants []apiCredentialGrant
		if err := json.Unmarshal([]byte(s), &grants); err != nil {
			return nil, usageErrorf("invalid --grants JSON: %v", err)
		}
		if len(grants) == 0 {
			return nil, usageError("invalid --grants: grant list must not be empty")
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
			return nil, usageErrorf("invalid --grants entry %q: expected 'inherit', JSON array, or 'bucket[/prefix]:actions'", entry)
		}
		bucket, prefix, _ := strings.Cut(strings.TrimSpace(target), "/")
		actions := parseCSV(actionsRaw)
		if bucket == "" || len(actions) == 0 {
			return nil, usageErrorf("invalid --grants entry %q: bucket and actions are required", entry)
		}
		grants = append(grants, apiCredentialGrant{
			Bucket:    bucket,
			KeyPrefix: prefix,
			Actions:   actions,
		})
	}
	if len(grants) == 0 {
		return nil, usageError("invalid --grants: expected 'inherit', JSON array, or 'bucket[/prefix]:actions'")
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

func appendUserQuery(path, user string) string {
	trimmed := strings.TrimSpace(user)
	if trimmed == "" {
		return path
	}
	return path + "?" + url.Values{"user": {trimmed}}.Encode()
}

func parseRequiredExpiresFlag(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", usageError("--expires must not be empty; use --clear-expires to clear expiration")
	}
	expAt, err := parseExpiresFlag(raw)
	if err != nil {
		return "", usageError(err.Error())
	}
	if expAt == nil {
		return "", usageError("--expires must not be empty; use --clear-expires to clear expiration")
	}
	return *expAt, nil
}

func buildKeyUpdatePayload(
	cmd *cobra.Command,
	name, grantsRaw, expires, defaultBucketType string,
	clearExpires, clearDefaultBucketType bool,
) (map[string]any, error) {
	if clearExpires && cmd.Flags().Changed("expires") {
		return nil, usageError("--clear-expires cannot be combined with --expires")
	}
	if clearDefaultBucketType && cmd.Flags().Changed("default-bucket-type") {
		return nil, usageError("--clear-default-bucket-type cannot be combined with --default-bucket-type")
	}

	payload := make(map[string]any)
	if cmd.Flags().Changed("name") {
		payload["name"] = strings.TrimSpace(name)
	}
	if cmd.Flags().Changed("grants") {
		g, err := parseGrantsFlag(grantsRaw)
		if err != nil {
			return nil, err
		}
		payload["grants"] = g
	}
	if clearExpires {
		payload["expires_at"] = nil
	} else if cmd.Flags().Changed("expires") {
		expAt, err := parseRequiredExpiresFlag(expires)
		if err != nil {
			return nil, err
		}
		payload["expires_at"] = expAt
	}
	if clearDefaultBucketType {
		payload["default_bucket_type"] = nil
	} else if cmd.Flags().Changed("default-bucket-type") {
		trimmed := strings.TrimSpace(defaultBucketType)
		if trimmed == "" {
			return nil, usageError("--default-bucket-type must not be empty; use --clear-default-bucket-type to clear it")
		}
		payload["default_bucket_type"] = trimmed
	}
	if len(payload) == 0 {
		return nil, usageError("at least one of --name, --grants, --expires, --clear-expires, --default-bucket-type, or --clear-default-bucket-type must be specified")
	}
	return payload, nil
}

func hasMultipleKeyOwners(keys []apiS3Credential) bool {
	if len(keys) <= 1 {
		return false
	}
	firstID := keys[0].UserID
	firstName := keys[0].Username
	for _, k := range keys[1:] {
		if k.UserID != firstID || k.Username != firstName {
			return true
		}
	}
	return false
}

func renderKeyListTable(cmd *cobra.Command, keys []apiS3Credential, showUser bool) error {
	headers := []string{"ACCESS_KEY", "NAME", "GRANTS", "EXPIRES", "LAST_USED", "CREATED"}
	if showUser {
		headers = []string{"ACCESS_KEY", "USER", "NAME", "GRANTS", "EXPIRES", "LAST_USED", "CREATED"}
	}
	rows := make([][]string, len(keys))
	for i, k := range keys {
		if showUser {
			owner := k.Username
			if owner == "" {
				owner = "-"
			}
			rows[i] = []string{
				k.AccessKeyID,
				owner,
				k.Name,
				summarizeGrants(k.Grants),
				FormatOptionalTimestamp(k.ExpiresAt),
				FormatOptionalTimestamp(k.LastUsedAt),
				FormatTimestamp(k.CreatedAt),
			}
			continue
		}
		rows[i] = []string{
			k.AccessKeyID,
			k.Name,
			summarizeGrants(k.Grants),
			FormatOptionalTimestamp(k.ExpiresAt),
			FormatOptionalTimestamp(k.LastUsedAt),
			FormatTimestamp(k.CreatedAt),
		}
	}
	return WriteTable(cmd.OutOrStdout(), lookupEnv(cmd), headers, rows)
}

func renderKeyDetail(cmd *cobra.Command, format OutputFormat, quiet bool, cred apiS3Credential, printIDOnQuiet bool) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, cred)
	}
	if quiet {
		if printIDOnQuiet {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), cred.AccessKeyID)
			return err
		}
		return nil
	}
	pairs := [][2]string{
		{"ACCESS_KEY", cred.AccessKeyID},
	}
	if cred.Username != "" {
		pairs = append(pairs, [2]string{"USER", cred.Username})
	}
	pairs = append(pairs,
		[2]string{"NAME", cred.Name},
		[2]string{"GRANTS", summarizeGrants(cred.Grants)},
		[2]string{"DEFAULT_BUCKET_TYPE", optionalString(cred.DefaultBucketType)},
		[2]string{"EXPIRES", FormatOptionalTimestamp(cred.ExpiresAt)},
		[2]string{"LAST_USED", FormatOptionalTimestamp(cred.LastUsedAt)},
		[2]string{"CREATED", FormatTimestamp(cred.CreatedAt)},
		[2]string{"UPDATED", FormatTimestamp(cred.UpdatedAt)},
	)
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), pairs)
}
