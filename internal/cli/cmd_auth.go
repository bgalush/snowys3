package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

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

type apiWhoamiAuth struct {
	Type  string    `json:"type" yaml:"type"`
	Token *apiToken `json:"token,omitempty" yaml:"token,omitempty"`
}

type apiWhoamiCapabilities struct {
	BucketsCreate      bool `json:"buckets_create" yaml:"buckets_create"`
	UsersList          bool `json:"users_list" yaml:"users_list"`
	UsersManage        bool `json:"users_manage" yaml:"users_manage"`
	KeysListAll        bool `json:"keys_list_all" yaml:"keys_list_all"`
	KeysManageOwn      bool `json:"keys_manage_own" yaml:"keys_manage_own"`
	KeysManageAll      bool `json:"keys_manage_all" yaml:"keys_manage_all"`
	TokensManageOwn    bool `json:"tokens_manage_own" yaml:"tokens_manage_own"`
	TokensManageAll    bool `json:"tokens_manage_all" yaml:"tokens_manage_all"`
	WebhooksView       bool `json:"webhooks_view" yaml:"webhooks_view"`
	WebhooksManage     bool `json:"webhooks_manage" yaml:"webhooks_manage"`
	WebhooksDeliveries bool `json:"webhooks_deliveries" yaml:"webhooks_deliveries"`
	BackupsManage      bool `json:"backups_manage" yaml:"backups_manage"`
	EncryptionRotate   bool `json:"encryption_rotate" yaml:"encryption_rotate"`
	MetricsView        bool `json:"metrics_view" yaml:"metrics_view"`
}

type apiWhoamiServerInfo struct {
	DefaultBucketType        string `json:"default_bucket_type" yaml:"default_bucket_type"`
	DefaultBucketMaxBytes    int64  `json:"default_bucket_max_bytes" yaml:"default_bucket_max_bytes"`
	DefaultBucketMaxObjects  int64  `json:"default_bucket_max_objects" yaml:"default_bucket_max_objects"`
	DefaultBlockPublicAccess bool   `json:"default_block_public_access" yaml:"default_block_public_access"`
	EncryptionAvailable      bool   `json:"encryption_available" yaml:"encryption_available"`
	DevMode                  bool   `json:"dev_mode" yaml:"dev_mode"`
}

type apiWhoamiResponse struct {
	User         apiUser               `json:"user" yaml:"user"`
	Auth         apiWhoamiAuth         `json:"auth" yaml:"auth"`
	Capabilities apiWhoamiCapabilities `json:"capabilities" yaml:"capabilities"`
	Server       apiWhoamiServerInfo   `json:"server" yaml:"server"`
}

type authSessionResponse struct {
	User      apiUser  `json:"user" yaml:"user"`
	Token     string   `json:"token" yaml:"token"`
	TokenInfo apiToken `json:"token_info" yaml:"token_info"`
}

type authSessionOutput struct {
	Status    string    `json:"status" yaml:"status"`
	User      apiUser   `json:"user" yaml:"user"`
	Profile   string    `json:"profile" yaml:"profile"`
	Addr      string    `json:"addr" yaml:"addr"`
	Token     string    `json:"token,omitempty" yaml:"token,omitempty"`
	TokenInfo *apiToken `json:"token_info,omitempty" yaml:"token_info,omitempty"`
}

type alreadyLoggedInResponse = authSessionOutput

type deviceStartRequest struct {
	TokenName   string `json:"token_name,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	ClientLabel string `json:"client_label,omitempty"`
}

type deviceStartResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

type devicePollStatusBody struct {
	Status   string `json:"status"`
	Interval int    `json:"interval"`
	Message  string `json:"message"`
}

type devicePollOutcome struct {
	pending    bool
	slowDown   bool
	interval   int
	retryAfter int
	session    authSessionResponse
}

type loginOptions struct {
	username      string
	password      string
	passwordStdin bool
	passwordFile  string
	tokenName     string
	expires       string
	profileName   string
	noSave        bool
	saveTLS       bool
	force         bool
	noBrowser     bool
}

const (
	defaultDevicePollSeconds = 2
	maxDevicePollBackoffSec  = 30
	maxCLISecretInputBytes   = 64 * 1024
)

// promptSecretFn allows tests to stub interactive TTY secret prompting without a PTY.
var promptSecretFn = promptSecret

func readSecretFromFile(flagName, path string, trimAllSpace bool) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", usageErrorf("%s path must not be empty", flagName)
	}
	f, err := os.Open(filepath.Clean(trimmed)) //nolint:gosec // G304: operator-supplied CLI secret file path
	if err != nil {
		return "", usageErrorf("read %s (%s): %v", flagName, path, err)
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxCLISecretInputBytes+1))
	_ = f.Close()
	defer clear(data)
	if readErr != nil {
		return "", usageErrorf("read %s (%s): %v", flagName, path, readErr)
	}
	if len(data) > maxCLISecretInputBytes {
		return "", usageErrorf("%s exceeds %s size limit", flagName, FormatIECBytes(maxCLISecretInputBytes))
	}
	val := strings.TrimRight(string(data), "\r\n")
	if trimAllSpace {
		val = strings.TrimSpace(val)
	}
	if val == "" {
		return "", usageErrorf("%s (%s) is empty", flagName, path)
	}
	return val, nil
}

func readSecretFromStdin(in io.Reader, flagName string) (string, error) {
	data, err := io.ReadAll(io.LimitReader(in, maxCLISecretInputBytes+1))
	defer clear(data)
	if err != nil {
		return "", usageErrorf("read %s: %v", flagName, err)
	}
	if len(data) > maxCLISecretInputBytes {
		return "", usageErrorf("%s exceeds %s size limit", flagName, FormatIECBytes(maxCLISecretInputBytes))
	}
	val := strings.TrimRight(string(data), "\r\n")
	if val == "" {
		return "", usageErrorf("%s received empty input", flagName)
	}
	return val, nil
}

func resolvePasswordInput(cmd *cobra.Command, password string, passwordStdin bool, passwordFile string) (string, bool, error) {
	fs := cmd.Flags()
	hasFlag := fs.Changed("password")
	hasStdin := passwordStdin
	hasFile := fs.Changed("password-file")

	count := 0
	if hasFlag {
		count++
	}
	if hasStdin {
		count++
	}
	if hasFile {
		count++
	}
	if count > 1 {
		return "", false, usageError("--password, --password-stdin, and --password-file are mutually exclusive")
	}
	if hasStdin {
		v, err := readSecretFromStdin(cmd.InOrStdin(), "--password-stdin")
		return v, err == nil, err
	}
	if hasFile {
		v, err := readSecretFromFile("--password-file", passwordFile, false)
		return v, err == nil, err
	}
	if hasFlag {
		return password, true, nil
	}
	return "", false, nil
}

func resolveSetupTokenInput(cmd *cobra.Command, setupToken, setupTokenFile string) (string, bool, error) {
	fs := cmd.Flags()
	hasFlag := fs.Changed("setup-token")
	hasFile := fs.Changed("setup-token-file")
	if hasFlag && hasFile {
		return "", false, usageError("--setup-token and --setup-token-file are mutually exclusive")
	}
	if hasFile {
		v, err := readSecretFromFile("--setup-token-file", setupTokenFile, true)
		return v, err == nil, err
	}
	if trimmed := strings.TrimSpace(setupToken); trimmed != "" {
		return trimmed, true, nil
	}
	return "", false, nil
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

type initOptions struct {
	setupToken     string
	setupTokenFile string
	username       string
	password       string
	passwordStdin  bool
	passwordFile   string
	noSave         bool
	saveTLS        bool
}

func newInitCmd() *cobra.Command {
	var opts initOptions

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Bootstrap a SnowyS3 server with the initial admin",
		Long: "Redeem a server's single-use setup token to create the initial human admin\n" +
			"account and mint a Control-Plane Bearer token.\n\n" +
			"Unless --no-save is passed, the address and minted token are saved into\n" +
			"profiles.yaml. One-off --ca-cert and --insecure flags are not persisted\n" +
			"unless --save-tls is also passed.",
		Example: "  # Bootstrap a freshly started server interactively\n" +
			"  snowy init --addr http://127.0.0.1:9000\n\n" +
			"  # Non-interactive bootstrap using secret files\n" +
			"  snowy init --addr https://s3.internal:9000 --profile prod --save-tls \\\n" +
			"    --ca-cert ./ca.pem --setup-token-file ./setup.tok --username admin --password-file ./admin.pass",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runInitCmd(cmd, opts)
		},
	}

	bindClientFlagsWithoutToken(cmd, false)
	cmd.Flags().StringVar(&opts.setupToken, "setup-token", "", "One-time server bootstrap setup token")
	cmd.Flags().StringVar(&opts.setupTokenFile, "setup-token-file", "", "Read bootstrap setup token from a file")
	cmd.Flags().StringVar(&opts.username, "username", "", "Initial admin username")
	cmd.Flags().StringVar(&opts.password, "password", "", "Initial admin password")
	cmd.Flags().BoolVar(&opts.passwordStdin, "password-stdin", false, "Read initial admin password from stdin")
	cmd.Flags().StringVar(&opts.passwordFile, "password-file", "", "Read initial admin password from a file")
	cmd.Flags().BoolVar(&opts.noSave, "no-save", false, "Do not save session token to profiles.yaml")
	cmd.Flags().BoolVar(&opts.saveTLS, "save-tls", false, "Persist --ca-cert and --insecure settings into profiles.yaml")
	registerNoFileFlagCompletions(cmd, "setup-token", "username", "password")
	_ = cmd.MarkFlagFilename("setup-token-file")
	_ = cmd.MarkFlagFilename("password-file")
	cmd.MarkFlagsMutuallyExclusive("setup-token", "setup-token-file")
	cmd.MarkFlagsMutuallyExclusive("password", "password-stdin", "password-file")
	return cmd
}

func runInitCmd(cmd *cobra.Command, opts initOptions) error {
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

	setupToken, hasSetupToken, err := resolveSetupTokenInput(cmd, opts.setupToken, opts.setupTokenFile)
	if err != nil {
		return err
	}
	if !hasSetupToken {
		setupToken, err = promptSecretFn(cmd, "Setup token")
		if err != nil {
			return usageError("--setup-token is required in non-interactive mode")
		}
	}

	username := strings.TrimSpace(opts.username)
	if username == "" {
		username, err = promptLine(cmd, "Admin username")
		if err != nil {
			return usageError("--username is required in non-interactive mode")
		}
	}

	password, hasPassword, err := resolvePasswordInput(cmd, opts.password, opts.passwordStdin, opts.passwordFile)
	if err != nil {
		return err
	}
	if !hasPassword || password == "" {
		password, err = promptSecretFn(cmd, "Admin password")
		if err != nil {
			return usageError("--password is required in non-interactive mode")
		}
	}

	cfg.Token = ""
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
	if !opts.noSave {
		if err := saveSessionProfile(lookupEnv(cmd), profileName, cfg, resp.Token, opts.saveTLS); err != nil {
			return err
		}
		savedProfile = profileName
	}
	return renderAuthSession(cmd, cfg.Output, cfg.Quiet, resp, cfg.Addr, savedProfile)
}

func newLoginCmd() *cobra.Command {
	var opts loginOptions

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate with SnowyS3 and save a session token",
		Long: "Authenticate a human principal to mint a Control-Plane Bearer token.\n\n" +
			"By default (without --username or --password), snowy uses the browser device\n" +
			"login flow. If the target profile already holds a valid token for the same\n" +
			"server address, snowy verifies it against the server and exits immediately unless\n" +
			"--force, --no-save, --token-name, or --expires is passed.\n\n" +
			"Pass --no-browser in headless, container, or SSH environments to print the\n" +
			"verification URL and one-time code without launching a local browser. Pass\n" +
			"--username and --password for direct scripted authentication.\n\n" +
			"Unless --no-save is passed, the server address and token are written to the\n" +
			"selected (or default) profile in profiles.yaml. One-off --ca-cert and --insecure\n" +
			"flags are not persisted unless --save-tls is passed.",
		Example: "  # Interactive browser login against a local server\n" +
			"  snowy login --addr http://127.0.0.1:9000\n\n" +
			"  # Headless or SSH device login without launching a local browser\n" +
			"  snowy login --addr https://s3.example --no-browser\n\n" +
			"  # Force a fresh token even when the active profile token is still valid\n" +
			"  snowy login --force\n\n" +
			"  # Mint a 24h CI token directly without modifying profiles.yaml\n" +
			"  snowy login --addr https://s3.example --username ci --password \"$PASS\" \\\n" +
			"    --token-name ci-run --expires 24h --no-save -q",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runLoginCmd(cmd, opts)
		},
	}

	bindClientFlagsWithoutToken(cmd, false)
	cmd.Flags().StringVar(&opts.username, "username", "", "Account username (uses direct password login)")
	cmd.Flags().StringVar(&opts.password, "password", "", "Account password (uses direct password login)")
	cmd.Flags().BoolVar(&opts.passwordStdin, "password-stdin", false, "Read account password from stdin (uses direct password login)")
	cmd.Flags().StringVar(&opts.passwordFile, "password-file", "", "Read account password from a file (uses direct password login)")
	cmd.Flags().StringVar(&opts.tokenName, "token-name", "", "Optional label for the minted API token")
	cmd.Flags().StringVar(&opts.expires, "expires", "", "Optional token expiration (RFC3339 or duration like 24h, 7d)")
	cmd.Flags().BoolVar(&opts.noSave, "no-save", false, "Do not save session token to profiles.yaml")
	cmd.Flags().BoolVar(&opts.saveTLS, "save-tls", false, "Persist --ca-cert and --insecure settings into profiles.yaml")
	cmd.Flags().BoolVar(&opts.force, "force", false, "Re-authenticate even when the profile already holds a valid token")
	cmd.Flags().BoolVar(&opts.noBrowser, "no-browser", false, "Print verification URL and code without launching a browser")
	registerNoFileFlagCompletions(cmd, "username", "password", "token-name", "expires")
	_ = cmd.MarkFlagFilename("password-file")
	cmd.MarkFlagsMutuallyExclusive("password", "password-stdin", "password-file")
	return cmd
}

func runLoginCmd(cmd *cobra.Command, opts loginOptions) error {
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
	opts.profileName = profileName
	opts.tokenName = strings.TrimSpace(opts.tokenName)
	opts.expires = strings.TrimSpace(opts.expires)

	if opts.tokenName != "" && !naming.ValidResourceSlug(opts.tokenName) {
		return usageErrorf("invalid --token-name %q: must match ^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$", opts.tokenName)
	}

	expAt, err := parseExpiresFlag(opts.expires)
	if err != nil {
		return usageError(err.Error())
	}

	directPassword := cmd.Flags().Changed("username") ||
		cmd.Flags().Changed("password") ||
		opts.passwordStdin ||
		cmd.Flags().Changed("password-file") ||
		strings.TrimSpace(opts.username) != "" ||
		opts.password != ""
	if directPassword {
		return runDirectPasswordLogin(cmd, cfg, opts, expAt)
	}
	return runDeviceLogin(cmd, cfg, opts, expAt)
}

func runDirectPasswordLogin(cmd *cobra.Command, cfg ClientConfig, opts loginOptions, expAt *string) error {
	username := opts.username
	password, hasPassword, err := resolvePasswordInput(cmd, opts.password, opts.passwordStdin, opts.passwordFile)
	if err != nil {
		return err
	}

	if strings.TrimSpace(username) == "" {
		username, err = promptLine(cmd, "Username")
		if err != nil {
			return usageError("--username is required in non-interactive mode")
		}
	}
	if !hasPassword || password == "" {
		password, err = promptSecretFn(cmd, "Password")
		if err != nil {
			return usageError("--password is required in non-interactive mode")
		}
	}

	unauthCfg := cfg
	unauthCfg.Token = ""
	client, err := NewControlPlaneClient(unauthCfg)
	if err != nil {
		return err
	}

	payload := map[string]any{
		"username": strings.TrimSpace(username),
		"password": password,
	}
	if opts.tokenName != "" {
		payload["token_name"] = opts.tokenName
	}
	if expAt != nil {
		payload["expires_at"] = *expAt
	}

	var resp authSessionResponse
	if _, err := client.DoJSON(cmd.Context(), http.MethodPost, "/snowy/api/v1/login", payload, &resp); err != nil {
		return err
	}

	savedProfile := ""
	if !opts.noSave {
		if err := saveSessionProfile(lookupEnv(cmd), opts.profileName, cfg, resp.Token, opts.saveTLS); err != nil {
			return err
		}
		savedProfile = opts.profileName
	}

	return renderAuthSession(cmd, cfg.Output, cfg.Quiet, resp, cfg.Addr, savedProfile)
}

func runDeviceLogin(cmd *cobra.Command, cfg ClientConfig, opts loginOptions, expAt *string) error {
	if cfg.Addr == "" {
		return usageError("server address is required: pass --addr, set SNOWY_ADDR, or configure a profile")
	}

	unauthCfg := cfg
	unauthCfg.Token = ""
	client, err := NewControlPlaneClient(unauthCfg)
	if err != nil {
		return err
	}

	if shouldTryLoginShortCircuit(opts) {
		handled, scErr := tryShortCircuitLogin(cmd, cfg, opts.profileName, opts.saveTLS)
		if scErr != nil {
			return scErr
		}
		if handled {
			return nil
		}
	}

	if !opts.noBrowser && !isInteractiveLoginInput(cmd) {
		return usageError("interactive browser login requires a TTY; pass --username/--password for scripted login or --no-browser to print a device login URL")
	}

	baseCtx := cmd.Context()
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, stop := signal.NotifyContext(baseCtx, os.Interrupt)
	defer stop()

	startResp, targetURL, err := startDeviceLogin(ctx, client, opts.tokenName, expAt)
	if err != nil {
		return err
	}

	prog := newTTYProgress(cmd, cfg.Output, cfg.Quiet)
	defer prog.Done()

	promptAndOpenDeviceBrowser(cmd, ctx, cfg.Addr, startResp, targetURL, opts.noBrowser, prog)

	resp, err := pollDeviceLogin(ctx, client, startResp, prog)
	prog.Done()
	if err != nil {
		return err
	}

	savedProfile := ""
	if !opts.noSave {
		if err := saveSessionProfile(lookupEnv(cmd), opts.profileName, cfg, resp.Token, opts.saveTLS); err != nil {
			return err
		}
		savedProfile = opts.profileName
	}

	return renderAuthSession(cmd, cfg.Output, cfg.Quiet, resp, cfg.Addr, savedProfile)
}

func shouldTryLoginShortCircuit(opts loginOptions) bool {
	return !opts.force && !opts.noSave && opts.tokenName == "" && opts.expires == ""
}

func tryShortCircuitLogin(cmd *cobra.Command, cfg ClientConfig, profileName string, saveTLS bool) (bool, error) {
	pf, err := LoadProfiles(lookupEnv(cmd))
	if err != nil {
		return false, err
	}
	prof, ok := pf.Profiles[profileName]
	if !ok {
		return false, nil
	}
	savedToken := strings.TrimSpace(prof.Token)
	savedAddr := strings.TrimRight(strings.TrimSpace(prof.Addr), "/")
	if savedToken == "" || savedAddr != cfg.Addr {
		return false, nil
	}

	probeCfg := cfg
	probeCfg.Token = savedToken
	probeClient, err := NewControlPlaneClient(probeCfg)
	if err != nil {
		return false, err
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	var whoami apiWhoamiResponse
	status, err := probeClient.DoJSON(ctx, http.MethodGet, "/snowy/api/v1/whoami", nil, &whoami)
	if err == nil {
		if saveTLS {
			if err := saveSessionProfile(lookupEnv(cmd), profileName, cfg, savedToken, true); err != nil {
				return false, err
			}
		}
		return true, renderAlreadyLoggedIn(cmd, cfg.Output, cfg.Quiet, whoami.User, savedToken, profileName, cfg.Addr)
	}
	if status == http.StatusUnauthorized {
		return false, nil
	}
	return false, err
}

func renderAlreadyLoggedIn(cmd *cobra.Command, format OutputFormat, quiet bool, user apiUser, token, profileName, addr string) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, authSessionOutput{
			Status:  "already_logged_in",
			User:    user,
			Profile: profileName,
			Addr:    addr,
		})
	}
	if quiet {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), token)
		return err
	}
	if err := WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), [][2]string{
		{"STATUS", "already_logged_in"},
		{"USER", user.Username},
		{"ROLE", user.Role},
		{"PROFILE", profileName},
		{"ADDR", addr},
	}); err != nil {
		return err
	}
	_, err := fmt.Fprintln(cmd.ErrOrStderr(), "Already logged in. Pass --force to re-authenticate.")
	return err
}

func startDeviceLogin(ctx context.Context, client *ControlPlaneClient, tokenName string, expAt *string) (deviceStartResponse, string, error) {
	req := deviceStartRequest{
		TokenName:   tokenName,
		ClientLabel: deviceClientLabel(),
	}
	if expAt != nil {
		req.ExpiresAt = *expAt
	}

	var resp deviceStartResponse
	status, err := client.DoJSON(ctx, http.MethodPost, "/snowy/api/v1/auth/device", req, &resp)
	if err != nil {
		return deviceStartResponse{}, "", err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return deviceStartResponse{}, "", fmt.Errorf("unexpected HTTP %d starting device login", status)
	}
	if strings.TrimSpace(resp.DeviceCode) == "" || strings.TrimSpace(resp.UserCode) == "" {
		return deviceStartResponse{}, "", errors.New("server returned incomplete device login challenge")
	}

	rawURL := strings.TrimSpace(resp.VerificationURIComplete)
	if rawURL == "" {
		rawURL = strings.TrimSpace(resp.VerificationURI)
	}
	targetURL, err := validateBrowserURL(rawURL)
	if err != nil {
		return deviceStartResponse{}, "", fmt.Errorf("server returned invalid verification URL: %w", err)
	}
	return resp, targetURL, nil
}

func formatDeviceExpiry(seconds int) string {
	if seconds <= 0 {
		return ""
	}
	d := time.Duration(seconds) * time.Second
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func formatDeviceWaitingMessage(expiresIn int) string {
	if expiry := formatDeviceExpiry(expiresIn); expiry != "" {
		return fmt.Sprintf("Waiting for browser approval (expires in %s)...", expiry)
	}
	return "Waiting for browser approval..."
}

func promptAndOpenDeviceBrowser(cmd *cobra.Command, ctx context.Context, serverAddr string, startResp deviceStartResponse, targetURL string, noBrowser bool, prog *ttyProgress) {
	errOut := cmd.ErrOrStderr()
	switch {
	case noBrowser:
		_, _ = fmt.Fprintln(errOut, "Open the following URL in your browser to complete login:")
		writeDeviceVerificationDetails(errOut, targetURL, startResp.UserCode)
	case isSSHSession(lookupEnv(cmd)):
		_, _ = fmt.Fprintln(errOut, "SSH session detected; open the URL in your local browser.")
		writeDeviceVerificationDetails(errOut, targetURL, startResp.UserCode)
	default:
		if ok, reason := checkAutoOpenDeviceURL(serverAddr, targetURL, startResp.UserCode); !ok {
			_, _ = fmt.Fprintf(errOut, "Skipping automatic browser launch (%s). Open the URL manually only if you trust it:\n", reason)
			writeDeviceVerificationDetails(errOut, targetURL, startResp.UserCode)
			break
		}
		_, _ = fmt.Fprintln(errOut, "Opening browser to complete login...")
		writeDeviceVerificationDetails(errOut, targetURL, startResp.UserCode)
		if err := openBrowser(ctx, targetURL); err != nil {
			_, _ = fmt.Fprintf(errOut, "Could not open browser automatically (%v). Open the URL above in your browser.\n", err)
		}
	}
	waitMsg := formatDeviceWaitingMessage(startResp.ExpiresIn)
	if prog.Enabled() {
		prog.ForceUpdate(waitMsg)
		return
	}
	_, _ = fmt.Fprintln(errOut, waitMsg)
}

func writeDeviceVerificationDetails(errOut io.Writer, targetURL, userCode string) {
	_, _ = fmt.Fprintf(errOut, "  Verification URL: %s\n", targetURL)
	_, _ = fmt.Fprintf(errOut, "  One-time code:    %s\n", userCode)
}

func pollDeviceLogin(ctx context.Context, client *ControlPlaneClient, startResp deviceStartResponse, prog *ttyProgress) (authSessionResponse, error) {
	intervalSec := startResp.Interval
	if intervalSec <= 0 {
		intervalSec = defaultDevicePollSeconds
	}
	var deadline time.Time
	if startResp.ExpiresIn > 0 {
		deadline = time.Now().Add(time.Duration(startResp.ExpiresIn) * time.Second)
	}
	updateProgress := func() {
		if !prog.Enabled() || deadline.IsZero() {
			return
		}
		rem := max(int(math.Ceil(time.Until(deadline).Seconds())), 0)
		prog.Update(formatDeviceWaitingMessage(rem))
	}

	for {
		if err := waitForDevicePoll(ctx, devicePollDuration(ctx, intervalSec)); err != nil {
			return authSessionResponse{}, fmt.Errorf("login canceled: %w", err)
		}

		outcome, err := doDeviceTokenPoll(ctx, client, startResp.DeviceCode)
		if err != nil {
			if ctx.Err() != nil {
				return authSessionResponse{}, fmt.Errorf("login canceled: %w", ctx.Err())
			}
			return authSessionResponse{}, err
		}

		if outcome.pending {
			if outcome.interval > 0 {
				intervalSec = outcome.interval
			}
			updateProgress()
			continue
		}
		if outcome.slowDown {
			intervalSec = nextSlowDownInterval(intervalSec, outcome.interval, outcome.retryAfter)
			updateProgress()
			continue
		}
		return outcome.session, nil
	}
}

func waitForDevicePoll(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func devicePollDuration(ctx context.Context, seconds int) time.Duration {
	if seconds <= 0 {
		seconds = defaultDevicePollSeconds
	}
	unit := time.Second
	if ctx != nil {
		if custom, ok := ctx.Value(devicePollUnitCtxKey{}).(time.Duration); ok && custom > 0 {
			unit = custom
		}
	}
	return time.Duration(seconds) * unit
}

func nextSlowDownInterval(currentSec, bodyInterval, retryAfterSec int) int {
	if currentSec <= 0 {
		currentSec = defaultDevicePollSeconds
	}
	suggested := max(bodyInterval, retryAfterSec)
	if suggested > currentSec {
		return suggested
	}
	next := currentSec + 2
	if next > maxDevicePollBackoffSec {
		return maxDevicePollBackoffSec
	}
	return next
}

func parseRetryAfterSeconds(raw string, now time.Time) int {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	if secs, err := strconv.Atoi(s); err == nil {
		if secs > 0 {
			return secs
		}
		return 0
	}
	if t, err := http.ParseTime(s); err == nil {
		delta := t.Sub(now)
		if delta <= 0 {
			return 0
		}
		secs := int(delta / time.Second)
		if delta%time.Second != 0 {
			secs++
		}
		return secs
	}
	return 0
}

func doDeviceTokenPoll(ctx context.Context, client *ControlPlaneClient, deviceCode string) (devicePollOutcome, error) {
	encoded, err := json.Marshal(map[string]string{"device_code": deviceCode})
	if err != nil {
		return devicePollOutcome{}, fmt.Errorf("encode device poll request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, client.baseURL+"/snowy/api/v1/auth/device/token", bytes.NewReader(encoded))
	if err != nil {
		return devicePollOutcome{}, fmt.Errorf("build device poll request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.httpClient.Do(req) //nolint:gosec // G704: operator-configured SnowyS3 server address
	if err != nil {
		return devicePollOutcome{}, fmt.Errorf("request POST /snowy/api/v1/auth/device/token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	return parseDeviceTokenPollResponse(resp)
}

func parseDeviceTokenPollResponse(resp *http.Response) (devicePollOutcome, error) {
	switch resp.StatusCode {
	case http.StatusOK:
		var session authSessionResponse
		if err := json.NewDecoder(resp.Body).Decode(&session); err != nil {
			return devicePollOutcome{}, fmt.Errorf("decode device login response: %w", err)
		}
		if strings.TrimSpace(session.Token) == "" {
			return devicePollOutcome{}, errors.New("server returned empty token in device login response")
		}
		return devicePollOutcome{session: session}, nil

	case http.StatusAccepted:
		body := decodeDevicePollStatus(resp.Body)
		return devicePollOutcome{pending: true, interval: body.Interval}, nil

	case http.StatusTooManyRequests:
		body := decodeDevicePollStatus(resp.Body)
		retryAfter := parseRetryAfterSeconds(resp.Header.Get("Retry-After"), time.Now())
		return devicePollOutcome{slowDown: true, interval: body.Interval, retryAfter: retryAfter}, nil

	case http.StatusForbidden:
		body := decodeDevicePollStatus(resp.Body)
		msg := strings.TrimSpace(body.Message)
		if msg == "" {
			msg = "device login request was denied"
		}
		return devicePollOutcome{}, &CLIError{
			ExitCode: ExitAuth,
			Code:     "forbidden",
			Status:   http.StatusForbidden,
			Message:  msg,
		}

	case http.StatusGone:
		body := decodeDevicePollStatus(resp.Body)
		msg := strings.TrimSpace(body.Message)
		if msg == "" {
			msg = "device login request expired; run 'snowy login' to try again"
		}
		return devicePollOutcome{}, &CLIError{
			ExitCode: ExitAuth,
			Code:     "expired",
			Status:   http.StatusGone,
			Message:  msg,
		}

	default:
		if resp.StatusCode >= 400 {
			return devicePollOutcome{}, decodeAPIError(resp)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		return devicePollOutcome{}, fmt.Errorf("unexpected HTTP %d from device token endpoint", resp.StatusCode)
	}
}

func decodeDevicePollStatus(r io.Reader) devicePollStatusBody {
	raw, _ := io.ReadAll(io.LimitReader(r, 1<<20))
	var body devicePollStatusBody
	_ = json.Unmarshal(raw, &body)
	return body
}

func newLogoutCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "logout",
		Short: "Revoke the active session token and clear it",
		Long: "Revoke the current Control-Plane Bearer token on the server and clear it from\n" +
			"the matching profile in profiles.yaml.",
		Example: "  snowy logout\n" +
			"  snowy logout --profile staging -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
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

func formatWhoamiTokenSummary(tok *apiToken) (string, string) {
	if tok == nil {
		return "-", "-"
	}
	label := strings.TrimSpace(tok.Name)
	if label == "" {
		label = strings.TrimSpace(tok.TokenID)
	}
	if label == "" {
		label = "-"
	}
	return label, FormatOptionalTimestamp(tok.ExpiresAt)
}

func newWhoamiCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "whoami",
		Short: "Show the currently authenticated SnowyS3 principal",
		Long:  "Fetch and display the principal record, active token metadata, capabilities, and server defaults for the current Control-Plane Bearer token.",
		Example: "  snowy whoami\n" +
			"  snowy whoami -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, client, err := authenticatedClient(cmd)
			if err != nil {
				return err
			}
			var whoami apiWhoamiResponse
			if _, err := client.DoJSON(cmd.Context(), http.MethodGet, "/snowy/api/v1/whoami", nil, &whoami); err != nil {
				return err
			}
			if cfg.Output != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), cfg.Output, whoami)
			}
			if cfg.Quiet {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), whoami.User.Username)
				return err
			}
			profileDisplay := cfg.ProfileName
			if profileDisplay == "" {
				profileDisplay = "-"
			}
			tokenDisplay, tokenExpires := formatWhoamiTokenSummary(whoami.Auth.Token)
			rows := append(userDetailRows(whoami.User),
				[2]string{"TOKEN", tokenDisplay},
				[2]string{"TOKEN_EXPIRES", tokenExpires},
				[2]string{"PROFILE", profileDisplay},
				[2]string{"ADDR", cfg.Addr},
			)
			return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), rows)
		},
	}

	bindClientFlags(cmd, false)
	return cmd
}

func newStatusCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show SnowyS3 server status and integrity summary",
		Long: "Inspect server health, version, bucket count, corruption totals,\n" +
			"background scrubber status, and audit sink health.",
		Example: "  snowy status\n" +
			"  snowy status --addr http://127.0.0.1:9000 -o json",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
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
			laravelVersion := status.LaravelVersion
			if laravelVersion == "" {
				laravelVersion = "-"
			}
			rows := [][2]string{
				{"STATUS", status.Status},
				{"VERSION", status.Version},
				{"LARAVEL_VERSION", laravelVersion},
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
				[2]string{"AUDIT_ENABLED", strconv.FormatBool(status.Audit.Enabled)},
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
		tokenInfo := resp.TokenInfo
		return WriteStructured(cmd.OutOrStdout(), format, authSessionOutput{
			Status:    "logged_in",
			User:      resp.User,
			Profile:   savedProfile,
			Addr:      addr,
			Token:     resp.Token,
			TokenInfo: &tokenInfo,
		})
	}
	if quiet {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), resp.Token)
		return err
	}
	profileDisplay := "(not saved)"
	if savedProfile != "" {
		profileDisplay = savedProfile
	}
	rows := [][2]string{
		{"USER", resp.User.Username},
		{"ROLE", resp.User.Role},
		{"TOKEN_ID", resp.TokenInfo.TokenID},
	}
	if savedProfile == "" {
		rows = append(rows, [2]string{"TOKEN", resp.Token})
	}
	rows = append(rows,
		[2]string{"EXPIRES", FormatOptionalTimestamp(resp.TokenInfo.ExpiresAt)},
		[2]string{"PROFILE", profileDisplay},
		[2]string{"ADDR", addr},
	)
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), rows)
}
