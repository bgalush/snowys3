package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"gopkg.in/yaml.v3"

	"github.com/bgalush/snowys3/internal/naming"
)

// ProfilesFile represents the on-disk schema of $XDG_CONFIG_HOME/snowy/profiles.yaml.
type ProfilesFile struct {
	ActiveProfile string             `yaml:"active_profile" json:"active_profile"`
	Profiles      map[string]Profile `yaml:"profiles" json:"profiles"`
}

// Profile stores connection and credential settings for a named SnowyS3 server profile.
type Profile struct {
	Addr            string `yaml:"addr,omitempty" json:"addr,omitempty"`
	Token           string `yaml:"token,omitempty" json:"token,omitempty"`
	AccessKeyID     string `yaml:"access_key_id,omitempty" json:"access_key_id,omitempty"`
	SecretAccessKey string `yaml:"secret_access_key,omitempty" json:"secret_access_key,omitempty"`
	SessionToken    string `yaml:"session_token,omitempty" json:"session_token,omitempty"`
	CACert          string `yaml:"ca_cert,omitempty" json:"ca_cert,omitempty"`
	Insecure        bool   `yaml:"insecure,omitempty" json:"insecure,omitempty"`
}

// ClientConfig holds resolved connection, authentication, TLS, and output settings
// for remote Control-Plane commands.
type ClientConfig struct {
	ProfileName string
	Addr        string
	Token       string
	CACert      string
	Insecure    bool
	Output      OutputFormat
	Quiet       bool
}

type clientFlagValues struct {
	addr     string
	token    string
	profile  string
	caCert   string
	insecure bool
	output   string
	quiet    bool
}

const (
	flagDescAddr     = "SnowyS3 server base URL (SNOWY_ADDR)"
	flagDescProfile  = "Named profile from profiles.yaml (SNOWY_PROFILE)"
	flagDescCACert   = "Path to custom CA certificate PEM file (SNOWY_CA_CERT)"
	flagDescInsecure = "Skip TLS certificate verification (SNOWY_INSECURE)"
	flagDescOutput   = "Output format: table, json, or yaml (SNOWY_OUTPUT)"
	flagDescQuiet    = "Suppress non-essential output (SNOWY_QUIET)"
	flagDescToken    = "Control-Plane Bearer API token (SNOWY_TOKEN)"
)

func (f *clientFlagValues) bindConnectionAndOutput(fs *pflag.FlagSet) {
	fs.StringVar(&f.addr, "addr", "", flagDescAddr)
	fs.StringVar(&f.profile, "profile", "", flagDescProfile)
	fs.StringVar(&f.caCert, "ca-cert", "", flagDescCACert)
	fs.BoolVar(&f.insecure, "insecure", false, flagDescInsecure)
	fs.StringVarP(&f.output, "output", "o", "", flagDescOutput)
	fs.BoolVarP(&f.quiet, "quiet", "q", false, flagDescQuiet)
}

func (f *clientFlagValues) bind(fs *pflag.FlagSet) {
	f.bindConnectionAndOutput(fs)
	fs.StringVar(&f.token, "token", "", flagDescToken)
}

func markCACertFlagFilename(cmd *cobra.Command, persistent bool) {
	if persistent {
		_ = cmd.MarkPersistentFlagFilename("ca-cert", "pem", "crt", "cer")
		return
	}
	_ = cmd.MarkFlagFilename("ca-cert", "pem", "crt", "cer")
}

func bindClientFlags(cmd *cobra.Command, persistent bool) {
	var flags clientFlagValues
	fs := cmd.Flags()
	if persistent {
		fs = cmd.PersistentFlags()
	}
	flags.bind(fs)
	_ = cmd.RegisterFlagCompletionFunc("profile", completeProfileNames)
	_ = cmd.RegisterFlagCompletionFunc("output", completeOutputFormats)
	registerNoFileFlagCompletions(cmd, "addr", "token")
	markCACertFlagFilename(cmd, persistent)
}

func bindClientFlagsWithoutToken(cmd *cobra.Command, persistent bool) {
	var flags clientFlagValues
	fs := cmd.Flags()
	if persistent {
		fs = cmd.PersistentFlags()
	}
	flags.bindConnectionAndOutput(fs)
	_ = cmd.RegisterFlagCompletionFunc("profile", completeProfileNames)
	_ = cmd.RegisterFlagCompletionFunc("output", completeOutputFormats)
	registerNoFileFlagCompletions(cmd, "addr")
	markCACertFlagFilename(cmd, persistent)
}

func lookupCmdFlagAny(cmd *cobra.Command, name string) *pflag.Flag {
	if cmd == nil {
		return nil
	}
	if f := cmd.Flags().Lookup(name); f != nil {
		return f
	}
	return cmd.InheritedFlags().Lookup(name)
}

func resolveClientConfigFromCmd(cmd *cobra.Command, allowMissingProfile bool) (ClientConfig, error) {
	return resolveClientConfigFromCmdWithFormats(cmd, allowMissingProfile)
}

// ResolveClientConfigWithFormats resolves remote client settings from cmd while permitting
// additional output formats beyond table/json/yaml (e.g. OutputXML) without bypassing FlagSet.Changed.
func ResolveClientConfigWithFormats(cmd *cobra.Command, extraFormats ...OutputFormat) (ClientConfig, error) {
	return resolveClientConfigFromCmdWithFormats(cmd, false, extraFormats...)
}

func resolveClientConfigFromCmdWithFormats(cmd *cobra.Command, allowMissingProfile bool, extraFormats ...OutputFormat) (ClientConfig, error) {
	fs := cmd.Flags()
	str := func(name string) string {
		if f := lookupCmdFlagAny(cmd, name); f != nil {
			return f.Value.String()
		}
		return ""
	}
	boolVal := func(name string) bool {
		if f := lookupCmdFlagAny(cmd, name); f != nil {
			return strings.EqualFold(f.Value.String(), "true")
		}
		return false
	}
	flags := clientFlagValues{
		addr:     str("addr"),
		token:    str("token"),
		profile:  str("profile"),
		caCert:   str("ca-cert"),
		insecure: boolVal("insecure"),
		output:   str("output"),
		quiet:    boolVal("quiet"),
	}
	return resolveClientConfig(fs, &flags, lookupEnv(cmd), allowMissingProfile, extraFormats...)
}

// ProfilesPath resolves the path to profiles.yaml using SNOWY_PROFILES_FILE,
// XDG_CONFIG_HOME, or HOME.
// Passing lookup == nil selects the host process environment (os.LookupEnv) and
// permits fallback to os.UserConfigDir(). Passing any non-nil lookup selects an
// isolated environment that fails cleanly instead of falling back to the host
// user's config directory when none of those env vars are set.
func ProfilesPath(lookup envLookup) (string, error) {
	allowHostFallback := lookup == nil
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if custom, ok := lookup("SNOWY_PROFILES_FILE"); ok && strings.TrimSpace(custom) != "" {
		return filepath.Clean(strings.TrimSpace(custom)), nil
	}
	if xdg, ok := lookup("XDG_CONFIG_HOME"); ok && strings.TrimSpace(xdg) != "" {
		return filepath.Join(strings.TrimSpace(xdg), "snowy", "profiles.yaml"), nil
	}
	if home, ok := lookup("HOME"); ok && strings.TrimSpace(home) != "" {
		return filepath.Join(strings.TrimSpace(home), ".config", "snowy", "profiles.yaml"), nil
	}
	if !allowHostFallback {
		return "", errors.New("resolve config directory: neither XDG_CONFIG_HOME nor HOME is set in isolated environment")
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve config directory: %w", err)
	}
	return filepath.Join(cfgDir, "snowy", "profiles.yaml"), nil
}

// LoadProfiles reads and validates profiles.yaml. A missing file returns an empty ProfilesFile.
func LoadProfiles(lookup envLookup) (ProfilesFile, error) {
	path, err := ProfilesPath(lookup)
	if err != nil {
		return ProfilesFile{}, err
	}
	data, err := os.ReadFile(filepath.Clean(path)) //nolint:gosec // G304: user config path
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ProfilesFile{Profiles: make(map[string]Profile)}, nil
		}
		return ProfilesFile{}, fmt.Errorf("read profiles file %s: %w", path, err)
	}

	var pf ProfilesFile
	if err := yaml.Unmarshal(data, &pf); err != nil {
		return ProfilesFile{}, fmt.Errorf("parse profiles file %s: %w", path, err)
	}
	if pf.Profiles == nil {
		pf.Profiles = make(map[string]Profile)
	}
	if err := validateProfilesFile(pf); err != nil {
		return ProfilesFile{}, fmt.Errorf("invalid profiles file %s: %w", path, err)
	}
	return pf, nil
}

// SaveProfiles validates and atomically writes profiles.yaml with 0700 dir and 0600 file permissions.
func SaveProfiles(lookup envLookup, pf ProfilesFile) error {
	if pf.Profiles == nil {
		pf.Profiles = make(map[string]Profile)
	}
	if err := validateProfilesFile(pf); err != nil {
		return err
	}

	path, err := ProfilesPath(lookup)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: directory requires 0700 owner-only permissions per spec
		return fmt.Errorf("chmod config directory %s: %w", dir, err)
	}

	raw, err := yaml.Marshal(&pf)
	if err != nil {
		return fmt.Errorf("encode profiles yaml: %w", err)
	}

	return writeFileAtomic(path, raw, 0o600)
}

func validateProfilesFile(pf ProfilesFile) error {
	for name := range pf.Profiles {
		if !naming.ValidResourceSlug(name) {
			return fmt.Errorf("invalid profile name %q: must match ^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$", name)
		}
	}
	if pf.ActiveProfile != "" && !naming.ValidResourceSlug(pf.ActiveProfile) {
		return fmt.Errorf("invalid active_profile %q: must match ^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$", pf.ActiveProfile)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".profiles-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename profiles file: %w", err)
	}
	cleanup = false
	return nil
}

// ResolveClientConfig resolves remote client settings in strict precedence:
// (1) CLI flags, (2) SNOWY_* env vars, (3) active profile in profiles.yaml.
func ResolveClientConfig(fs *pflag.FlagSet, flags *clientFlagValues, lookup envLookup, allowMissingProfile bool) (ClientConfig, error) {
	return resolveClientConfig(fs, flags, lookup, allowMissingProfile)
}

func resolveClientConfig(fs *pflag.FlagSet, flags *clientFlagValues, lookup envLookup, allowMissingProfile bool, extraFormats ...OutputFormat) (ClientConfig, error) {
	profileLookup := lookup
	if lookup == nil {
		lookup = os.LookupEnv
	}

	profileName, profileExplicit := pickFlagOrEnv(fs, lookup, "profile", "SNOWY_PROFILE", flags.profile)
	var prof Profile
	if !profileExplicit || profileName != "" {
		pf, err := LoadProfiles(profileLookup)
		if err != nil {
			return ClientConfig{}, err
		}
		if !profileExplicit {
			profileName = pf.ActiveProfile
		}
		if profileName != "" && !naming.ValidResourceSlug(profileName) {
			return ClientConfig{}, usageErrorf("invalid profile name %q", profileName)
		}
		if profileName != "" {
			var ok bool
			prof, ok = pf.Profiles[profileName]
			if !ok && profileExplicit && !allowMissingProfile {
				return ClientConfig{}, profileNotFoundError(profileName, pf.Profiles)
			}
		}
	}

	addr := pickClientString(fs, lookup, "addr", "SNOWY_ADDR", flags.addr, prof.Addr)
	token := pickClientString(fs, lookup, "token", "SNOWY_TOKEN", flags.token, prof.Token)
	caCert := pickClientString(fs, lookup, "ca-cert", "SNOWY_CA_CERT", flags.caCert, prof.CACert)
	insecure, err := pickClientBool(fs, lookup, "insecure", "SNOWY_INSECURE", flags.insecure, prof.Insecure)
	if err != nil {
		return ClientConfig{}, usageError(err.Error())
	}
	quiet, err := pickClientBool(fs, lookup, "quiet", "SNOWY_QUIET", flags.quiet, false)
	if err != nil {
		return ClientConfig{}, usageError(err.Error())
	}

	rawOut := pickClientString(fs, lookup, "output", "SNOWY_OUTPUT", flags.output, string(OutputTable))
	outFmt, err := ParseOutputFormatWithExtras(rawOut, extraFormats...)
	if err != nil {
		return ClientConfig{}, err
	}

	return ClientConfig{
		ProfileName: profileName,
		Addr:        strings.TrimRight(strings.TrimSpace(addr), "/"),
		Token:       strings.TrimSpace(token),
		CACert:      strings.TrimSpace(caCert),
		Insecure:    insecure,
		Output:      outFmt,
		Quiet:       quiet,
	}, nil
}

// resolveCmdQuiet resolves -q/--quiet with SNOWY_QUIET fallback for commands
// that do not go through ResolveClientConfig.
func resolveCmdQuiet(cmd *cobra.Command) (bool, error) {
	if cmd != nil {
		if f := lookupCmdFlagAny(cmd, "quiet"); f != nil && f.Changed {
			return strings.EqualFold(f.Value.String(), "true"), nil
		}
	}
	lookup := lookupEnv(cmd)
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if v, ok := lookup("SNOWY_QUIET"); ok && strings.TrimSpace(v) != "" {
		b, err := parseBoolValue("SNOWY_QUIET", v)
		if err != nil {
			return false, usageError(err.Error())
		}
		return b, nil
	}
	return false, nil
}

// loadProfileForS3 loads the explicit or active profile from profiles.yaml into S3ClientConfig.
func loadProfileForS3(profileName string, lookup func(string) (string, bool)) (S3ClientConfig, error) {
	pf, err := LoadProfiles(lookup)
	if err != nil {
		return S3ClientConfig{}, err
	}

	name := strings.TrimSpace(profileName)
	explicit := name != ""
	if name == "" {
		name = pf.ActiveProfile
	}
	if name == "" {
		return S3ClientConfig{}, nil
	}
	if !naming.ValidResourceSlug(name) {
		return S3ClientConfig{}, usageErrorf("invalid profile name %q", name)
	}

	prof, ok := pf.Profiles[name]
	if !ok {
		if explicit {
			return S3ClientConfig{}, profileNotFoundError(name, pf.Profiles)
		}
		return S3ClientConfig{}, nil
	}

	return S3ClientConfig{
		Addr:            prof.Addr,
		AccessKeyID:     prof.AccessKeyID,
		SecretAccessKey: prof.SecretAccessKey,
		SessionToken:    prof.SessionToken,
		CACert:          prof.CACert,
		Insecure:        prof.Insecure,
	}, nil
}

func pickFlagOrEnv(fs *pflag.FlagSet, lookup envLookup, flagName, envName, flagVal string) (string, bool) {
	if fs != nil && fs.Changed(flagName) {
		return strings.TrimSpace(flagVal), true
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if v, ok := lookup(envName); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v), true
	}
	return "", false
}

func pickClientString(fs *pflag.FlagSet, lookup envLookup, flagName, envName, flagVal, fallback string) string {
	if v, ok := pickFlagOrEnv(fs, lookup, flagName, envName, flagVal); ok {
		return v
	}
	return fallback
}

func pickClientBool(fs *pflag.FlagSet, lookup envLookup, flagName, envName string, flagVal, fallback bool) (bool, error) {
	if fs != nil && fs.Changed(flagName) {
		return flagVal, nil
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if v, ok := lookup(envName); ok && strings.TrimSpace(v) != "" {
		return parseBoolValue(envName, v)
	}
	return fallback, nil
}

func profileNotFoundError(name string, profiles map[string]Profile) error {
	if suggestion := suggestProfileName(name, profiles); suggestion != "" {
		return notFoundErrorf("profile %q not found. Did you mean %q?", name, suggestion)
	}
	return notFoundErrorf("profile %q not found", name)
}

// suggestProfileName returns the closest configured profile name to target within a
// small Levenshtein edit distance (<= 2 or <= len/2), or "" when none is close enough.
func suggestProfileName(target string, profiles map[string]Profile) string {
	target = strings.TrimSpace(target)
	if target == "" || len(profiles) == 0 {
		return ""
	}
	bestName := ""
	bestDist := -1
	for name := range profiles {
		if name == "" {
			continue
		}
		dist := levenshteinDistance(target, name)
		limit := max(2, min(len(target), len(name))/2)
		if len(target) <= 2 && len(name) <= 2 {
			limit = 1
		}
		if dist > limit {
			continue
		}
		if bestDist < 0 || dist < bestDist || (dist == bestDist && name < bestName) {
			bestDist = dist
			bestName = name
		}
	}
	return bestName
}

func levenshteinDistance(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i, ca := range ra {
		curr[0] = i + 1
		for j, cb := range rb {
			cost := 1
			if ca == cb {
				cost = 0
			}
			delCost := prev[j+1] + 1
			insCost := curr[j] + 1
			subCost := prev[j] + cost
			curr[j+1] = min(delCost, insCost, subCost)
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}
