package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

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
}

type clientFlagValues struct {
	addr     string
	token    string
	profile  string
	caCert   string
	insecure bool
	output   string
}

func (f *clientFlagValues) bind(fs *pflag.FlagSet) {
	fs.StringVar(&f.addr, "addr", "", "SnowyS3 server base URL (SNOWY_ADDR)")
	fs.StringVar(&f.token, "token", "", "Control-Plane Bearer API token (SNOWY_TOKEN)")
	fs.StringVar(&f.profile, "profile", "", "Named profile from profiles.yaml (SNOWY_PROFILE)")
	fs.StringVar(&f.caCert, "ca-cert", "", "Path to custom CA certificate PEM file (SNOWY_CA_CERT)")
	fs.BoolVar(&f.insecure, "insecure", false, "Skip TLS certificate verification (SNOWY_INSECURE)")
	fs.StringVarP(&f.output, "output", "o", "", "Output format: table, json, or yaml (SNOWY_OUTPUT)")
}

// ProfilesPath resolves the path to profiles.yaml using XDG_CONFIG_HOME or HOME.
// Passing lookup == nil selects the host process environment (os.LookupEnv) and
// permits fallback to os.UserConfigDir(). Passing any non-nil lookup selects an
// isolated environment that fails cleanly instead of falling back to the host
// user's config directory when neither XDG_CONFIG_HOME nor HOME is set.
func ProfilesPath(lookup envLookup) (string, error) {
	allowHostFallback := lookup == nil
	if lookup == nil {
		lookup = os.LookupEnv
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
	pf, err := LoadProfiles(lookup)
	if err != nil {
		return ClientConfig{}, err
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}

	profileName, profileExplicit := pickFlagOrEnv(fs, lookup, "profile", "SNOWY_PROFILE", flags.profile)
	if profileName == "" {
		profileName = pf.ActiveProfile
	}
	if profileName != "" && !naming.ValidResourceSlug(profileName) {
		return ClientConfig{}, fmt.Errorf("invalid profile name %q", profileName)
	}

	var prof Profile
	if profileName != "" {
		var ok bool
		prof, ok = pf.Profiles[profileName]
		if !ok && profileExplicit && !allowMissingProfile {
			return ClientConfig{}, fmt.Errorf("profile %q not found", profileName)
		}
	}

	addr := pickClientString(fs, lookup, "addr", "SNOWY_ADDR", flags.addr, prof.Addr)
	token := pickClientString(fs, lookup, "token", "SNOWY_TOKEN", flags.token, prof.Token)
	caCert := pickClientString(fs, lookup, "ca-cert", "SNOWY_CA_CERT", flags.caCert, prof.CACert)
	insecure, err := pickClientBool(fs, lookup, "insecure", "SNOWY_INSECURE", flags.insecure, prof.Insecure)
	if err != nil {
		return ClientConfig{}, err
	}

	rawOut := pickClientString(fs, lookup, "output", "SNOWY_OUTPUT", flags.output, string(OutputTable))
	outFmt, err := ParseOutputFormat(rawOut)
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
	}, nil
}

// ResolveProfileForS3 resolves endpoint, S3 credentials, and TLS settings for `snowy s3`
// in precedence: (1) CLI flags, (2) SNOWY_* / AWS_* env vars, (3) active profile in profiles.yaml.
func ResolveProfileForS3(flags *pflag.FlagSet, lookupEnv func(string) (string, bool)) (addr, accessKeyID, secretAccessKey, sessionToken, caCert string, insecure bool, err error) {
	pf, err := LoadProfiles(lookupEnv)
	if err != nil {
		return "", "", "", "", "", false, err
	}
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}

	profileFlag := flagStringValue(flags, "profile")
	profileName, profileExplicit := pickFlagOrEnv(flags, lookupEnv, "profile", "SNOWY_PROFILE", profileFlag)
	if profileName == "" {
		profileName = pf.ActiveProfile
	}
	if profileName != "" && !naming.ValidResourceSlug(profileName) {
		return "", "", "", "", "", false, fmt.Errorf("invalid profile name %q", profileName)
	}

	var prof Profile
	if profileName != "" {
		var ok bool
		prof, ok = pf.Profiles[profileName]
		if !ok && profileExplicit {
			return "", "", "", "", "", false, fmt.Errorf("profile %q not found", profileName)
		}
	}

	addr = strings.TrimRight(strings.TrimSpace(pickClientString(flags, lookupEnv, "addr", "SNOWY_ADDR", flagStringValue(flags, "addr"), prof.Addr)), "/")
	caCert = strings.TrimSpace(pickClientString(flags, lookupEnv, "ca-cert", "SNOWY_CA_CERT", flagStringValue(flags, "ca-cert"), prof.CACert))
	insecure, err = pickClientBool(flags, lookupEnv, "insecure", "SNOWY_INSECURE", flagBoolValue(flags, "insecure"), prof.Insecure)
	if err != nil {
		return "", "", "", "", "", false, err
	}

	accessKeyID = pickEnvPair(lookupEnv, "SNOWY_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID", prof.AccessKeyID)
	secretAccessKey = pickEnvPair(lookupEnv, "SNOWY_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY", prof.SecretAccessKey)
	sessionToken = pickEnvPair(lookupEnv, "SNOWY_SESSION_TOKEN", "AWS_SESSION_TOKEN", prof.SessionToken)
	if flags != nil && flags.Changed("access-key") {
		accessKeyID = strings.TrimSpace(flagStringValue(flags, "access-key"))
	}
	if flags != nil && flags.Changed("secret-key") {
		secretAccessKey = strings.TrimSpace(flagStringValue(flags, "secret-key"))
	}

	return addr, accessKeyID, secretAccessKey, sessionToken, caCert, insecure, nil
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
		return S3ClientConfig{}, fmt.Errorf("invalid profile name %q", name)
	}

	prof, ok := pf.Profiles[name]
	if !ok {
		if explicit {
			return S3ClientConfig{}, fmt.Errorf("profile %q not found", name)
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

func pickEnvPair(lookup envLookup, primary, secondary, fallback string) string {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if v, ok := lookup(primary); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if v, ok := lookup(secondary); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return strings.TrimSpace(fallback)
}

func flagStringValue(fs *pflag.FlagSet, name string) string {
	if fs == nil {
		return ""
	}
	v, err := fs.GetString(name)
	if err != nil {
		return ""
	}
	return v
}

func flagBoolValue(fs *pflag.FlagSet, name string) bool {
	if fs == nil {
		return false
	}
	v, err := fs.GetBool(name)
	if err != nil {
		return false
	}
	return v
}
