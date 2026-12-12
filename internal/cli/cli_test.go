package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/server"
)

func TestParsers(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		in   string
		want int64
	}{
		{"0", 0}, {"1024", 1024}, {"512MiB", 512 << 20},
		{"1GiB", 1 << 30}, {"2GB", 2_000_000_000}, {"64KiB", 64 << 10},
	} {
		if got, err := ParseByteSize(tc.in); err != nil || got != tc.want {
			t.Errorf("ParseByteSize(%q) = (%d, %v), want (%d, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "-1", "10XB", "abc", "9999999999PiB"} {
		if _, err := ParseByteSize(bad); err == nil {
			t.Errorf("ParseByteSize(%q) unexpectedly succeeded", bad)
		}
	}

	for _, tc := range []struct {
		in   string
		want time.Duration
	}{
		{"0", 0}, {"168h", 168 * time.Hour}, {"7d", 7 * 24 * time.Hour},
		{"1d12h", 36 * time.Hour}, {"15m", 15 * time.Minute},
	} {
		if got, err := ParseDuration(tc.in); err != nil || got != tc.want {
			t.Errorf("ParseDuration(%q) = (%v, %v), want (%v, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "-5m", "d", "1d2d", "nope"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Errorf("ParseDuration(%q) unexpectedly succeeded", bad)
		}
	}

	if rate, err := ParseByteRate("100MiB/min"); err != nil || rate.Bytes != 100<<20 || rate.Per != time.Minute {
		t.Fatalf("ParseByteRate(100MiB/min) = (%+v, %v)", rate, err)
	}
	if rateZero, err := ParseByteRate("0"); err != nil || rateZero.Bytes != 0 || rateZero.Per != 0 {
		t.Fatalf("ParseByteRate(0) = (%+v, %v)", rateZero, err)
	}
	if _, err := ParseByteRate("100MiB"); err == nil {
		t.Error("expected error for byte rate missing /unit")
	}
}

func assertDefaultServeConfig(t *testing.T, cfg ServeConfig) {
	t.Helper()
	if cfg.HTTP.ListenAddr != "127.0.0.1:9000" || cfg.Dev ||
		cfg.Storage.DataDir != "./data" || cfg.Storage.DefaultBucketType != "cas" ||
		cfg.Maintenance.WorkerConcurrency != 4 || !cfg.Security.AllowMemberBucketCreate ||
		!cfg.Security.DefaultBlockPublicAccess || cfg.HTTP.HSTSMaxAge == nil || *cfg.HTTP.HSTSMaxAge != DefaultHSTSMaxAge ||
		cfg.HTTP.ShutdownTimeout != 10*time.Second || cfg.HTTP.ShutdownBackupTimeout != 10*time.Second ||
		cfg.Storage.MemoryMaxBytes != 512<<20 || cfg.Storage.DiskMaxBytes != 0 || cfg.Storage.DiskMinFreeBytes != 1<<30 ||
		cfg.Storage.DefaultBucketMaxBytes != 0 || cfg.Storage.DefaultBucketMaxObjects != 0 ||
		cfg.Storage.MultipartTTL != 168*time.Hour || cfg.Maintenance.ScrubberInterval != 24*time.Hour ||
		cfg.ScrubberBudget.Bytes != 100<<20 || cfg.ScrubberBudget.Per != time.Minute ||
		cfg.Maintenance.BackupInterval != 24*time.Hour || cfg.Maintenance.BackupRetention != 7 ||
		cfg.Telemetry.MetricsPublic || cfg.HTTP.WebsiteDomain != "" || len(cfg.HTTP.WebsiteCustomDomains) != 0 ||
		!slices.Equal(cfg.HTTP.WebsiteCompression, []string{"zstd", "gzip"}) ||
		cfg.HTTP.WebsiteCompressionMinBytes == nil || *cfg.HTTP.WebsiteCompressionMinBytes != server.DefaultWebsiteCompressionMinBytes ||
		!slices.Equal(cfg.HTTP.TrustedProxies, []string{"127.0.0.1/8", "::1/128"}) {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestServeConfigDefaultsAndPrecedence(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	secretFile := filepath.Join(tmp, "secret.txt")
	passFile := filepath.Join(tmp, "pass.txt")
	if err := os.WriteFile(secretFile, []byte("  super-secret-value-at-least-32-chars!! \n"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}
	if err := os.WriteFile(passFile, []byte("hunter2-secret\n"), 0o600); err != nil {
		t.Fatalf("write pass file: %v", err)
	}

	// 1. Documented defaults.
	cfg, err := parseServeFlags(t, nil, map[string]string{})
	if err != nil {
		t.Fatalf("defaults ResolveServeConfig: %v", err)
	}
	assertDefaultServeConfig(t, cfg)

	// 2. Env vars (including --dev switching bucket type to memory, *_FILE, website, PAB).
	cfg, err = parseServeFlags(t, nil, map[string]string{
		"SNOWY_SERVER_DEV":                           "true",
		"SNOWY_SERVER_DB_DIR":                        "/nvme/db",
		"SNOWY_SERVER_MASTER_KEY_FILE":               secretFile,
		"SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME":      "admin",
		"SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE": passFile,
		"SNOWY_SERVER_MULTIPART_TTL":                 "7d",
		"SNOWY_SERVER_METRICS_PUBLIC":                "true",
		"SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS":   "false",
		"SNOWY_SERVER_WEBSITE_DOMAIN":                "sites.example.test",
		"SNOWY_SERVER_WEBSITE_CUSTOM_DOMAINS":        "docs.example.test, www.example.test",
	})
	if err != nil {
		t.Fatalf("env ResolveServeConfig: %v", err)
	}
	if !cfg.Dev || cfg.Storage.DefaultBucketType != "memory" || cfg.Storage.DBDir != "/nvme/db" ||
		cfg.Security.SecretKey != "super-secret-value-at-least-32-chars!!" ||
		cfg.Security.BootstrapAdminPassword != "hunter2-secret" ||
		cfg.Storage.MultipartTTL != 7*24*time.Hour || !cfg.Telemetry.MetricsPublic ||
		cfg.Security.DefaultBlockPublicAccess || cfg.HTTP.WebsiteDomain != "sites.example.test" ||
		!slices.Equal(cfg.HTTP.WebsiteCustomDomains, []string{"docs.example.test", "www.example.test"}) {
		t.Fatalf("unexpected env config: %+v", cfg)
	}

	// 3. Strict precedence: flag > ENV > ENV_FILE > default.
	cfg, err = parseServeFlags(t, []string{
		"--listen=:8080",
		"--allow-member-bucket-create=false",
		"--default-block-public-access=false",
		"--master-key=flag-secret",
		"--watch", "photos",
		"--allowed-hosts=nas.local,192.168.1.50",
		"--website-domain=pages.local",
		"--website-custom-domains=blog.local",
	}, map[string]string{
		"SNOWY_SERVER_LISTEN":                      "127.0.0.1:9999",
		"SNOWY_SERVER_DEV":                         "true",
		"SNOWY_SERVER_DEFAULT_BUCKET_TYPE":         "cas",
		"SNOWY_SERVER_ALLOW_MEMBER_BUCKET_CREATE":  "true",
		"SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS": "true",
		"SNOWY_SERVER_MASTER_KEY":                  "env-secret",
		"SNOWY_SERVER_MASTER_KEY_FILE":             "/nonexistent/ignored-because-flag-wins",
		"SNOWY_SERVER_TRUSTED_PROXIES":             "",
		"SNOWY_SERVER_WEBSITE_DOMAIN":              "sites.example.test",
		"SNOWY_SERVER_WEBSITE_CUSTOM_DOMAINS":      "docs.example.test",
	})
	if err != nil {
		t.Fatalf("precedence ResolveServeConfig: %v", err)
	}
	if cfg.HTTP.ListenAddr != ":8080" || cfg.Security.AllowMemberBucketCreate ||
		cfg.Security.DefaultBlockPublicAccess || cfg.Security.SecretKey != "flag-secret" ||
		cfg.Storage.DefaultBucketType != "cas" || cfg.Maintenance.Watch != "photos" ||
		cfg.HTTP.WebsiteDomain != "pages.local" || !slices.Equal(cfg.HTTP.WebsiteCustomDomains, []string{"blog.local"}) ||
		!slices.Equal(cfg.HTTP.AllowedHosts, []string{"nas.local", "192.168.1.50"}) ||
		cfg.HTTP.TrustedProxies == nil || len(cfg.HTTP.TrustedProxies) != 0 {
		t.Fatalf("precedence failed: %+v", cfg)
	}

	// 4. --watch wildcard & CSV deduplication + empty --trusted-proxies="".
	if cfgWatch, err := parseServeFlags(t, []string{"--watch", "*", "--trusted-proxies="}, map[string]string{}); err != nil || cfgWatch.Maintenance.Watch != "*" || len(cfgWatch.HTTP.TrustedProxies) != 0 {
		t.Fatalf("watch-all config = (%+v, %v)", cfgWatch, err)
	}
	if cfgCSV, err := parseServeFlags(t, []string{"--watch", "photos, media, photos"}, map[string]string{}); err != nil || cfgCSV.Maintenance.Watch != "photos,media" {
		t.Fatalf("watch CSV config = (%+v, %v)", cfgCSV, err)
	}
}

func TestServeConfigValidationFailures(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		args []string
		env  map[string]string
	}{
		{"invalid bucket type", []string{"--default-bucket-type=bogus"}, nil},
		{"zero worker concurrency", []string{"--worker-concurrency=0"}, nil},
		{"missing master key file", nil, map[string]string{"SNOWY_SERVER_MASTER_KEY_FILE": "/nonexistent/secret"}},
		{"mutually exclusive master key flags", []string{"--master-key=abc", "--master-key-file=/tmp/k"}, nil},
		{"mutually exclusive bootstrap password flags", []string{"--bootstrap-admin-username=admin", "--bootstrap-admin-password=supersecret", "--bootstrap-admin-password-file=/tmp/p"}, nil},
		{"negative hsts max age", []string{"--hsts-max-age=-1"}, nil},
		{"zero shutdown timeout", []string{"--shutdown-timeout=0"}, nil},
		{"zero shutdown backup timeout", []string{"--shutdown-backup-timeout=0"}, nil},
		{"legacy SNOWY_SERVER_SECRET_KEY rejected", nil, map[string]string{"SNOWY_SERVER_SECRET_KEY": "old-secret-do-not-leak"}},
		{"legacy SNOWY_SERVER_SECRET_KEY_FILE rejected", nil, map[string]string{"SNOWY_SERVER_SECRET_KEY_FILE": "/etc/snowy/key"}},
		{"legacy SNOWY_SERVER_PREVIOUS_SECRET_KEYS rejected", nil, map[string]string{"SNOWY_SERVER_PREVIOUS_SECRET_KEYS": "old-prev"}},
		{"legacy SNOWY_SERVER_PREVIOUS_SECRET_KEYS_FILE rejected", nil, map[string]string{"SNOWY_SERVER_PREVIOUS_SECRET_KEYS_FILE": "/etc/snowy/prev"}},
		{"invalid memory size", []string{"--memory-max-bytes=0"}, nil},
		{"invalid multipart ttl", []string{"--multipart-ttl=0"}, nil},
		{"mismatched tls cert only", []string{"--tls-cert=/tmp/a.pem"}, nil},
		{"mismatched bootstrap username only", []string{"--bootstrap-admin-username=admin"}, nil},
		{"invalid bootstrap username slug", []string{"--bootstrap-admin-username=Admin_Bad", "--bootstrap-admin-password=secret-pass"}, nil},
		{"short bootstrap password", []string{"--bootstrap-admin-username=admin", "--bootstrap-admin-password=short77"}, nil},
		{"short multibyte bootstrap password", []string{"--bootstrap-admin-username=admin", "--bootstrap-admin-password=éééé"}, nil},
		{"invalid trusted proxy", []string{"--trusted-proxies=not-a-cidr"}, nil},
		{"invalid public url", []string{"--public-url=ftp://example.com"}, nil},
		{"overlapping public url subdomain of s3 domain", []string{"--public-url=https://console.s3.example.test", "--s3-domain=s3.example.test"}, nil},
		{"website-domain collides with s3-domain", []string{"--s3-domain=s3.example.test", "--website-domain=s3.example.test"}, nil},
		{"website-domain collides with public-url", []string{"--public-url=https://sites.example.test", "--website-domain=sites.example.test"}, nil},
		{"website-domain collides with public-url subdomain", []string{"--public-url=https://control.sites.example.test:8443", "--website-domain=sites.example.test"}, nil},
		{"website-custom-domains collides with s3-domain", []string{"--s3-domain=s3.example.test", "--website-custom-domains=s3.example.test"}, nil},
		{"website-custom-domains collides with s3 subdomain", []string{"--s3-domain=s3.example.test", "--website-custom-domains=docs.s3.example.test"}, nil},
		{"website-custom-domains collides with public-url", []string{"--public-url=https://control.example.test", "--website-custom-domains=control.example.test"}, nil},
		{"website-custom-domains localhost rejected", []string{"--website-custom-domains=localhost"}, nil},
		{"website-custom-domains loopback IP rejected", []string{"--website-custom-domains=127.0.0.1"}, nil},
		{"watch wildcard mixed with bucket", []string{"--watch=*,photos"}, nil},
		{"watch empty csv segment", []string{"--watch=photos,,media"}, nil},
		{"watch invalid bucket name", []string{"--watch=Bad_Bucket"}, nil},
		{"watch invalid env spec", nil, map[string]string{"SNOWY_SERVER_WATCH": "*,photos"}},
		{"website-compression unknown encoding", []string{"--website-compression=br"}, nil},
		{"website-compression duplicate encoding", []string{"--website-compression=zstd,zstd"}, nil},
		{"website-compression duplicate encoding mixed case", []string{"--website-compression=ZSTD,zstd"}, nil},
		{"website-compression off mixed with encoding", []string{"--website-compression=off,gzip"}, nil},
		{"website-compression encoding mixed with off", []string{"--website-compression=gzip,off"}, nil},
		{"website-compression trailing comma", []string{"--website-compression=zstd,"}, nil},
		{"website-compression leading comma", []string{"--website-compression=,gzip"}, nil},
		{"website-compression explicit empty flag", []string{"--website-compression="}, nil},
		{"website-compression whitespace-only flag", []string{"--website-compression=   "}, nil},
		{"website-compression explicit empty env", nil, map[string]string{"SNOWY_SERVER_WEBSITE_COMPRESSION": ""}},
		{"website-compression invalid env", nil, map[string]string{"SNOWY_SERVER_WEBSITE_COMPRESSION": "br"}},
		{"website-compression-min-bytes negative", []string{"--website-compression-min-bytes=-1"}, nil},
		{"website-compression-min-bytes negative unit", []string{"--website-compression-min-bytes=-1KiB"}, nil},
		{"website-compression-min-bytes malformed", []string{"--website-compression-min-bytes=not-a-size"}, nil},
		{"website-compression-min-bytes explicit empty flag", []string{"--website-compression-min-bytes="}, nil},
		{"website-compression-min-bytes explicit empty env", nil, map[string]string{"SNOWY_SERVER_WEBSITE_COMPRESSION_MIN_BYTES": ""}},
		{"website-compression-min-bytes negative env", nil, map[string]string{"SNOWY_SERVER_WEBSITE_COMPRESSION_MIN_BYTES": "-5"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseServeFlags(t, tc.args, tc.env); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func assertFlagsAbsent(t *testing.T, cmd *cobra.Command, forbidden []string, allowLocal map[string]bool) {
	t.Helper()
	for _, flagName := range forbidden {
		if !allowLocal[flagName] && cmd.Flags().Lookup(flagName) != nil {
			t.Errorf("command %q must not advertise flag --%s", cmd.Name(), flagName)
		}
		if cmd.InheritedFlags().Lookup(flagName) != nil {
			t.Errorf("command %q must not inherit flag --%s", cmd.Name(), flagName)
		}
	}
}

func TestHostCommandsDoNotAdvertiseClientFlags(t *testing.T) {
	t.Parallel()

	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	forbidden := []string{"addr", "token", "profile", "access-key", "secret-key", "session-token", "ca-cert", "insecure", "output", "version"}

	for _, flagName := range forbidden {
		if root.PersistentFlags().Lookup(flagName) != nil {
			t.Errorf("root command must not bind persistent flag --%s", flagName)
		}
	}

	assertFlagsAbsent(t, findSubcommand(t, root, "serve"), forbidden, nil)
	assertFlagsAbsent(t, findSubcommand(t, root, "restore"), forbidden, map[string]bool{"output": true})

	for _, sub := range root.Commands() {
		if sub.Name() == "rotate-key" {
			t.Fatal("legacy top-level rotate-key command must be removed")
		}
	}

	// Verify `s3 ls` inherits client flags and every top-level command has a Cobra GroupID.
	lsCmd, _, err := root.Find([]string{"s3", "ls"})
	if err != nil {
		t.Fatalf("find s3 ls: %v", err)
	}
	for _, want := range []string{"addr", "profile", "ca-cert", "insecure", "output"} {
		if lsCmd.InheritedFlags().Lookup(want) == nil {
			t.Fatalf("s3 ls missing inherited flag --%s", want)
		}
	}
	for _, expected := range []string{
		"version", "serve", "restore", "healthcheck", "audit", "completion",
		"init", "login", "logout", "whoami", "status", "encryption",
		"user", "bucket", "key", "token", "backup", "webhook", "profile", "s3",
	} {
		if findSubcommand(t, root, expected).GroupID == "" {
			t.Errorf("top-level command %q missing Cobra GroupID", expected)
		}
	}
}

func TestServeAllFlagsActivated(t *testing.T) {
	t.Parallel()

	cfg, err := parseServeFlags(t, []string{
		"--default-bucket-type=filetree", "--watch=photos,media",
		"--memory-max-bytes=256MiB", "--disk-max-bytes=2GiB", "--disk-min-free-bytes=512MiB",
		"--default-bucket-max-bytes=100MiB", "--default-bucket-max-objects=500",
		"--multipart-ttl=48h", "--scrubber-interval=12h", "--scrubber-budget=50MiB/min",
		"--backup-interval=6h", "--backup-retention=3", "--lifecycle-interval=30m",
		"--bootstrap-admin-username=admin", "--bootstrap-admin-password=secret-pass",
		"--allow-member-bucket-create=false", "--metrics-public=true",
	}, map[string]string{})
	if err != nil {
		t.Fatalf("ResolveServeConfigFromFlags: %v", err)
	}
	if cfg.Storage.DefaultBucketType != "filetree" || cfg.Maintenance.Watch != "photos,media" ||
		cfg.Storage.MemoryMaxBytes != 256<<20 || cfg.Storage.DiskMaxBytes != 2<<30 ||
		cfg.Storage.DiskMinFreeBytes != 512<<20 || cfg.Storage.DefaultBucketMaxBytes != 100<<20 ||
		cfg.Storage.DefaultBucketMaxObjects != 500 || cfg.Storage.MultipartTTL != 48*time.Hour ||
		cfg.Maintenance.ScrubberInterval != 12*time.Hour || cfg.ScrubberBudget.Bytes != 50<<20 ||
		cfg.ScrubberBudget.Per != time.Minute || cfg.Maintenance.BackupInterval != 6*time.Hour ||
		cfg.Maintenance.BackupRetention != 3 || cfg.Maintenance.LifecycleInterval != 30*time.Minute ||
		cfg.Security.BootstrapAdminUsername != "admin" || cfg.Security.BootstrapAdminPassword != "secret-pass" ||
		cfg.Security.AllowMemberBucketCreate || !cfg.Telemetry.MetricsPublic {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	cfgZero, err := parseServeFlags(t, []string{
		"--scrubber-interval=0", "--scrubber-budget=0",
		"--backup-interval=0", "--backup-retention=0", "--lifecycle-interval=0",
	}, map[string]string{})
	if err != nil {
		t.Fatalf("ResolveServeConfigFromFlags(zero maintenance): %v", err)
	}
	if cfgZero.Maintenance.ScrubberInterval != 0 || cfgZero.ScrubberBudget.Bytes != 0 ||
		cfgZero.Maintenance.BackupInterval != 0 || cfgZero.Maintenance.BackupRetention != 0 ||
		cfgZero.Maintenance.LifecycleInterval != 0 {
		t.Fatalf("unexpected zero maintenance config: %+v", cfgZero)
	}
}

func TestServeConfigPreviousSecretKeysPrecedenceAndRedaction(t *testing.T) {
	t.Parallel()

	kCur := strings.Repeat("a", 64)
	kPrev1 := strings.Repeat("b", 64)
	kPrev2 := strings.Repeat("c", 64)

	secretDir := t.TempDir()
	prevFile := filepath.Join(secretDir, "prev-keys.txt")
	curFile := filepath.Join(secretDir, "cur-key.txt")
	passFile := filepath.Join(secretDir, "boot-pass.txt")
	if err := os.WriteFile(prevFile, []byte("  "+kPrev1+" , "+kPrev2+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile prev: %v", err)
	}
	if err := os.WriteFile(curFile, []byte(" "+kCur+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile cur: %v", err)
	}
	if err := os.WriteFile(passFile, []byte("super-secret-pass\n"), 0o600); err != nil {
		t.Fatalf("WriteFile pass: %v", err)
	}

	cfg, err := parseServeFlags(t, []string{"--master-key=" + kCur}, map[string]string{
		"SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE": prevFile,
	})
	if err != nil || !slices.Equal(cfg.Security.PreviousSecretKeys, []string{kPrev1, kPrev2}) {
		t.Fatalf("PreviousSecretKeys from env file = (%v, %v)", cfg.Security.PreviousSecretKeys, err)
	}

	cfgFiles, err := parseServeFlags(t, []string{
		"--master-key-file=" + curFile,
		"--previous-master-keys-file=" + prevFile,
		"--bootstrap-admin-username=admin",
		"--bootstrap-admin-password-file=" + passFile,
		"--hsts-max-age=0",
		"--shutdown-timeout=15s",
		"--shutdown-backup-timeout=20s",
	}, map[string]string{})
	if err != nil || cfgFiles.Security.SecretKey != kCur || len(cfgFiles.Security.PreviousSecretKeys) != 2 ||
		cfgFiles.Security.BootstrapAdminPassword != "super-secret-pass" ||
		cfgFiles.HTTP.HSTSMaxAge == nil || *cfgFiles.HTTP.HSTSMaxAge != 0 ||
		cfgFiles.HTTP.ShutdownTimeout != 15*time.Second || cfgFiles.HTTP.ShutdownBackupTimeout != 20*time.Second {
		t.Fatalf("unexpected symmetric file config: (%+v, %v)", cfgFiles, err)
	}

	if _, err := parseServeFlags(t, []string{"--previous-master-keys=" + kPrev1}, map[string]string{}); err == nil {
		t.Fatal("expected error when --previous-master-keys set without --master-key")
	}

	badSecret := "super-secret-invalid-key-material-do-not-leak"
	_, err = parseServeFlags(t, []string{"--master-key=" + kCur, "--previous-master-keys=" + badSecret}, map[string]string{})
	if err == nil || strings.Contains(err.Error(), badSecret) {
		t.Fatalf("invalid previous key err = %v (must fail without leaking raw secret)", err)
	}
}

func TestVectorsDirPrecedenceServeAndRestore(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
		want string
	}{
		{"serve default", nil, map[string]string{}, ""},
		{"serve env", nil, map[string]string{"SNOWY_SERVER_VECTORS_DIR": "/nvme/vectors-env"}, "/nvme/vectors-env"},
		{"serve flag wins", []string{"--vectors-dir=/nvme/vectors-flag"}, map[string]string{"SNOWY_SERVER_VECTORS_DIR": "/nvme/vectors-env"}, "/nvme/vectors-flag"},
	} {
		cfg, err := parseServeFlags(t, tc.args, tc.env)
		if err != nil || cfg.Storage.VectorsDir != tc.want {
			t.Fatalf("%s: VectorsDir=(%q, %v), want %q", tc.name, cfg.Storage.VectorsDir, err, tc.want)
		}
	}

	baseDir := t.TempDir()
	envVec := filepath.Join(baseDir, "nvme-vectors-env")
	flagVec := filepath.Join(baseDir, "nvme-vectors-flag")
	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
		want string
	}{
		{"restore default", []string{"--data-dir=" + baseDir}, map[string]string{}, filepath.Join(baseDir, "vectors")},
		{"restore env", []string{"--data-dir=" + baseDir}, map[string]string{"SNOWY_SERVER_VECTORS_DIR": envVec}, envVec},
		{"restore flag wins", []string{"--data-dir=" + baseDir, "--vectors-dir=" + flagVec}, map[string]string{"SNOWY_SERVER_VECTORS_DIR": envVec}, flagVec},
	} {
		cfg, err := parseRestoreFlags(t, tc.args, tc.env)
		if err != nil || cfg.Dirs.VectorsDir != tc.want {
			t.Fatalf("%s: VectorsDir=(%q, %v), want %q", tc.name, cfg.Dirs.VectorsDir, err, tc.want)
		}
	}
}

func TestServeWebsiteCompressionPrecedenceAndValues(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		args         []string
		env          map[string]string
		wantEnc      []string
		wantMinBytes int64
	}{
		{
			name:         "defaults",
			wantEnc:      []string{"zstd", "gzip"},
			wantMinBytes: 1024,
		},
		{
			name: "env vars apply when flags unset",
			env: map[string]string{
				"SNOWY_SERVER_WEBSITE_COMPRESSION":           "gzip",
				"SNOWY_SERVER_WEBSITE_COMPRESSION_MIN_BYTES": "4KiB",
			},
			wantEnc:      []string{"gzip"},
			wantMinBytes: 4096,
		},
		{
			name: "env case-insensitive trimmed order preserved",
			env: map[string]string{
				"SNOWY_SERVER_WEBSITE_COMPRESSION":           " GZIP , ZSTD ",
				"SNOWY_SERVER_WEBSITE_COMPRESSION_MIN_BYTES": "0",
			},
			wantEnc:      []string{"gzip", "zstd"},
			wantMinBytes: 0,
		},
		{
			name: "CLI overrides env and preserves ordering",
			args: []string{"--website-compression=gzip,zstd", "--website-compression-min-bytes=512"},
			env: map[string]string{
				"SNOWY_SERVER_WEBSITE_COMPRESSION":           "gzip",
				"SNOWY_SERVER_WEBSITE_COMPRESSION_MIN_BYTES": "4KiB",
			},
			wantEnc:      []string{"gzip", "zstd"},
			wantMinBytes: 512,
		},
		{
			name: "CLI overrides invalid env",
			args: []string{"--website-compression=zstd", "--website-compression-min-bytes=0"},
			env: map[string]string{
				"SNOWY_SERVER_WEBSITE_COMPRESSION":           "br",
				"SNOWY_SERVER_WEBSITE_COMPRESSION_MIN_BYTES": "-10",
			},
			wantEnc:      []string{"zstd"},
			wantMinBytes: 0,
		},
		{
			name:         "CLI off disables with non-nil empty slice",
			args:         []string{"--website-compression=off"},
			wantEnc:      []string{},
			wantMinBytes: 1024,
		},
		{
			name:         "env OFF disables with non-nil empty slice",
			env:          map[string]string{"SNOWY_SERVER_WEBSITE_COMPRESSION": " OFF "},
			wantEnc:      []string{},
			wantMinBytes: 1024,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseServeFlags(t, tc.args, tc.env)
			if err != nil {
				t.Fatalf("parseServeFlags: %v", err)
			}
			if cfg.HTTP.WebsiteCompression == nil {
				t.Fatalf("HTTP.WebsiteCompression = nil, want non-nil %v", tc.wantEnc)
			}
			if !slices.Equal(cfg.HTTP.WebsiteCompression, tc.wantEnc) {
				t.Fatalf("HTTP.WebsiteCompression = %v, want %v", cfg.HTTP.WebsiteCompression, tc.wantEnc)
			}
			if cfg.HTTP.WebsiteCompressionMinBytes == nil || *cfg.HTTP.WebsiteCompressionMinBytes != tc.wantMinBytes {
				t.Fatalf("HTTP.WebsiteCompressionMinBytes = %v, want %d", cfg.HTTP.WebsiteCompressionMinBytes, tc.wantMinBytes)
			}
		})
	}
}

func TestServeWebsiteCompressionCompletionsAndExitCode(t *testing.T) {
	t.Parallel()

	// 1. Static shell completions for --website-compression and NoFileComp for --website-compression-min-bytes.
	res := execCLIWithCtx(isolatedEmptyEnvCtx(), nil, "__complete", "serve", "--website-compression", "")
	cands, dir := parseCompleteOutput(t, res.Stdout)
	wantCands := []string{"zstd,gzip", "gzip,zstd", "zstd", "gzip", "off"}
	if res.Code != ExitOK || dir != ":4" || !slices.Equal(cands, wantCands) {
		t.Fatalf("__complete serve --website-compression '' = (%v, %q, code=%d), want (%v, :4, 0)", cands, dir, res.Code, wantCands)
	}
	for _, c := range cands {
		if _, err := server.ParseWebsiteCompressionEncodings(c); err != nil {
			t.Errorf("ParseWebsiteCompressionEncodings(%q) rejected completion candidate: %v", c, err)
		}
	}

	filtered := execCLIWithCtx(isolatedEmptyEnvCtx(), nil, "__complete", "serve", "--website-compression", "z")
	fCands, fDir := parseCompleteOutput(t, filtered.Stdout)
	if filtered.Code != ExitOK || fDir != ":4" || !slices.Equal(fCands, []string{"zstd,gzip", "zstd"}) {
		t.Fatalf("__complete serve --website-compression 'z' = (%v, %q, code=%d)", fCands, fDir, filtered.Code)
	}

	minRes := execCLIWithCtx(isolatedEmptyEnvCtx(), nil, "__complete", "serve", "--website-compression-min-bytes", "")
	minCands, minDir := parseCompleteOutput(t, minRes.Stdout)
	if minRes.Code != ExitOK || minDir != ":4" || len(minCands) != 0 {
		t.Fatalf("__complete serve --website-compression-min-bytes '' = (%v, %q, code=%d), want ([], :4, 0)", minCands, minDir, minRes.Code)
	}

	// 2. Startup fail-fast returns exit code 2 before binding any listener.
	failCases := []struct {
		name string
		args []string
		env  map[string]string
	}{
		{"invalid encoding flag", []string{"serve", "--website-compression=br"}, nil},
		{"explicit empty flag", []string{"serve", "--website-compression="}, nil},
		{"explicit empty env", []string{"serve"}, map[string]string{"SNOWY_SERVER_WEBSITE_COMPRESSION": ""}},
		{"negative min bytes", []string{"serve", "--website-compression-min-bytes=-1"}, nil},
	}
	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := WithEnvLookup(context.Background(), mapEnvLookup(tc.env))
			out := execCLIWithCtx(ctx, nil, tc.args...)
			if out.Code != ExitUsage {
				t.Fatalf("args=%v env=%v exit = %d, want %d (stderr=%q)", tc.args, tc.env, out.Code, ExitUsage, out.Stderr)
			}
		})
	}
}
