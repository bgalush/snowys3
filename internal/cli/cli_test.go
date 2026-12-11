package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/cli"
)

func TestParsers(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		in   string
		want int64
	}{
		{"0", 0},
		{"1024", 1024},
		{"512MiB", 512 << 20},
		{"1GiB", 1 << 30},
		{"2GB", 2_000_000_000},
		{"64KiB", 64 << 10},
	} {
		got, err := cli.ParseByteSize(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseByteSize(%q) = (%d, %v), want (%d, nil)", tc.in, got, err, tc.want)
		}
	}

	for _, bad := range []string{"", "-1", "10XB", "abc", "9999999999PiB"} {
		if _, err := cli.ParseByteSize(bad); err == nil {
			t.Errorf("ParseByteSize(%q) unexpectedly succeeded", bad)
		}
	}

	for _, tc := range []struct {
		in   string
		want time.Duration
	}{
		{"0", 0},
		{"168h", 168 * time.Hour},
		{"7d", 7 * 24 * time.Hour},
		{"1d12h", 36 * time.Hour},
		{"15m", 15 * time.Minute},
	} {
		got, err := cli.ParseDuration(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseDuration(%q) = (%v, %v), want (%v, nil)", tc.in, got, err, tc.want)
		}
	}

	for _, bad := range []string{"", "-5m", "d", "1d2d", "nope"} {
		if _, err := cli.ParseDuration(bad); err == nil {
			t.Errorf("ParseDuration(%q) unexpectedly succeeded", bad)
		}
	}

	rate, err := cli.ParseByteRate("100MiB/min")
	if err != nil || rate.Bytes != 100<<20 || rate.Per != time.Minute {
		t.Fatalf("ParseByteRate(100MiB/min) = (%+v, %v)", rate, err)
	}
	rateZero, err := cli.ParseByteRate("0")
	if err != nil || rateZero.Bytes != 0 || rateZero.Per != 0 {
		t.Fatalf("ParseByteRate(0) = (%+v, %v)", rateZero, err)
	}
	if _, err := cli.ParseByteRate("100MiB"); err == nil {
		t.Error("expected error for byte rate missing /unit")
	}
}

func TestServeConfigDefaultsAndPrecedence(t *testing.T) {
	t.Parallel()

	secretFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secretFile, []byte("  super-secret-value-at-least-32-chars!! \n"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}
	passFile := filepath.Join(t.TempDir(), "pass.txt")
	if err := os.WriteFile(passFile, []byte("hunter2-secret\n"), 0o600); err != nil {
		t.Fatalf("write pass file: %v", err)
	}

	// 1. Verify all documented defaults when no flags/env are set.
	cfg, err := parseServeFlags(t, nil, map[string]string{})
	if err != nil {
		t.Fatalf("defaults ResolveServeConfig: %v", err)
	}
	if cfg.HTTP.ListenAddr != "127.0.0.1:9000" ||
		cfg.Dev ||
		cfg.Storage.DataDir != "./data" ||
		cfg.Storage.DefaultBucketType != "cas" ||
		cfg.Maintenance.WorkerConcurrency != 4 ||
		!cfg.Security.AllowMemberBucketCreate ||
		!cfg.Security.DefaultBlockPublicAccess ||
		cfg.HTTP.HSTSMaxAge == nil || *cfg.HTTP.HSTSMaxAge != cli.DefaultHSTSMaxAge ||
		cfg.HTTP.ShutdownTimeout != 10*time.Second ||
		cfg.HTTP.ShutdownBackupTimeout != 10*time.Second ||
		cfg.Storage.MemoryMaxBytes != 512<<20 ||
		cfg.Storage.DiskMaxBytes != 0 ||
		cfg.Storage.DiskMinFreeBytes != 1<<30 ||
		cfg.Storage.DefaultBucketMaxBytes != 0 ||
		cfg.Storage.DefaultBucketMaxObjects != 0 ||
		cfg.Storage.MultipartTTL != 168*time.Hour ||
		cfg.Maintenance.ScrubberInterval != 24*time.Hour ||
		cfg.ScrubberBudget.Bytes != 100<<20 ||
		cfg.ScrubberBudget.Per != time.Minute ||
		cfg.Maintenance.BackupInterval != 24*time.Hour ||
		cfg.Maintenance.BackupRetention != 7 ||
		cfg.Telemetry.MetricsPublic ||
		!slices.Equal(cfg.HTTP.TrustedProxies, []string{"127.0.0.1/8", "::1/128"}) {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	// 2. Verify SNOWY_SERVER_DEV=true switches default bucket type to memory and honors *_FILE & split dirs.
	cfg, err = parseServeFlags(t, nil, map[string]string{
		"SNOWY_SERVER_DEV":                           "true",
		"SNOWY_SERVER_DB_DIR":                        "/nvme/db",
		"SNOWY_SERVER_MASTER_KEY_FILE":               secretFile,
		"SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME":      "admin",
		"SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE": passFile,
		"SNOWY_SERVER_MULTIPART_TTL":                 "7d",
		"SNOWY_SERVER_METRICS_PUBLIC":                "true",
	})
	if err != nil {
		t.Fatalf("env ResolveServeConfig: %v", err)
	}
	if !cfg.Dev || cfg.Storage.DefaultBucketType != "memory" || cfg.Storage.DBDir != "/nvme/db" {
		t.Fatalf("unexpected dev/split env config: %+v", cfg)
	}
	if cfg.Security.SecretKey != "super-secret-value-at-least-32-chars!!" {
		t.Fatalf("SecretKey from _FILE = %q", cfg.Security.SecretKey)
	}
	if cfg.Security.BootstrapAdminPassword != "hunter2-secret" {
		t.Fatalf("BootstrapAdminPassword from _FILE = %q", cfg.Security.BootstrapAdminPassword)
	}
	if cfg.Storage.MultipartTTL != 7*24*time.Hour || !cfg.Telemetry.MetricsPublic {
		t.Fatalf("unexpected ttl/metrics: %+v", cfg)
	}

	// 3. Verify strict precedence: flag > ENV > ENV_FILE > default, including explicit --dev with cas override,
	// space-separated --watch, --allowed-hosts, and empty SNOWY_SERVER_TRUSTED_PROXIES="".
	cfg, err = parseServeFlags(t, []string{
		"--listen=:8080",
		"--allow-member-bucket-create=false",
		"--master-key=flag-secret",
		"--watch", "photos",
		"--allowed-hosts=nas.local,192.168.1.50",
	}, map[string]string{
		"SNOWY_SERVER_LISTEN":                     "127.0.0.1:9999",
		"SNOWY_SERVER_DEV":                        "true",
		"SNOWY_SERVER_DEFAULT_BUCKET_TYPE":        "cas",
		"SNOWY_SERVER_ALLOW_MEMBER_BUCKET_CREATE": "true",
		"SNOWY_SERVER_MASTER_KEY":                 "env-secret",
		"SNOWY_SERVER_MASTER_KEY_FILE":            "/nonexistent/ignored-because-flag-wins",
		"SNOWY_SERVER_TRUSTED_PROXIES":            "",
	})
	if err != nil {
		t.Fatalf("precedence ResolveServeConfig: %v", err)
	}
	if cfg.HTTP.ListenAddr != ":8080" ||
		cfg.Security.AllowMemberBucketCreate ||
		cfg.Security.SecretKey != "flag-secret" ||
		cfg.Storage.DefaultBucketType != "cas" ||
		cfg.Maintenance.Watch != "photos" ||
		!slices.Equal(cfg.HTTP.AllowedHosts, []string{"nas.local", "192.168.1.50"}) ||
		cfg.HTTP.TrustedProxies == nil || len(cfg.HTTP.TrustedProxies) != 0 {
		t.Fatalf("precedence failed: %+v", cfg)
	}

	// Verify --watch * and CSV --watch photos,media work and empty --trusted-proxies="" yields empty slice.
	cfgWatchAll, err := parseServeFlags(t, []string{"--watch", "*", "--trusted-proxies="}, map[string]string{})
	if err != nil {
		t.Fatalf("watch all ResolveServeConfig: %v", err)
	}
	if cfgWatchAll.Maintenance.Watch != "*" || len(cfgWatchAll.HTTP.TrustedProxies) != 0 {
		t.Fatalf("unexpected watch-all / empty trusted-proxies config: %+v", cfgWatchAll)
	}

	cfgWatchCSV, err := parseServeFlags(t, []string{"--watch", "photos, media, photos"}, map[string]string{})
	if err != nil {
		t.Fatalf("watch CSV ResolveServeConfig: %v", err)
	}
	if cfgWatchCSV.Maintenance.Watch != "photos,media" {
		t.Fatalf("unexpected watch CSV config: %+v", cfgWatchCSV)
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
		{"short multibyte bootstrap password (4 runes / 8 bytes)", []string{"--bootstrap-admin-username=admin", "--bootstrap-admin-password=éééé"}, nil},
		{"invalid trusted proxy", []string{"--trusted-proxies=not-a-cidr"}, nil},
		{"invalid public url", []string{"--public-url=ftp://example.com"}, nil},
		{"overlapping public url subdomain of s3 domain", []string{"--public-url=https://console.s3.example.test", "--s3-domain=s3.example.test"}, nil},
		{"watch wildcard mixed with bucket", []string{"--watch=*,photos"}, nil},
		{"watch empty csv segment", []string{"--watch=photos,,media"}, nil},
		{"watch invalid bucket name", []string{"--watch=Bad_Bucket"}, nil},
		{"watch invalid env spec", nil, map[string]string{"SNOWY_SERVER_WATCH": "*,photos"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseServeFlags(t, tc.args, tc.env); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestHostCommandsDoNotAdvertiseClientFlags(t *testing.T) {
	t.Parallel()

	root := cli.NewRootCmd(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})

	forbidden := []string{"addr", "token", "profile", "access-key", "ca-cert", "insecure", "output", "version"}
	for _, flagName := range append(slices.Clone(forbidden), "secret-key") {
		if f := root.PersistentFlags().Lookup(flagName); f != nil {
			t.Errorf("root command must not bind persistent flag --%s", flagName)
		}
	}

	for _, cmdName := range []string{"serve", "restore"} {
		cmd := findSubcommand(t, root, cmdName)
		for _, flagName := range forbidden {
			if cmdName == "restore" && flagName == "output" {
				if f := cmd.InheritedFlags().Lookup(flagName); f != nil {
					t.Errorf("host command %q must not inherit client flag --%s", cmdName, flagName)
				}
				continue
			}
			if f := cmd.Flags().Lookup(flagName); f != nil {
				t.Errorf("host command %q must not advertise client flag --%s", cmdName, flagName)
			}
			if f := cmd.InheritedFlags().Lookup(flagName); f != nil {
				t.Errorf("host command %q must not inherit client flag --%s", cmdName, flagName)
			}
		}
		if f := cmd.InheritedFlags().Lookup("secret-key"); f != nil {
			t.Errorf("host command %q must not inherit --secret-key", cmdName)
		}
	}

	// Verify top-level rotate-key was folded into `encryption rotate --offline`.
	for _, sub := range root.Commands() {
		if sub.Name() == "rotate-key" {
			t.Fatal("legacy top-level rotate-key command must be removed")
		}
	}

	// Verify full Control-Plane and S3 command tree is wired onto root in groups.
	for _, expected := range []string{
		"version", "serve", "restore", "healthcheck", "audit", "completion",
		"init", "login", "logout", "whoami", "status", "encryption",
		"user", "bucket", "key", "token", "backup", "webhook", "profile", "s3",
	} {
		c := findSubcommand(t, root, expected)
		if c.GroupID == "" {
			t.Errorf("top-level command %q missing Cobra GroupID", expected)
		}
	}
}

func TestCompletionCommand(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		var out, errOut bytes.Buffer
		code := cli.Execute([]string{"completion", shell}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("completion %s exited %d (stderr=%q)", shell, code, errOut.String())
		}
		if out.Len() == 0 {
			t.Fatalf("completion %s produced empty output", shell)
		}
	}

	var out, errOut bytes.Buffer
	if code := cli.Execute([]string{"completion", "powershell"}, strings.NewReader(""), &out, &errOut); code == 0 {
		t.Fatal("expected non-zero exit code for unsupported shell")
	}
}

func TestRootVersionFlagMatchesVersionSubcommand(t *testing.T) {
	var subOut, subErr bytes.Buffer
	if code := cli.Execute([]string{"version"}, strings.NewReader(""), &subOut, &subErr); code != 0 {
		t.Fatalf("snowy version exited %d (stderr=%q)", code, subErr.String())
	}
	want := subOut.String()
	if !strings.HasPrefix(want, "snowy ") {
		t.Fatalf("unexpected snowy version output: %q", want)
	}

	for _, args := range [][]string{{"--version"}, {"-v"}} {
		var out, errOut bytes.Buffer
		if code := cli.Execute(args, strings.NewReader(""), &out, &errOut); code != 0 {
			t.Fatalf("snowy %v exited %d (stderr=%q)", args, code, errOut.String())
		}
		if out.String() != want {
			t.Fatalf("snowy %v stdout = %q, want %q", args, out.String(), want)
		}
		if errOut.Len() != 0 {
			t.Fatalf("snowy %v unexpected stderr = %q", args, errOut.String())
		}
	}
}

func TestServeRejectsInvalidWatchSpec(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := cli.Execute([]string{"serve", "--watch", "*,photos"}, strings.NewReader(""), &out, &errOut); code == 0 {
		t.Fatal("expected non-zero exit code for invalid --watch spec")
	}
	if !strings.Contains(errOut.String(), "invalid watch") {
		t.Fatalf("unexpected stderr for invalid --watch: %q", errOut.String())
	}

	t.Setenv("SNOWY_SERVER_WATCH", "Bad_Bucket")
	out.Reset()
	errOut.Reset()
	if code := cli.Execute([]string{"serve"}, strings.NewReader(""), &out, &errOut); code == 0 {
		t.Fatal("expected non-zero exit code for invalid SNOWY_SERVER_WATCH spec")
	}
	if !strings.Contains(errOut.String(), "invalid watch") {
		t.Fatalf("unexpected stderr for invalid SNOWY_SERVER_WATCH: %q", errOut.String())
	}
}

func TestServeAllFlagsActivated(t *testing.T) {
	t.Parallel()

	cfg, err := parseServeFlags(t, []string{
		"--default-bucket-type=filetree",
		"--watch=photos,media",
		"--memory-max-bytes=256MiB",
		"--disk-max-bytes=2GiB",
		"--disk-min-free-bytes=512MiB",
		"--default-bucket-max-bytes=100MiB",
		"--default-bucket-max-objects=500",
		"--multipart-ttl=48h",
		"--scrubber-interval=12h",
		"--scrubber-budget=50MiB/min",
		"--backup-interval=6h",
		"--backup-retention=3",
		"--lifecycle-interval=30m",
		"--bootstrap-admin-username=admin",
		"--bootstrap-admin-password=secret-pass",
		"--allow-member-bucket-create=false",
		"--metrics-public=true",
	}, map[string]string{})
	if err != nil {
		t.Fatalf("ResolveServeConfigFromFlags: %v", err)
	}
	if cfg.Storage.DefaultBucketType != "filetree" ||
		cfg.Maintenance.Watch != "photos,media" ||
		cfg.Storage.MemoryMaxBytes != 256<<20 ||
		cfg.Storage.DiskMaxBytes != 2<<30 ||
		cfg.Storage.DiskMinFreeBytes != 512<<20 ||
		cfg.Storage.DefaultBucketMaxBytes != 100<<20 ||
		cfg.Storage.DefaultBucketMaxObjects != 500 ||
		cfg.Storage.MultipartTTL != 48*time.Hour ||
		cfg.Maintenance.ScrubberInterval != 12*time.Hour ||
		cfg.ScrubberBudget.Bytes != 50<<20 ||
		cfg.ScrubberBudget.Per != time.Minute ||
		cfg.Maintenance.BackupInterval != 6*time.Hour ||
		cfg.Maintenance.BackupRetention != 3 ||
		cfg.Maintenance.LifecycleInterval != 30*time.Minute ||
		cfg.Security.BootstrapAdminUsername != "admin" ||
		cfg.Security.BootstrapAdminPassword != "secret-pass" ||
		cfg.Security.AllowMemberBucketCreate ||
		!cfg.Telemetry.MetricsPublic {
		t.Fatalf("unexpected parsed storage/auth/metrics/maintenance/watch config: %+v", cfg)
	}

	// Zero-value maintenance knobs (disable schedules, unlimited scrubber budget, keep all backups) parse cleanly.
	cfgZero, err := parseServeFlags(t, []string{
		"--scrubber-interval=0",
		"--scrubber-budget=0",
		"--backup-interval=0",
		"--backup-retention=0",
		"--lifecycle-interval=0",
	}, map[string]string{})
	if err != nil {
		t.Fatalf("ResolveServeConfigFromFlags(zero maintenance): %v", err)
	}
	if cfgZero.Maintenance.ScrubberInterval != 0 || cfgZero.ScrubberBudget.Bytes != 0 || cfgZero.Maintenance.BackupInterval != 0 || cfgZero.Maintenance.BackupRetention != 0 || cfgZero.Maintenance.LifecycleInterval != 0 {
		t.Fatalf("unexpected zero maintenance config: %+v", cfgZero)
	}
}

func TestServeConfigPreviousSecretKeysPrecedenceAndRedaction(t *testing.T) {
	t.Parallel()

	kCur := strings.Repeat("a", 64)
	kPrev1 := strings.Repeat("b", 64)
	kPrev2 := strings.Repeat("c", 64)

	// 1. Loaded from *_FILE secret file with whitespace trimming.
	secretDir := t.TempDir()
	prevFile := filepath.Join(secretDir, "prev-keys.txt")
	if err := os.WriteFile(prevFile, []byte("  "+kPrev1+" , "+kPrev2+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	cfg, err := parseServeFlags(t, []string{"--master-key=" + kCur}, map[string]string{
		"SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE": prevFile,
	})
	if err != nil {
		t.Fatalf("ResolveServeConfigFromFlags(file): %v", err)
	}
	if len(cfg.Security.PreviousSecretKeys) != 2 || cfg.Security.PreviousSecretKeys[0] != kPrev1 || cfg.Security.PreviousSecretKeys[1] != kPrev2 {
		t.Fatalf("PreviousSecretKeys = %v, want [kPrev1 kPrev2]", cfg.Security.PreviousSecretKeys)
	}

	// 1b. Symmetric --master-key-file, --previous-master-keys-file, and --bootstrap-admin-password-file flags.
	curFile := filepath.Join(secretDir, "cur-key.txt")
	if err := os.WriteFile(curFile, []byte(" "+kCur+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile cur: %v", err)
	}
	passFile := filepath.Join(secretDir, "boot-pass.txt")
	if err := os.WriteFile(passFile, []byte("super-secret-pass\n"), 0o600); err != nil {
		t.Fatalf("WriteFile pass: %v", err)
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
	if err != nil {
		t.Fatalf("ResolveServeConfigFromFlags(symmetric file flags): %v", err)
	}
	if cfgFiles.Security.SecretKey != kCur || len(cfgFiles.Security.PreviousSecretKeys) != 2 ||
		cfgFiles.Security.BootstrapAdminPassword != "super-secret-pass" ||
		cfgFiles.HTTP.HSTSMaxAge == nil || *cfgFiles.HTTP.HSTSMaxAge != 0 ||
		cfgFiles.HTTP.ShutdownTimeout != 15*time.Second ||
		cfgFiles.HTTP.ShutdownBackupTimeout != 20*time.Second {
		t.Fatalf("unexpected symmetric file / shutdown / HSTS config: %+v", cfgFiles)
	}

	// 2. Requires --master-key to be set.
	if _, err := parseServeFlags(t, []string{"--previous-master-keys=" + kPrev1}, map[string]string{}); err == nil {
		t.Fatal("expected error when --previous-master-keys set without --master-key")
	}

	// 3. Invalid previous key fails validation WITHOUT echoing raw secret material.
	badSecret := "super-secret-invalid-key-material-do-not-leak"
	_, err = parseServeFlags(t, []string{"--master-key=" + kCur, "--previous-master-keys=" + badSecret}, map[string]string{})
	if err == nil {
		t.Fatal("expected error for invalid previous secret key")
	}
	if strings.Contains(err.Error(), badSecret) {
		t.Fatalf("error message leaked raw key material: %v", err)
	}
}

func TestVectorsDirPrecedenceServeAndRestore(t *testing.T) {
	t.Parallel()

	// Serve: default (empty override -> layout defaults to <data-dir>/vectors).
	serveDef, err := parseServeFlags(t, nil, map[string]string{})
	if err != nil {
		t.Fatalf("serve default: %v", err)
	}
	if serveDef.Storage.VectorsDir != "" {
		t.Fatalf("serve default VectorsDir = %q, want empty", serveDef.Storage.VectorsDir)
	}

	// Serve: env var overrides default.
	serveEnv, err := parseServeFlags(t, nil, map[string]string{
		"SNOWY_SERVER_VECTORS_DIR": "/nvme/vectors-env",
	})
	if err != nil {
		t.Fatalf("serve env: %v", err)
	}
	if serveEnv.Storage.VectorsDir != "/nvme/vectors-env" {
		t.Fatalf("serve env VectorsDir = %q, want /nvme/vectors-env", serveEnv.Storage.VectorsDir)
	}

	// Serve: CLI flag overrides env var.
	serveFlag, err := parseServeFlags(t, []string{"--vectors-dir=/nvme/vectors-flag"}, map[string]string{
		"SNOWY_SERVER_VECTORS_DIR": "/nvme/vectors-env",
	})
	if err != nil {
		t.Fatalf("serve flag: %v", err)
	}
	if serveFlag.Storage.VectorsDir != "/nvme/vectors-flag" {
		t.Fatalf("serve flag VectorsDir = %q, want /nvme/vectors-flag", serveFlag.Storage.VectorsDir)
	}

	// Restore: default resolves to <data-dir>/vectors.
	baseDir := t.TempDir()
	restoreDef, err := parseRestoreFlags(t, []string{"--data-dir=" + baseDir}, map[string]string{})
	if err != nil {
		t.Fatalf("restore default: %v", err)
	}
	wantDefVectors := filepath.Join(baseDir, "vectors")
	if restoreDef.Dirs.VectorsDir != wantDefVectors {
		t.Fatalf("restore default VectorsDir = %q, want %q", restoreDef.Dirs.VectorsDir, wantDefVectors)
	}

	// Restore: env var overrides default.
	envVecDir := filepath.Join(baseDir, "nvme-vectors-env")
	restoreEnv, err := parseRestoreFlags(t, []string{"--data-dir=" + baseDir}, map[string]string{
		"SNOWY_SERVER_VECTORS_DIR": envVecDir,
	})
	if err != nil {
		t.Fatalf("restore env: %v", err)
	}
	if restoreEnv.Dirs.VectorsDir != envVecDir {
		t.Fatalf("restore env VectorsDir = %q, want %q", restoreEnv.Dirs.VectorsDir, envVecDir)
	}

	// Restore: CLI flag overrides env var.
	flagVecDir := filepath.Join(baseDir, "nvme-vectors-flag")
	restoreFlag, err := parseRestoreFlags(t, []string{
		"--data-dir=" + baseDir,
		"--vectors-dir=" + flagVecDir,
	}, map[string]string{
		"SNOWY_SERVER_VECTORS_DIR": envVecDir,
	})
	if err != nil {
		t.Fatalf("restore flag: %v", err)
	}
	if restoreFlag.Dirs.VectorsDir != flagVecDir {
		t.Fatalf("restore flag VectorsDir = %q, want %q", restoreFlag.Dirs.VectorsDir, flagVecDir)
	}
}

func parseRestoreFlags(t *testing.T, args []string, env map[string]string) (cli.RestoreConfig, error) {
	t.Helper()

	root := cli.NewRootCmd(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	restoreCmd := findSubcommand(t, root, "restore")
	if err := restoreCmd.Flags().Parse(args); err != nil {
		return cli.RestoreConfig{}, err
	}

	lookup := func(key string) (string, bool) {
		v, ok := env[key]
		return v, ok
	}

	return cli.ResolveRestoreConfigFromFlags(restoreCmd.Flags(), "/tmp/snap.sqlite", lookup)
}

func parseServeFlags(t *testing.T, args []string, env map[string]string) (cli.ServeConfig, error) {
	t.Helper()

	root := cli.NewRootCmd(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	serveCmd := findSubcommand(t, root, "serve")
	if err := serveCmd.Flags().Parse(args); err != nil {
		return cli.ServeConfig{}, err
	}

	lookup := func(key string) (string, bool) {
		v, ok := env[key]
		return v, ok
	}

	return cli.ResolveServeConfigFromFlags(serveCmd.Flags(), lookup)
}

func findSubcommand(t *testing.T, root *cobra.Command, name string) *cobra.Command {
	t.Helper()
	for _, c := range root.Commands() {
		if c.Name() == name {
			return c
		}
	}
	t.Fatalf("subcommand %q not found", name)
	return nil
}
