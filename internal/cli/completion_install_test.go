package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func completionEnvCtx(env map[string]string) context.Context {
	return WithEnvLookup(context.Background(), mapEnvLookup(env))
}

func decodeInstallResult(t *testing.T, res cliResult, label string) completionInstallResult {
	t.Helper()
	var out completionInstallResult
	if res.Code != ExitOK || json.Unmarshal([]byte(res.Stdout), &out) != nil {
		t.Fatalf("%s = %+v, want exit 0 with valid JSON", label, res)
	}
	return out
}

func decodeUninstallResult(t *testing.T, res cliResult, label string) completionUninstallResult {
	t.Helper()
	var out completionUninstallResult
	if res.Code != ExitOK || json.Unmarshal([]byte(res.Stdout), &out) != nil {
		t.Fatalf("%s = %+v, want exit 0 with valid JSON", label, res)
	}
	return out
}

func assertReadFileEquals(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(got) != want {
		t.Fatalf("%s = %q, want %q", path, string(got), want)
	}
}

func TestCompletionShellDetectionAndErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		args    []string
		env     map[string]string
		goos    string
		want    string
		wantErr string
	}{
		{"explicit bash overrides env", []string{"bash"}, map[string]string{"SHELL": "/bin/tcsh"}, "linux", "bash", ""},
		{"explicit zsh", []string{"zsh"}, nil, "darwin", "zsh", ""},
		{"explicit fish", []string{"fish"}, nil, "linux", "fish", ""},
		{"explicit powershell", []string{"powershell"}, nil, "windows", "powershell", ""},
		{"explicit invalid shell", []string{"nu"}, nil, "linux", "", "unsupported shell"},
		{"detect zsh from SHELL", nil, map[string]string{"SHELL": "/bin/zsh"}, "darwin", "zsh", ""},
		{"detect bash from SHELL", nil, map[string]string{"SHELL": "/usr/local/bin/bash"}, "linux", "bash", ""},
		{"detect fish from SHELL", nil, map[string]string{"SHELL": "/opt/homebrew/bin/fish"}, "darwin", "fish", ""},
		{"detect bash.exe from git bash SHELL", nil, map[string]string{"SHELL": `C:\Program Files\Git\usr\bin\bash.exe`}, "windows", "bash", ""},
		{"detect pwsh from SHELL", nil, map[string]string{"SHELL": "/usr/local/bin/pwsh"}, "linux", "powershell", ""},
		{"detect pwsh from POWERSHELL_DISTRIBUTION_CHANNEL over SHELL", nil, map[string]string{"SHELL": "/bin/zsh", "POWERSHELL_DISTRIBUTION_CHANNEL": "PSCore-Homebrew"}, "darwin", "powershell", ""},
		{"detect windows powershell 5.1 from PSModulePath", nil, map[string]string{"PSModulePath": `C:\Windows\System32\WindowsPowerShell\v1.0\Modules`}, "windows", "powershell", ""},
		{"unsupported active shell from SHELL", nil, map[string]string{"SHELL": "/usr/bin/tcsh"}, "linux", "", `unsupported active shell "tcsh"`},
		{"missing SHELL on linux", nil, map[string]string{}, "linux", "", "could not detect active shell"},
		{"PSModulePath ignored on linux when SHELL unset", nil, map[string]string{"PSModulePath": "/opt/ps"}, "linux", "", "could not detect active shell"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := resolveTargetShell(tc.args, mapEnvLookup(tc.env), tc.goos)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("resolveTargetShell(%v) = (%q, %v), want error containing %q", tc.args, got, err, tc.wantErr)
				}
				if ce := classifyError(err); ce.ExitCode != ExitUsage {
					t.Fatalf("error exit code = %d, want %d", ce.ExitCode, ExitUsage)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("resolveTargetShell(%v) = (%q, %v), want (%q, nil)", tc.args, got, err, tc.want)
			}
		})
	}

	helpRes := execCLIWithCtx(isolatedEmptyEnvCtx(), nil, "completion")
	if helpRes.Code != ExitOK || !strings.Contains(helpRes.Stdout, "Available Commands:") || !strings.Contains(helpRes.Stdout, "install") {
		t.Fatalf("bare `snowy completion` = %+v, want help with install/uninstall", helpRes)
	}
	noDescErr := execCLIWithCtx(isolatedEmptyEnvCtx(), nil, "completion", "--no-descriptions")
	if noDescErr.Code != ExitUsage {
		t.Fatalf("`snowy completion --no-descriptions` = %+v, want exit %d", noDescErr, ExitUsage)
	}
}

func TestCompletionTargetPathZshAndFish(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	zdot := filepath.Join(home, "zdot")
	gotDefault, err := resolveCompletionInstallTarget("zsh", "", false, mapEnvLookup(map[string]string{"HOME": home}), "linux")
	if err != nil || gotDefault.Path != filepath.Join(home, ".zshrc") || gotDefault.Kind != completionTargetRC {
		t.Fatalf("zsh default = (%+v, %v)", gotDefault, err)
	}
	gotZdot, err := resolveCompletionInstallTarget("zsh", "", false, mapEnvLookup(map[string]string{"HOME": home, "ZDOTDIR": zdot}), "darwin")
	if err != nil || gotZdot.Path != filepath.Join(zdot, ".zshrc") {
		t.Fatalf("zsh ZDOTDIR = (%+v, %v)", gotZdot, err)
	}

	xdg := filepath.Join(home, "custom-xdg")
	gotFish, err := resolveCompletionInstallTarget("fish", "", false, mapEnvLookup(map[string]string{"HOME": home, "XDG_CONFIG_HOME": xdg}), "linux")
	if err != nil || gotFish.Path != filepath.Join(xdg, "fish", "completions", "snowy.fish") || gotFish.Kind != completionTargetFile {
		t.Fatalf("fish xdg = (%+v, %v)", gotFish, err)
	}
	gotRC, err := resolveCompletionInstallTarget("fish", "~/.config/fish/config.fish", true, mapEnvLookup(map[string]string{"HOME": home}), "linux")
	if err != nil || gotRC.Path != filepath.Join(home, ".config", "fish", "config.fish") || gotRC.Kind != completionTargetRC {
		t.Fatalf("fish custom config.fish = (%+v, %v)", gotRC, err)
	}
}

func TestCompletionTargetPathBashDarwinAndLinux(t *testing.T) {
	t.Parallel()

	cleanHome := t.TempDir()
	if got, err := resolveCompletionInstallTarget("bash", "", false, mapEnvLookup(map[string]string{"HOME": cleanHome}), "darwin"); err != nil || got.Path != filepath.Join(cleanHome, ".bash_profile") {
		t.Fatalf("darwin clean home = (%+v, %v)", got, err)
	}
	if got, err := resolveCompletionInstallTarget("bash", "", false, mapEnvLookup(map[string]string{"HOME": cleanHome}), "linux"); err != nil || got.Path != filepath.Join(cleanHome, ".bashrc") {
		t.Fatalf("linux clean home = (%+v, %v)", got, err)
	}

	sourcingHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(sourcingHome, ".bash_profile"), []byte("[ -f ~/.bashrc ] && source ~/.bashrc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveCompletionInstallTarget("bash", "", false, mapEnvLookup(map[string]string{"HOME": sourcingHome}), "darwin"); err != nil || got.Path != filepath.Join(sourcingHome, ".bashrc") {
		t.Fatalf("darwin sourcing bash_profile = (%+v, %v)", got, err)
	}

	standaloneHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(standaloneHome, ".bash_profile"), []byte("export PATH=/usr/local/bin:$PATH\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveCompletionInstallTarget("bash", "", false, mapEnvLookup(map[string]string{"HOME": standaloneHome}), "darwin"); err != nil || got.Path != filepath.Join(standaloneHome, ".bash_profile") {
		t.Fatalf("darwin standalone bash_profile = (%+v, %v)", got, err)
	}

	profileOnlyHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(profileOnlyHome, ".profile"), []byte("export FOO=bar\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gotProf, err := resolveCompletionInstallTarget("bash", "", false, mapEnvLookup(map[string]string{"HOME": profileOnlyHome}), "darwin")
	if err != nil || gotProf.Path != filepath.Join(profileOnlyHome, ".bashrc") || !strings.Contains(gotProf.Note, "~/.profile") {
		t.Fatalf("darwin .profile only = (%+v, %v)", gotProf, err)
	}
}

func TestCompletionTargetPathPowerShell(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	xdg := filepath.Join(home, "xdg")
	gotUnix, err := resolveCompletionInstallTarget("powershell", "", false, mapEnvLookup(map[string]string{"HOME": home, "XDG_CONFIG_HOME": xdg}), "darwin")
	if err != nil || gotUnix.Path != filepath.Join(xdg, "powershell", "Microsoft.PowerShell_profile.ps1") {
		t.Fatalf("powershell unix = (%+v, %v)", gotUnix, err)
	}

	winHome := t.TempDir()
	winPS5Dir := filepath.Join(winHome, "Documents", "WindowsPowerShell")
	if err := os.MkdirAll(winPS5Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	gotWin5, err := resolveCompletionInstallTarget("powershell", "", false, mapEnvLookup(map[string]string{"USERPROFILE": winHome}), "windows")
	if err != nil || gotWin5.Path != filepath.Join(winPS5Dir, "Microsoft.PowerShell_profile.ps1") {
		t.Fatalf("powershell windows 5.1 = (%+v, %v)", gotWin5, err)
	}
	gotWin7, err := resolveCompletionInstallTarget("powershell", "", false, mapEnvLookup(map[string]string{
		"USERPROFILE":                     winHome,
		"POWERSHELL_DISTRIBUTION_CHANNEL": "MSI:Windows 10 Pro",
	}), "windows")
	if err != nil || gotWin7.Path != filepath.Join(winHome, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1") {
		t.Fatalf("powershell windows 7 = (%+v, %v)", gotWin7, err)
	}
}

func TestCompletionInstallAndUninstallLifecycleAllShells(t *testing.T) {
	t.Parallel()

	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			assertCompletionLifecycleForShell(t, shell)
		})
	}
}

func assertCompletionLifecycleForShell(t *testing.T, shell string) {
	t.Helper()

	home := t.TempDir()
	ctx := completionEnvCtx(map[string]string{
		"HOME":            home,
		"XDG_CONFIG_HOME": filepath.Join(home, "xdg"),
		"SHELL":           "/usr/bin/" + shell,
	})

	// 1. Dry-run creates nothing.
	dryRes := decodeInstallResult(t, execCLIWithCtx(ctx, nil, "completion", "install", shell, "--dry-run", "-o", "json"), "dry-run "+shell)
	if dryRes.Shell != shell || dryRes.Status != "installed" || !dryRes.Changed || !dryRes.DryRun {
		t.Fatalf("dryRes = %+v", dryRes)
	}
	if _, err := os.Stat(dryRes.Path); !os.IsNotExist(err) {
		t.Fatalf("dry-run created %s (stat err=%v)", dryRes.Path, err)
	}

	// 2. Real install writes markers and reload hint (for RC shells).
	instRes := decodeInstallResult(t, execCLIWithCtx(ctx, nil, "completion", "install", shell, "-o", "json"), "install "+shell)
	if instRes.Status != "installed" || !instRes.Changed || instRes.DryRun {
		t.Fatalf("instRes = %+v", instRes)
	}
	if (shell == "fish") != (instRes.ReloadCommand == "") {
		t.Fatalf("%s reload_command = %q", shell, instRes.ReloadCommand)
	}
	firstBytes, err := os.ReadFile(instRes.Path)
	if err != nil || !strings.Contains(string(firstBytes), completionMarkerStart) || !strings.Contains(string(firstBytes), completionMarkerEnd) {
		t.Fatalf("installed file %s missing markers (err=%v)", instRes.Path, err)
	}

	// 3. Re-running install is idempotent.
	againRes := decodeInstallResult(t, execCLIWithCtx(ctx, nil, "completion", "install", shell, "-o", "json"), "second install "+shell)
	if againRes.Status != "unchanged" || againRes.Changed {
		t.Fatalf("second install = %+v, want unchanged", againRes)
	}
	assertReadFileEquals(t, instRes.Path, string(firstBytes))

	// 4. Toggling --no-descriptions updates in place.
	updRes := decodeInstallResult(t, execCLIWithCtx(ctx, nil, "completion", "install", shell, "--no-descriptions", "-o", "json"), "update "+shell)
	if updRes.Status != "updated" || !updRes.Changed || !updRes.NoDescriptions {
		t.Fatalf("updRes = %+v", updRes)
	}
	updatedBytes, err := os.ReadFile(instRes.Path)
	if err != nil || bytes.Equal(firstBytes, updatedBytes) {
		t.Fatalf("expected --no-descriptions update to change %s", instRes.Path)
	}

	// 5. Uninstall dry-run previews without modifying.
	unDryRes := decodeUninstallResult(t, execCLIWithCtx(ctx, nil, "completion", "uninstall", shell, "--dry-run", "-o", "json"), "uninstall dry-run "+shell)
	if unDryRes.Status != "uninstalled" || !unDryRes.Changed || !unDryRes.DryRun {
		t.Fatalf("unDryRes = %+v", unDryRes)
	}
	assertReadFileEquals(t, instRes.Path, string(updatedBytes))

	// 6. Real uninstall removes managed block or deletes fish file, then second run is unchanged.
	unRes := decodeUninstallResult(t, execCLIWithCtx(ctx, nil, "completion", "uninstall", shell, "-o", "json"), "uninstall "+shell)
	if unRes.Status != "uninstalled" || !unRes.Changed || unRes.DryRun {
		t.Fatalf("unRes = %+v", unRes)
	}
	assertPostUninstallFileState(t, shell, instRes.Path, unRes)

	unAgainRes := decodeUninstallResult(t, execCLIWithCtx(ctx, nil, "completion", "uninstall", shell, "-o", "json"), "second uninstall "+shell)
	if unAgainRes.Status != "unchanged" || unAgainRes.Changed {
		t.Fatalf("second uninstall = %+v, want unchanged", unAgainRes)
	}
}

func assertPostUninstallFileState(t *testing.T, shell, path string, res completionUninstallResult) {
	t.Helper()
	if shell == "fish" {
		if !res.RemovedFile {
			t.Fatalf("expected removed_file=true for fish, got %+v", res)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("expected fish completion file %s to be deleted", path)
		}
		return
	}
	remBytes, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(remBytes)) != "" {
		t.Fatalf("expected empty RC file after uninstalling sole block, got (%q, %v)", string(remBytes), err)
	}
}

func TestCompletionInstallPreservesSymlinkPermissionsAndSurroundingLines(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink/chmod test")
	}

	home := t.TempDir()
	dotfiles := filepath.Join(home, "dotfiles")
	if err := os.MkdirAll(dotfiles, 0o700); err != nil {
		t.Fatal(err)
	}
	realRC := filepath.Join(dotfiles, "zshrc")
	initial := "export EDITOR=nvim\nalias ll='ls -la'\n"
	if err := os.WriteFile(realRC, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	linkRC := filepath.Join(home, ".zshrc")
	if err := os.Symlink(realRC, linkRC); err != nil {
		t.Fatal(err)
	}

	ctx := completionEnvCtx(map[string]string{"HOME": home, "SHELL": "/bin/zsh"})
	if res := execCLIWithCtx(ctx, nil, "completion", "install"); res.Code != ExitOK {
		t.Fatalf("install through symlink failed: %+v", res)
	}
	linfo, err := os.Lstat(linkRC)
	if err != nil || linfo.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected %s to remain a symlink, lstat=(%v, %v)", linkRC, linfo, err)
	}
	rinfo, err := os.Stat(realRC)
	if err != nil || rinfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected real dotfile perm 0600, got (%v, %v)", rinfo.Mode().Perm(), err)
	}
	afterInstall, err := os.ReadFile(realRC)
	if err != nil || !strings.HasPrefix(string(afterInstall), initial+"\n"+completionMarkerStart+"\n") {
		t.Fatalf("unexpected file contents after install: (%q, %v)", string(afterInstall), err)
	}

	if un := execCLIWithCtx(ctx, nil, "completion", "uninstall"); un.Code != ExitOK {
		t.Fatalf("uninstall through symlink failed: %+v", un)
	}
	assertReadFileEquals(t, realRC, initial)

	// Symlinked fish completion file keeps symlink intact and clears target dotfile on uninstall.
	realFish := filepath.Join(dotfiles, "snowy.fish")
	if err := os.WriteFile(realFish, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	fishLinkDir := filepath.Join(home, "xdg", "fish", "completions")
	if err := os.MkdirAll(fishLinkDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fishLink := filepath.Join(fishLinkDir, "snowy.fish")
	if err := os.Symlink(realFish, fishLink); err != nil {
		t.Fatal(err)
	}
	fishCtx := completionEnvCtx(map[string]string{
		"HOME":            home,
		"XDG_CONFIG_HOME": filepath.Join(home, "xdg"),
		"SHELL":           "/usr/bin/fish",
	})
	if res := execCLIWithCtx(fishCtx, nil, "completion", "install"); res.Code != ExitOK {
		t.Fatalf("fish symlink install failed: %+v", res)
	}
	fishUn := decodeUninstallResult(t, execCLIWithCtx(fishCtx, nil, "completion", "uninstall", "-o", "json"), "fish symlink uninstall")
	if fishUn.Status != "uninstalled" || !fishUn.Changed || fishUn.RemovedFile {
		t.Fatalf("fish symlink uninstall = %+v, want uninstalled with removed_file=false", fishUn)
	}
	if flinfo, err := os.Lstat(fishLink); err != nil || flinfo.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected fish symlink %s to remain intact, lstat=(%v, %v)", fishLink, flinfo, err)
	}
	assertReadFileEquals(t, realFish, "")
}

func TestCompletionInstallPreservesMixedLineEndings(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	rc := filepath.Join(home, ".bashrc")
	// Mostly LF POSIX rc file with one accidental CRLF line.
	mixed := "export A=1\nexport B=2\r\nexport C=3\n"
	if err := os.WriteFile(rc, []byte(mixed), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := completionEnvCtx(map[string]string{"HOME": home, "SHELL": "/bin/bash"})

	if res := execCLIWithCtx(ctx, nil, "completion", "install", "bash", "--file", rc); res.Code != ExitOK {
		t.Fatalf("install mixed EOL: %+v", res)
	}
	afterInstall, err := os.ReadFile(rc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(afterInstall), mixed+"\n"+completionMarkerStart+"\n") {
		t.Fatalf("mixed EOL file was rewritten unexpectedly:\n%q", string(afterInstall))
	}
	if strings.Contains(string(afterInstall), "export A=1\r\n") || strings.Contains(string(afterInstall), completionMarkerStart+"\r\n") {
		t.Fatalf("LF lines or inserted block were converted to CRLF:\n%q", string(afterInstall))
	}

	if res := execCLIWithCtx(ctx, nil, "completion", "uninstall", "bash", "--file", rc); res.Code != ExitOK {
		t.Fatalf("uninstall mixed EOL: %+v", res)
	}
	assertReadFileEquals(t, rc, mixed)
}

func TestCompletionInstallPreservesCRLFAndManualHooks(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	profilePath := filepath.Join(home, "profile.ps1")
	initial := "Set-PSReadLineOption -EditMode Emacs\r\n"
	if err := os.WriteFile(profilePath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := completionEnvCtx(map[string]string{"HOME": home, "SHELL": "/bin/zsh"})

	if res := execCLIWithCtx(ctx, nil, "completion", "install", "powershell", "--file", profilePath); res.Code != ExitOK {
		t.Fatalf("install powershell CRLF: %+v", res)
	}
	installed, err := os.ReadFile(profilePath)
	if err != nil || !strings.Contains(string(installed), completionMarkerStart+"\r\n") {
		t.Fatalf("expected CRLF preserved, got (%q, %v)", string(installed), err)
	}
	if res := execCLIWithCtx(ctx, nil, "completion", "uninstall", "powershell", "--file", profilePath); res.Code != ExitOK {
		t.Fatalf("uninstall powershell CRLF: %+v", res)
	}
	assertReadFileEquals(t, profilePath, initial)

	// Existing manual hook is left untouched; commented-out hook does not block install.
	rc := filepath.Join(home, ".zshrc")
	manual := "export PATH=/usr/local/bin:$PATH\nsource <(snowy completion zsh)\n"
	if err := os.WriteFile(rc, []byte(manual), 0o600); err != nil {
		t.Fatal(err)
	}
	instRes := decodeInstallResult(t, execCLIWithCtx(ctx, nil, "completion", "install", "-o", "json"), "manual install")
	if instRes.Status != "unchanged" || instRes.Changed || !strings.Contains(instRes.Note, "manual") {
		t.Fatalf("instRes = %+v, want unchanged with manual note", instRes)
	}
	unRes := decodeUninstallResult(t, execCLIWithCtx(ctx, nil, "completion", "uninstall", "-o", "json"), "manual uninstall")
	if unRes.Status != "unchanged" || unRes.Changed || !strings.Contains(unRes.Note, "manual") {
		t.Fatalf("unRes = %+v, want unchanged with manual note", unRes)
	}
	assertReadFileEquals(t, rc, manual)

	if err := os.WriteFile(rc, []byte("# source <(snowy completion zsh)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	instRes2 := decodeInstallResult(t, execCLIWithCtx(ctx, nil, "completion", "install", "-o", "json"), "commented install")
	if instRes2.Status != "installed" {
		t.Fatalf("install after commented line = %+v, want installed", instRes2)
	}
}

func TestCompletionInstallSafetyGuards(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	ctx := completionEnvCtx(map[string]string{"HOME": home, "SHELL": "/bin/zsh"})

	// Malformed markers fail without modifying the file.
	badRC := filepath.Join(home, "bad.zshrc")
	malformed := "export A=1\n" + completionMarkerStart + "\neval \"$(snowy completion zsh)\"\n"
	if err := os.WriteFile(badRC, []byte(malformed), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := execCLIWithCtx(ctx, nil, "completion", "install", "zsh", "--file", badRC); res.Code == ExitOK || !strings.Contains(res.Stderr, "malformed") {
		t.Fatalf("malformed install = %+v, want malformed error", res)
	}
	if res := execCLIWithCtx(ctx, nil, "completion", "uninstall", "zsh", "--file", badRC); res.Code == ExitOK || !strings.Contains(res.Stderr, "malformed") {
		t.Fatalf("malformed uninstall = %+v, want malformed error", res)
	}
	assertReadFileEquals(t, badRC, malformed)

	// Invalid --file values fail with ExitUsage.
	if res := execCLIWithCtx(ctx, nil, "completion", "install", "zsh", "--file", ""); res.Code != ExitUsage {
		t.Fatalf("empty --file = %+v, want exit %d", res, ExitUsage)
	}
	if res := execCLIWithCtx(ctx, nil, "completion", "install", "zsh", "--file", home); res.Code != ExitUsage {
		t.Fatalf("directory --file = %+v, want exit %d", res, ExitUsage)
	}

	if runtime.GOOS != "windows" {
		roRC := filepath.Join(home, "readonly.zshrc")
		if err := os.WriteFile(roRC, []byte("export A=1\n"), 0o444); err != nil {
			t.Fatal(err)
		}
		roRes := execCLIWithCtx(ctx, nil, "completion", "install", "zsh", "--file", roRC)
		if roRes.Code == ExitOK || !strings.Contains(roRes.Stderr, "snowy completion zsh") {
			t.Fatalf("read-only install = %+v, want error with manual completion hint", roRes)
		}

		// Read-only uninstall error must advise manual removal, not loading completions.
		roUnRC := filepath.Join(home, "readonly-uninstall.zshrc")
		zBlock, err := buildCompletionManagedBlock(NewRootCmd(strings.NewReader(""), io.Discard, io.Discard), "zsh", completionTargetRC, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(roUnRC, []byte("export A=1\n\n"+zBlock+"\n"), 0o444); err != nil {
			t.Fatal(err)
		}
		roUnRes := execCLIWithCtx(ctx, nil, "completion", "uninstall", "zsh", "--file", roUnRC)
		if roUnRes.Code == ExitOK || strings.Contains(roUnRes.Stderr, "load completions manually") || !strings.Contains(roUnRes.Stderr, "remove the snowy completion block") {
			t.Fatalf("read-only uninstall = %+v, want manual removal hint", roUnRes)
		}
	}
}

func TestCompletionUninstallFallbackAndConcurrentModification(t *testing.T) {
	t.Parallel()

	home := t.TempDir()

	// macOS Bash uninstall locates managed block in fallback ~/.bash_profile even when ~/.bashrc has malformed markers.
	bashrc := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(bashrc, []byte(completionMarkerStart+"\n# unclosed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bashProfile := filepath.Join(home, ".bash_profile")
	block, err := buildCompletionManagedBlock(NewRootCmd(strings.NewReader(""), io.Discard, io.Discard), "bash", completionTargetRC, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bashProfile, []byte("source ~/.bashrc\n\n"+block+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	candidates, err := resolveCompletionUninstallTargets("bash", "", false, mapEnvLookup(map[string]string{"HOME": home}), "darwin")
	if err != nil || candidates[0].Path != bashrc {
		t.Fatalf("darwin uninstall candidates = (%+v, %v)", candidates, err)
	}
	target, _, plan, err := selectUninstallTarget(candidates, "bash")
	if err != nil || !plan.changed || target.Path != bashProfile {
		t.Fatalf("selectUninstallTarget = (%+v, %+v, %v), want %s changed", target, plan, err, bashProfile)
	}

	// Concurrent modification between read and write fails with ExitConflict without clobbering.
	raceRC := filepath.Join(home, "race.zshrc")
	if err := os.WriteFile(raceRC, []byte("export A=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := readShellConfigFile(raceRC)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(raceRC, []byte("export A=1\nexport CONCURRENT=2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeErr := writeShellConfigFile(raceRC, []byte("clobber\n"), "zsh", "install", snap)
	if writeErr == nil || classifyError(writeErr).ExitCode != ExitConflict {
		t.Fatalf("concurrent write error = %v, want ExitConflict", writeErr)
	}
	assertReadFileEquals(t, raceRC, "export A=1\nexport CONCURRENT=2\n")
}

func TestCompletionInstallOutputsCompletionsAndFishConfigFile(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	ctx := completionEnvCtx(map[string]string{
		"HOME":            home,
		"XDG_CONFIG_HOME": filepath.Join(home, "xdg"),
		"SHELL":           "/bin/zsh",
	})

	dryTable := execCLIWithCtx(ctx, nil, "completion", "install", "--dry-run")
	if dryTable.Code != ExitOK || !strings.Contains(dryTable.Stdout, "DRY_RUN") || !strings.Contains(dryTable.Stdout, completionMarkerStart) {
		t.Fatalf("table dry-run = %+v", dryTable)
	}

	yamlRes := execCLIWithCtx(ctx, nil, "completion", "install", "-o", "yaml")
	var parsedYAML completionInstallResult
	if yamlRes.Code != ExitOK || yaml.Unmarshal([]byte(yamlRes.Stdout), &parsedYAML) != nil || parsedYAML.Status != "installed" || parsedYAML.Shell != "zsh" {
		t.Fatalf("install -o yaml = %+v (parsed=%+v)", yamlRes, parsedYAML)
	}

	quietRes := execCLIWithCtx(ctx, nil, "completion", "uninstall", "-q")
	if quietRes.Code != ExitOK || quietRes.Stdout != "" || quietRes.Stderr != "" {
		t.Fatalf("uninstall -q = %+v, want silent exit 0", quietRes)
	}

	fishConfig := filepath.Join(home, "xdg", "fish", "config.fish")
	if err := os.MkdirAll(filepath.Dir(fishConfig), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fishConfig, []byte("set -gx EDITOR nvim\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fishInst := execCLIWithCtx(ctx, nil, "completion", "install", "fish", "--file", fishConfig)
	if fishInst.Code != ExitOK || !strings.Contains(fishInst.Stdout, "RELOAD") {
		t.Fatalf("fish config.fish install = %+v", fishInst)
	}
	fishRaw, _ := os.ReadFile(fishConfig)
	if !strings.Contains(string(fishRaw), "command snowy completion fish | source") {
		t.Fatalf("fish config.fish missing concise hook:\n%s", string(fishRaw))
	}
	fishUnRes := decodeUninstallResult(t, execCLIWithCtx(ctx, nil, "completion", "uninstall", "fish", "--file", fishConfig, "-o", "json"), "fish config.fish uninstall")
	if fishUnRes.RemovedFile {
		t.Fatalf("fish config.fish must not be deleted on uninstall: %+v", fishUnRes)
	}
	assertReadFileEquals(t, fishConfig, "set -gx EDITOR nvim\n")

	assertJSONErrorEnvelope(t, execCLIWithCtx(ctx, nil, "completion", "install", "tcsh", "-o", "json"), ExitUsage, "invalid_argument", 0)

	for _, tc := range []struct {
		args      []string
		wantCands []string
		wantDir   string
	}{
		{[]string{"__complete", "completion", "install", ""}, []string{"bash", "zsh", "fish", "powershell"}, ":4"},
		{[]string{"__complete", "completion", "install", "zsh", ""}, nil, ":4"},
		{[]string{"__complete", "completion", "uninstall", ""}, []string{"bash", "zsh", "fish", "powershell"}, ":4"},
		{[]string{"__complete", "completion", "uninstall", "bash", ""}, nil, ":4"},
		{[]string{"__complete", "completion", "install", "--output", ""}, []string{"table", "json", "yaml"}, ":4"},
		{[]string{"__complete", "completion", "install", "--file", ""}, nil, ":0"},
	} {
		res := execCLIWithCtx(ctx, nil, tc.args...)
		cands, dir := parseCompleteOutput(t, res.Stdout)
		if res.Code != ExitOK || dir != tc.wantDir || !slices.Equal(cands, tc.wantCands) {
			t.Errorf("%v = (%v, %q, code=%d), want (%v, %q, 0)", tc.args, cands, dir, res.Code, tc.wantCands, tc.wantDir)
		}
	}
}

func TestCompletionInstallGeneratedFilesShellSyntaxAndGracefulNoBinary(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	ctx := completionEnvCtx(map[string]string{
		"HOME":            home,
		"XDG_CONFIG_HOME": filepath.Join(home, "xdg"),
	})

	for _, sc := range []struct{ shell, bin string }{
		{"bash", "bash"},
		{"zsh", "zsh"},
		{"fish", "fish"},
	} {
		binPath, err := exec.LookPath(sc.bin)
		if err != nil {
			continue
		}
		out := decodeInstallResult(t, execCLIWithCtx(ctx, nil, "completion", "install", sc.shell, "-o", "json"), "install "+sc.shell)

		syntaxCmd := exec.CommandContext(t.Context(), binPath, "-n", out.Path) //nolint:gosec // G204: fixed shell syntax check
		var syntaxErr bytes.Buffer
		syntaxCmd.Stderr = &syntaxErr
		if err := syntaxCmd.Run(); err != nil {
			t.Fatalf("%s -n %s failed: %v (%s)", sc.shell, out.Path, err, syntaxErr.String())
		}

		if sc.shell == "bash" || sc.shell == "zsh" {
			runCmd := exec.CommandContext(t.Context(), binPath, "-c", `source "$1"`, "_", out.Path) //nolint:gosec // G204: fixed shell smoke check
			runCmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "ZDOTDIR=" + home}
			var runOut, runErr bytes.Buffer
			runCmd.Stdout = &runOut
			runCmd.Stderr = &runErr
			if err := runCmd.Run(); err != nil || runErr.Len() != 0 {
				t.Fatalf("sourcing installed %s file without snowy on PATH failed: err=%v stdout=%q stderr=%q", sc.shell, err, runOut.String(), runErr.String())
			}
		}
	}
}
