package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
)

const (
	completionMarkerStart = "# >>> snowy completion >>>"
	completionMarkerEnd   = "# <<< snowy completion <<<"
)

var supportedCompletionShells = []string{"bash", "zsh", "fish", "powershell"}

type completionTargetKind int

const (
	completionTargetRC completionTargetKind = iota
	completionTargetFile
)

type completionTarget struct {
	Path string
	Kind completionTargetKind
	Note string
}

type completionInstallOptions struct {
	file           string
	fileSet        bool
	dryRun         bool
	noDescriptions bool
}

type completionUninstallOptions struct {
	file    string
	fileSet bool
	dryRun  bool
}

type completionInstallResult struct {
	Shell          string `json:"shell" yaml:"shell"`
	Path           string `json:"path" yaml:"path"`
	Status         string `json:"status" yaml:"status"`
	Changed        bool   `json:"changed" yaml:"changed"`
	DryRun         bool   `json:"dry_run" yaml:"dry_run"`
	NoDescriptions bool   `json:"no_descriptions,omitempty" yaml:"no_descriptions,omitempty"`
	ReloadCommand  string `json:"reload_command,omitempty" yaml:"reload_command,omitempty"`
	Note           string `json:"note,omitempty" yaml:"note,omitempty"`
}

type completionUninstallResult struct {
	Shell       string `json:"shell" yaml:"shell"`
	Path        string `json:"path" yaml:"path"`
	Status      string `json:"status" yaml:"status"`
	Changed     bool   `json:"changed" yaml:"changed"`
	DryRun      bool   `json:"dry_run" yaml:"dry_run"`
	RemovedFile bool   `json:"removed_file,omitempty" yaml:"removed_file,omitempty"`
	Note        string `json:"note,omitempty" yaml:"note,omitempty"`
}

func newCompletionCmd() *cobra.Command {
	var noDescriptions bool

	cmd := &cobra.Command{
		Use:   "completion <bash|zsh|fish|powershell>",
		Short: "Generate or install shell completions",
		Long: "Generate or install shell autocompletion for bash, zsh, fish, or powershell\n" +
			"covering commands, enum flags, local profiles, Control-Plane resources, and\n" +
			"s3:// URIs.\n\n" +
			"Run `snowy completion install` to configure your active shell automatically,\n" +
			"or pass a shell name to print the raw completion script to stdout (pass\n" +
			"--no-descriptions to omit completion hints).",
		Example: "  # Automatically configure completions for your active shell\n" +
			"  snowy completion install\n\n" +
			"  # Preview changes without modifying shell configuration\n" +
			"  snowy completion install --dry-run\n\n" +
			"  # Remove managed completions from your shell configuration\n" +
			"  snowy completion uninstall\n\n" +
			"  # Print a raw completion script to stdout for manual setup\n" +
			"  snowy completion bash\n" +
			"  snowy completion zsh\n" +
			"  snowy completion fish\n" +
			"  snowy completion powershell",
		Args: cobra.MaximumNArgs(1),
		ValidArgsFunction: func(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			return completeEnum(supportedCompletionShells...)(nil, args, toComplete)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				if cmd.Flags().Changed("no-descriptions") {
					return usageError("specify a shell (bash, zsh, fish, or powershell) or run `snowy completion install --no-descriptions`")
				}
				return cmd.Help()
			}
			return writeCompletionScript(cmd.Root(), cmd.OutOrStdout(), args[0], noDescriptions)
		},
	}
	cmd.Flags().BoolVar(&noDescriptions, "no-descriptions", false, "Disable completion descriptions")
	cmd.AddCommand(
		newCompletionInstallCmd(),
		newCompletionUninstallCmd(),
	)
	return cmd
}

func newCompletionInstallCmd() *cobra.Command {
	var opts completionInstallOptions

	cmd := &cobra.Command{
		Use:   "install [bash|zsh|fish|powershell]",
		Short: "Install completions into your shell configuration",
		Long: "Automatically configure shell completions for your active shell or an explicit\n" +
			"target shell (bash, zsh, fish, or powershell).\n\n" +
			"When no shell is specified, SnowyS3 detects your login shell from $SHELL (or\n" +
			"PowerShell environment variables). If you are running a different interactive\n" +
			"shell than $SHELL, pass bash, zsh, fish, or powershell explicitly.\n\n" +
			"For bash, zsh, and powershell, SnowyS3 appends an idempotent managed block\n" +
			"to your shell configuration file (~/.bashrc or ~/.bash_profile, ${ZDOTDIR:-~}/.zshrc,\n" +
			"or your PowerShell profile). For fish, SnowyS3 writes a managed autoload file\n" +
			"to ${XDG_CONFIG_HOME:-~/.config}/fish/completions/snowy.fish.\n\n" +
			"Pass --dry-run to preview changes without writing, --file to target a custom\n" +
			"path, or --no-descriptions to omit completion hints.",
		Example: "  # Install completions for your active shell\n" +
			"  snowy completion install\n\n" +
			"  # Preview changes without modifying any files\n" +
			"  snowy completion install --dry-run\n\n" +
			"  # Install for a specific shell or custom config file\n" +
			"  snowy completion install zsh\n" +
			"  snowy completion install bash --file ~/.bashrc.local",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: completeSingleArg(completeEnum(supportedCompletionShells...)),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.fileSet = cmd.Flags().Changed("file")
			return runCompletionInstall(cmd, args, opts, runtime.GOOS)
		},
	}

	cmd.Flags().StringVarP(&opts.file, "file", "f", "", "Custom shell configuration or completion file path")
	cmd.Flags().BoolVar(&opts.dryRun, "dry-run", false, "Preview planned changes without modifying files")
	cmd.Flags().BoolVar(&opts.noDescriptions, "no-descriptions", false, "Disable completion descriptions")
	bindOutputAndQuietFlags(cmd, false)
	_ = cmd.MarkFlagFilename("file")
	return cmd
}

func newCompletionUninstallCmd() *cobra.Command {
	var opts completionUninstallOptions

	cmd := &cobra.Command{
		Use:   "uninstall [bash|zsh|fish|powershell]",
		Short: "Remove installed completions from shell configuration",
		Long: "Remove SnowyS3's managed shell completion block from your shell configuration\n" +
			"file, or delete the managed fish completion file, leaving all other lines untouched.\n\n" +
			"When no shell is specified, SnowyS3 detects your login shell from $SHELL (or\n" +
			"PowerShell environment variables); pass bash, zsh, fish, or powershell explicitly\n" +
			"if your current session differs from $SHELL. Pass --dry-run to preview removal\n" +
			"without modifying files, or --file to target a custom path.",
		Example: "  # Remove completions from your active shell\n" +
			"  snowy completion uninstall\n\n" +
			"  # Preview removal without modifying any files\n" +
			"  snowy completion uninstall --dry-run\n\n" +
			"  # Remove completions for a specific shell or custom config file\n" +
			"  snowy completion uninstall zsh\n" +
			"  snowy completion uninstall bash --file ~/.bashrc.local",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: completeSingleArg(completeEnum(supportedCompletionShells...)),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.fileSet = cmd.Flags().Changed("file")
			return runCompletionUninstall(cmd, args, opts, runtime.GOOS)
		},
	}

	cmd.Flags().StringVarP(&opts.file, "file", "f", "", "Custom shell configuration or completion file path")
	cmd.Flags().BoolVar(&opts.dryRun, "dry-run", false, "Preview planned removal without modifying files")
	bindOutputAndQuietFlags(cmd, false)
	_ = cmd.MarkFlagFilename("file")
	return cmd
}

func writeCompletionScript(root *cobra.Command, out io.Writer, shell string, noDescriptions bool) error {
	switch shell {
	case "bash":
		return root.GenBashCompletionV2(out, !noDescriptions)
	case "zsh":
		if noDescriptions {
			return root.GenZshCompletionNoDesc(out)
		}
		return root.GenZshCompletion(out)
	case "fish":
		return root.GenFishCompletion(out, !noDescriptions)
	case "powershell":
		if noDescriptions {
			return root.GenPowerShellCompletion(out)
		}
		return root.GenPowerShellCompletionWithDesc(out)
	default:
		return usageErrorf("unsupported shell %q: expected bash, zsh, fish, or powershell", shell)
	}
}

func runCompletionInstall(cmd *cobra.Command, args []string, opts completionInstallOptions, goos string) error {
	outFmt, err := resolveCmdOutputFormat(cmd)
	if err != nil {
		return err
	}
	quiet, err := resolveCmdQuiet(cmd)
	if err != nil {
		return err
	}

	lookup := lookupEnv(cmd)
	shell, err := resolveTargetShell(args, lookup, goos)
	if err != nil {
		return err
	}
	target, err := resolveCompletionInstallTarget(shell, opts.file, opts.fileSet, lookup, goos)
	if err != nil {
		return err
	}

	block, err := buildCompletionManagedBlock(cmd.Root(), shell, target.Kind, opts.noDescriptions)
	if err != nil {
		return err
	}

	snap, err := readShellConfigFile(target.Path)
	if err != nil {
		return err
	}

	updated, status, note, err := planManagedBlockInstall(snap, block, shell, target)
	if err != nil {
		return err
	}
	changed := status == "installed" || status == "updated"

	if changed && !opts.dryRun {
		if err := writeShellConfigFile(target.Path, []byte(updated), shell, "install", snap); err != nil {
			return err
		}
	}

	res := completionInstallResult{
		Shell:          shell,
		Path:           target.Path,
		Status:         status,
		Changed:        changed,
		DryRun:         opts.dryRun,
		NoDescriptions: opts.noDescriptions,
		Note:           mergeCompletionNotes(note, target.Note),
	}
	if changed && !opts.dryRun && target.Kind == completionTargetRC {
		res.ReloadCommand = formatShellReloadCommand(shell, target.Path)
	}

	return renderCompletionInstallResult(cmd, outFmt, quiet, res, target.Kind, block)
}

func runCompletionUninstall(cmd *cobra.Command, args []string, opts completionUninstallOptions, goos string) error {
	outFmt, err := resolveCmdOutputFormat(cmd)
	if err != nil {
		return err
	}
	quiet, err := resolveCmdQuiet(cmd)
	if err != nil {
		return err
	}

	lookup := lookupEnv(cmd)
	shell, err := resolveTargetShell(args, lookup, goos)
	if err != nil {
		return err
	}
	candidates, err := resolveCompletionUninstallTargets(shell, opts.file, opts.fileSet, lookup, goos)
	if err != nil {
		return err
	}

	target, snap, plan, err := selectUninstallTarget(candidates, shell)
	if err != nil {
		return err
	}

	if plan.changed && !opts.dryRun {
		if plan.removeFile {
			if err := removeShellConfigFile(target.Path, snap); err != nil {
				return err
			}
		} else if snap.exists {
			if err := writeShellConfigFile(target.Path, []byte(plan.updated), shell, "uninstall", snap); err != nil {
				return err
			}
		}
	}

	res := completionUninstallResult{
		Shell:       shell,
		Path:        target.Path,
		Status:      plan.status,
		Changed:     plan.changed,
		DryRun:      opts.dryRun,
		RemovedFile: plan.removeFile,
		Note:        plan.note,
	}
	return renderCompletionUninstallResult(cmd, outFmt, quiet, res)
}

func resolveTargetShell(args []string, lookup envLookup, goos string) (string, error) {
	if len(args) > 0 {
		shell := args[0]
		if !slices.Contains(supportedCompletionShells, shell) {
			return "", usageErrorf("unsupported shell %q: expected bash, zsh, fish, or powershell", shell)
		}
		return shell, nil
	}
	return detectActiveShell(lookup, goos)
}

func detectActiveShell(lookup envLookup, goos string) (string, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if v, ok := lookup("POWERSHELL_DISTRIBUTION_CHANNEL"); ok && strings.TrimSpace(v) != "" {
		return "powershell", nil
	}
	if rawShell, ok := lookup("SHELL"); ok && strings.TrimSpace(rawShell) != "" {
		base := shellBaseName(rawShell)
		switch base {
		case "bash", "zsh", "fish":
			return base, nil
		case "pwsh", "powershell":
			return "powershell", nil
		default:
			return "", usageErrorf("unsupported active shell %q (from $SHELL): expected bash, zsh, fish, or powershell; pass an explicit shell argument", base)
		}
	}
	if goos == "windows" {
		if v, ok := lookup("PSModulePath"); ok && strings.TrimSpace(v) != "" {
			return "powershell", nil
		}
	}
	return "", usageError("could not detect active shell ($SHELL is not set); specify one explicitly: bash, zsh, fish, or powershell")
}

func shellBaseName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.LastIndexAny(trimmed, `/\`); idx >= 0 {
		trimmed = trimmed[idx+1:]
	}
	trimmed = strings.ToLower(trimmed)
	return strings.TrimSuffix(trimmed, ".exe")
}

func resolveCompletionHomeDir(lookup envLookup, goos string) (string, error) {
	allowHostFallback := lookup == nil
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if goos == "windows" {
		if v, ok := lookup("USERPROFILE"); ok && strings.TrimSpace(v) != "" {
			return filepath.Clean(strings.TrimSpace(v)), nil
		}
	}
	if v, ok := lookup("HOME"); ok && strings.TrimSpace(v) != "" {
		return filepath.Clean(strings.TrimSpace(v)), nil
	}
	if !allowHostFallback {
		return "", errors.New("resolve home directory: HOME is not set in isolated environment")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Clean(home), nil
}

func resolveXDGConfigHome(lookup envLookup, home string) string {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if xdg, ok := lookup("XDG_CONFIG_HOME"); ok && strings.TrimSpace(xdg) != "" {
		return filepath.Clean(strings.TrimSpace(xdg))
	}
	return filepath.Join(home, ".config")
}

func expandTildePath(raw string, lookup envLookup, goos string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", usageError("--file path must not be empty")
	}
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		home, err := resolveCompletionHomeDir(lookup, goos)
		if err != nil {
			return "", err
		}
		if trimmed == "~" {
			return home, nil
		}
		return filepath.Join(home, trimmed[2:]), nil
	}
	return filepath.Clean(trimmed), nil
}

func resolveCompletionInstallTarget(shell, customFile string, customFileSet bool, lookup envLookup, goos string) (completionTarget, error) {
	kind := completionTargetRC
	if shell == "fish" {
		kind = completionTargetFile
	}
	if customFileSet {
		expanded, err := expandTildePath(customFile, lookup, goos)
		if err != nil {
			return completionTarget{}, err
		}
		if shell == "fish" && strings.EqualFold(filepath.Base(expanded), "config.fish") {
			kind = completionTargetRC
		}
		return completionTarget{Path: expanded, Kind: kind}, nil
	}

	home, err := resolveCompletionHomeDir(lookup, goos)
	if err != nil {
		return completionTarget{}, err
	}
	envFn := lookup
	if envFn == nil {
		envFn = os.LookupEnv
	}

	switch shell {
	case "zsh":
		if zdotdir, ok := envFn("ZDOTDIR"); ok && strings.TrimSpace(zdotdir) != "" {
			return completionTarget{Path: filepath.Join(strings.TrimSpace(zdotdir), ".zshrc"), Kind: completionTargetRC}, nil
		}
		return completionTarget{Path: filepath.Join(home, ".zshrc"), Kind: completionTargetRC}, nil
	case "bash":
		return resolveBashTarget(home, goos), nil
	case "fish":
		cfgHome := resolveXDGConfigHome(lookup, home)
		return completionTarget{Path: filepath.Join(cfgHome, "fish", "completions", "snowy.fish"), Kind: completionTargetFile}, nil
	case "powershell":
		return completionTarget{Path: resolvePowerShellProfilePath(home, lookup, goos), Kind: completionTargetRC}, nil
	default:
		return completionTarget{}, usageErrorf("unsupported shell %q: expected bash, zsh, fish, or powershell", shell)
	}
}

func resolveBashTarget(home, goos string) completionTarget {
	bashrc := filepath.Join(home, ".bashrc")
	if goos != "darwin" {
		return completionTarget{Path: bashrc, Kind: completionTargetRC}
	}

	bashProfile := filepath.Join(home, ".bash_profile")
	if fileExists(bashProfile) {
		if fileMentionsBashrc(bashProfile) {
			return completionTarget{Path: bashrc, Kind: completionTargetRC}
		}
		return completionTarget{Path: bashProfile, Kind: completionTargetRC}
	}
	if fileExists(bashrc) {
		return completionTarget{Path: bashrc, Kind: completionTargetRC}
	}
	bashLogin := filepath.Join(home, ".bash_login")
	if fileExists(bashLogin) {
		return completionTarget{Path: bashLogin, Kind: completionTargetRC}
	}
	if fileExists(filepath.Join(home, ".profile")) {
		return completionTarget{
			Path: bashrc,
			Kind: completionTargetRC,
			Note: "ensure ~/.profile sources ~/.bashrc in login shells",
		}
	}
	return completionTarget{Path: bashProfile, Kind: completionTargetRC}
}

func resolvePowerShellProfilePath(home string, lookup envLookup, goos string) string {
	if goos != "windows" {
		cfgHome := resolveXDGConfigHome(lookup, home)
		return filepath.Join(cfgHome, "powershell", "Microsoft.PowerShell_profile.ps1")
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}
	pwsh7 := filepath.Join(home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1")
	winPS := filepath.Join(home, "Documents", "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1")
	if v, ok := lookup("POWERSHELL_DISTRIBUTION_CHANNEL"); ok && strings.TrimSpace(v) != "" {
		return pwsh7
	}
	if dirExists(filepath.Dir(pwsh7)) {
		return pwsh7
	}
	if dirExists(filepath.Dir(winPS)) {
		return winPS
	}
	return pwsh7
}

func resolveCompletionUninstallTargets(shell, customFile string, customFileSet bool, lookup envLookup, goos string) ([]completionTarget, error) {
	primary, err := resolveCompletionInstallTarget(shell, customFile, customFileSet, lookup, goos)
	if err != nil {
		return nil, err
	}
	primary.Note = ""
	if customFileSet {
		return []completionTarget{primary}, nil
	}

	candidates := []completionTarget{primary}
	home, err := resolveCompletionHomeDir(lookup, goos)
	if err != nil {
		return candidates, nil
	}
	addUnique := func(path string, kind completionTargetKind) {
		clean := filepath.Clean(path)
		for _, existing := range candidates {
			if filepath.Clean(existing.Path) == clean {
				return
			}
		}
		candidates = append(candidates, completionTarget{Path: clean, Kind: kind})
	}

	if shell == "bash" && goos == "darwin" {
		addUnique(filepath.Join(home, ".bashrc"), completionTargetRC)
		addUnique(filepath.Join(home, ".bash_profile"), completionTargetRC)
		addUnique(filepath.Join(home, ".bash_login"), completionTargetRC)
	}
	if shell == "powershell" && goos == "windows" {
		addUnique(filepath.Join(home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1"), completionTargetRC)
		addUnique(filepath.Join(home, "Documents", "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"), completionTargetRC)
	}
	return candidates, nil
}

func buildCompletionManagedBlock(root *cobra.Command, shell string, kind completionTargetKind, noDescriptions bool) (string, error) {
	descFlag := ""
	if noDescriptions {
		descFlag = " --no-descriptions"
	}

	var body string
	switch shell {
	case "bash":
		body = strings.Join([]string{
			"if command -v snowy >/dev/null 2>&1; then",
			fmt.Sprintf(`  eval "$(command snowy completion bash%s)"`, descFlag),
			"fi",
		}, "\n")
	case "zsh":
		body = strings.Join([]string{
			"if command -v snowy >/dev/null 2>&1; then",
			"  (( $+functions[compdef] )) || { autoload -Uz compinit && compinit; }",
			fmt.Sprintf(`  eval "$(command snowy completion zsh%s)"`, descFlag),
			"fi",
		}, "\n")
	case "powershell":
		body = strings.Join([]string{
			"if (Get-Command snowy -ErrorAction SilentlyContinue) {",
			fmt.Sprintf("    snowy completion powershell%s | Out-String | Invoke-Expression", descFlag),
			"}",
		}, "\n")
	case "fish":
		if kind == completionTargetRC {
			body = strings.Join([]string{
				"if command -q snowy",
				fmt.Sprintf("  command snowy completion fish%s | source", descFlag),
				"end",
			}, "\n")
		} else {
			var buf bytes.Buffer
			if err := root.GenFishCompletion(&buf, !noDescriptions); err != nil {
				return "", fmt.Errorf("generate fish completion script: %w", err)
			}
			body = strings.TrimRight(buf.String(), "\r\n")
		}
	default:
		return "", usageErrorf("unsupported shell %q: expected bash, zsh, fish, or powershell", shell)
	}

	return completionMarkerStart + "\n" + body + "\n" + completionMarkerEnd, nil
}

type shellLine struct {
	text string
	eol  string
}

type shellConfigSnapshot struct {
	content   string
	exists    bool
	isSymlink bool
	info      os.FileInfo
}

type managedBlockSpan struct {
	found    bool
	startIdx int
	endIdx   int
}

func findManagedBlock(lines []shellLine, path string) (managedBlockSpan, error) {
	startIdx := -1
	endIdx := -1
	for i, line := range lines {
		switch strings.TrimSpace(line.text) {
		case completionMarkerStart:
			if startIdx >= 0 {
				return managedBlockSpan{}, fmt.Errorf("multiple snowy completion start markers found in %s; remove duplicate markers manually and retry", path)
			}
			startIdx = i
		case completionMarkerEnd:
			if endIdx >= 0 {
				return managedBlockSpan{}, fmt.Errorf("multiple snowy completion end markers found in %s; remove duplicate markers manually and retry", path)
			}
			endIdx = i
		}
	}
	if startIdx < 0 && endIdx < 0 {
		return managedBlockSpan{}, nil
	}
	if startIdx < 0 || endIdx < 0 || endIdx <= startIdx {
		return managedBlockSpan{}, fmt.Errorf("malformed snowy completion markers in %s; fix or remove the partial marker block manually and retry", path)
	}
	return managedBlockSpan{found: true, startIdx: startIdx, endIdx: endIdx}, nil
}

func parseShellLines(content string) (lines []shellLine, defaultEOL string) {
	crlfCount := 0
	lfCount := 0
	rest := content
	for rest != "" {
		nl := strings.IndexByte(rest, '\n')
		if nl < 0 {
			lines = append(lines, shellLine{text: rest, eol: ""})
			break
		}
		if nl > 0 && rest[nl-1] == '\r' {
			lines = append(lines, shellLine{text: rest[:nl-1], eol: "\r\n"})
			crlfCount++
		} else {
			lines = append(lines, shellLine{text: rest[:nl], eol: "\n"})
			lfCount++
		}
		rest = rest[nl+1:]
	}
	defaultEOL = "\n"
	if crlfCount > lfCount {
		defaultEOL = "\r\n"
	}
	return lines, defaultEOL
}

func makeShellLines(texts []string, eol string) []shellLine {
	out := make([]shellLine, len(texts))
	for i, t := range texts {
		out[i] = shellLine{text: t, eol: eol}
	}
	return out
}

func joinShellLines(lines []shellLine) string {
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(line.text)
		b.WriteString(line.eol)
	}
	return b.String()
}

func shellLineTextsEqual(lines []shellLine, texts []string) bool {
	if len(lines) != len(texts) {
		return false
	}
	for i := range lines {
		if lines[i].text != texts[i] {
			return false
		}
	}
	return true
}

func planManagedBlockInstall(snap shellConfigSnapshot, block, shell string, target completionTarget) (updated, status, note string, err error) {
	blockTexts := strings.Split(block, "\n")
	if !snap.exists || strings.TrimSpace(snap.content) == "" {
		return joinShellLines(makeShellLines(blockTexts, "\n")), "installed", "", nil
	}

	lines, defaultEOL := parseShellLines(snap.content)
	span, err := findManagedBlock(lines, target.Path)
	if err != nil {
		return "", "", "", err
	}

	if span.found {
		existingBlock := lines[span.startIdx : span.endIdx+1]
		if shellLineTextsEqual(existingBlock, blockTexts) {
			return snap.content, "unchanged", "already installed", nil
		}
		blockLines := makeShellLines(blockTexts, defaultEOL)
		out := make([]shellLine, 0, len(lines)-len(existingBlock)+len(blockLines))
		out = append(out, lines[:span.startIdx]...)
		out = append(out, blockLines...)
		out = append(out, lines[span.endIdx+1:]...)
		return joinShellLines(out), "updated", "", nil
	}

	if hasManualCompletionHook(lines, shell, target.Kind) {
		return snap.content, "unchanged", "manual snowy completion configuration already present", nil
	}

	blockLines := makeShellLines(blockTexts, defaultEOL)
	out := make([]shellLine, 0, len(lines)+1+len(blockLines))
	out = append(out, lines...)
	if len(out) > 0 {
		if out[len(out)-1].eol == "" {
			out[len(out)-1].eol = defaultEOL
		}
		if strings.TrimSpace(out[len(out)-1].text) != "" {
			out = append(out, shellLine{text: "", eol: defaultEOL})
		}
	}
	out = append(out, blockLines...)
	return joinShellLines(out), "installed", "", nil
}

type uninstallPlan struct {
	updated    string
	status     string
	changed    bool
	removeFile bool
	note       string
	hasManual  bool
}

func planManagedBlockUninstall(snap shellConfigSnapshot, shell string, target completionTarget) (uninstallPlan, error) {
	if !snap.exists {
		return uninstallPlan{
			status: "unchanged",
			note:   "no managed snowy completion block found",
		}, nil
	}

	lines, _ := parseShellLines(snap.content)
	span, err := findManagedBlock(lines, target.Path)
	if err != nil {
		return uninstallPlan{}, err
	}
	if !span.found {
		if hasManualCompletionHook(lines, shell, target.Kind) {
			return uninstallPlan{
				status:    "unchanged",
				note:      "no managed block found; manual snowy completion configuration left untouched",
				hasManual: true,
			}, nil
		}
		return uninstallPlan{
			status: "unchanged",
			note:   "no managed snowy completion block found",
		}, nil
	}

	before := append([]shellLine(nil), lines[:span.startIdx]...)
	after := append([]shellLine(nil), lines[span.endIdx+1:]...)

	// Trim the single blank separator line that install inserted when appending.
	if len(before) > 0 && strings.TrimSpace(before[len(before)-1].text) == "" {
		if len(after) == 0 || strings.TrimSpace(after[0].text) == "" {
			before = before[:len(before)-1]
		}
	} else if len(before) == 0 && len(after) > 0 && strings.TrimSpace(after[0].text) == "" {
		after = after[1:]
	}

	remaining := make([]shellLine, 0, len(before)+len(after))
	remaining = append(remaining, before...)
	remaining = append(remaining, after...)

	allBlank := true
	for _, line := range remaining {
		if strings.TrimSpace(line.text) != "" {
			allBlank = false
			break
		}
	}
	if allBlank {
		removeFile := target.Kind == completionTargetFile && !snap.isSymlink
		return uninstallPlan{
			updated:    "",
			status:     "uninstalled",
			changed:    true,
			removeFile: removeFile,
		}, nil
	}

	return uninstallPlan{
		updated: joinShellLines(remaining),
		status:  "uninstalled",
		changed: true,
	}, nil
}

func selectUninstallTarget(candidates []completionTarget, shell string) (completionTarget, shellConfigSnapshot, uninstallPlan, error) {
	var firstErr error
	var manualMatch *struct {
		target completionTarget
		snap   shellConfigSnapshot
		plan   uninstallPlan
	}

	for _, cand := range candidates {
		snap, err := readShellConfigFile(cand.Path)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		plan, err := planManagedBlockUninstall(snap, shell, cand)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if plan.changed {
			return cand, snap, plan, nil
		}
		if plan.hasManual && manualMatch == nil {
			manualMatch = &struct {
				target completionTarget
				snap   shellConfigSnapshot
				plan   uninstallPlan
			}{target: cand, snap: snap, plan: plan}
		}
	}

	if firstErr != nil {
		return completionTarget{}, shellConfigSnapshot{}, uninstallPlan{}, firstErr
	}
	if manualMatch != nil {
		return manualMatch.target, manualMatch.snap, manualMatch.plan, nil
	}
	return candidates[0], shellConfigSnapshot{}, uninstallPlan{
		status: "unchanged",
		note:   "no managed snowy completion block found",
	}, nil
}

func hasManualCompletionHook(lines []shellLine, shell string, kind completionTargetKind) bool {
	needle := "snowy completion " + shell
	for _, line := range lines {
		trimmed := strings.TrimSpace(line.text)
		if trimmed == "" {
			continue
		}
		if kind == completionTargetFile && shell == "fish" && strings.HasPrefix(trimmed, "# fish completion for snowy") {
			return true
		}
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if containsShellCommandToken(trimmed, needle) {
			return true
		}
		if kind == completionTargetFile && shell == "fish" && strings.Contains(trimmed, "complete -c snowy") {
			return true
		}
	}
	return false
}

func containsShellCommandToken(line, needle string) bool {
	idx := strings.Index(line, needle)
	if idx < 0 {
		return false
	}
	if idx > 0 {
		prev := line[idx-1]
		if isWordByte(prev) || prev == '-' {
			return false
		}
	}
	end := idx + len(needle)
	if end < len(line) && isWordByte(line[end]) {
		return false
	}
	return true
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func readShellConfigFile(path string) (shellConfigSnapshot, error) {
	isSymlink := false
	if linfo, lerr := os.Lstat(path); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
		isSymlink = true
	}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return shellConfigSnapshot{exists: false, isSymlink: isSymlink}, nil
		}
		return shellConfigSnapshot{}, fmt.Errorf("stat %s: %w", path, err)
	}
	if info.IsDir() {
		return shellConfigSnapshot{}, usageErrorf("target path %s is a directory", path)
	}
	raw, err := os.ReadFile(filepath.Clean(path)) //nolint:gosec // G304: user shell config path
	if err != nil {
		return shellConfigSnapshot{}, fmt.Errorf("read %s: %w", path, err)
	}
	return shellConfigSnapshot{
		content:   string(raw),
		exists:    true,
		isSymlink: isSymlink,
		info:      info,
	}, nil
}

func verifySnapshotUnchanged(targetPath string, snap shellConfigSnapshot) error {
	cur, err := os.Stat(targetPath)
	if !snap.exists {
		if err == nil {
			return conflictErrorf("%s was created concurrently; re-run the command", targetPath)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat %s: %w", targetPath, err)
		}
		return nil
	}
	if err != nil {
		return conflictErrorf("%s changed concurrently (%v); re-run the command", targetPath, err)
	}
	if snap.info != nil && (!os.SameFile(snap.info, cur) || snap.info.Size() != cur.Size() || !snap.info.ModTime().Equal(cur.ModTime())) {
		return conflictErrorf("%s was modified concurrently; re-run the command", targetPath)
	}
	return nil
}

func resolveWriteDestination(path string) (targetPath string, perm os.FileMode, exists bool, err error) {
	const defaultPerm os.FileMode = 0o644

	linfo, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return path, defaultPerm, false, nil
		}
		return "", 0, false, fmt.Errorf("stat %s: %w", path, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		resolved, evalErr := filepath.EvalSymlinks(path)
		if evalErr == nil {
			info, statErr := os.Stat(resolved)
			if statErr != nil {
				return "", 0, false, fmt.Errorf("stat symlink target %s: %w", resolved, statErr)
			}
			if info.IsDir() {
				return "", 0, false, usageErrorf("target path %s is a directory", path)
			}
			return resolved, info.Mode().Perm(), true, nil
		}
		if !errors.Is(evalErr, os.ErrNotExist) {
			return "", 0, false, fmt.Errorf("resolve symlink %s: %w", path, evalErr)
		}
		linkDest, readErr := os.Readlink(path)
		if readErr != nil {
			return "", 0, false, fmt.Errorf("read symlink %s: %w", path, readErr)
		}
		if !filepath.IsAbs(linkDest) {
			linkDest = filepath.Join(filepath.Dir(path), linkDest)
		}
		return filepath.Clean(linkDest), defaultPerm, false, nil
	}
	if linfo.IsDir() {
		return "", 0, false, usageErrorf("target path %s is a directory", path)
	}
	return path, linfo.Mode().Perm(), true, nil
}

func writeShellConfigFile(path string, data []byte, shell, action string, snap shellConfigSnapshot) error {
	targetPath, perm, exists, err := resolveWriteDestination(path)
	if err != nil {
		return err
	}
	if exists && perm&0o200 == 0 {
		return wrapShellWriteError(path, shell, action, os.ErrPermission)
	}
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: standard user shell config directory permissions
		return wrapShellWriteError(path, shell, action, fmt.Errorf("create directory %s: %w", dir, err))
	}

	tmp, err := os.CreateTemp(dir, ".snowy-completion-*.tmp")
	if err != nil {
		return wrapShellWriteError(path, shell, action, err)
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
		return wrapShellWriteError(path, shell, action, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return wrapShellWriteError(path, shell, action, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return wrapShellWriteError(path, shell, action, err)
	}
	if err := tmp.Close(); err != nil {
		return wrapShellWriteError(path, shell, action, err)
	}
	if err := verifySnapshotUnchanged(targetPath, snap); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return wrapShellWriteError(path, shell, action, err)
	}
	cleanup = false
	return nil
}

func removeShellConfigFile(path string, snap shellConfigSnapshot) error {
	if err := verifySnapshotUnchanged(path, snap); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return nil
}

func wrapShellWriteError(path, shell, action string, err error) error {
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS) {
		if action == "uninstall" {
			return fmt.Errorf("write %s: %w (if your shell config is read-only or declaratively managed, remove the snowy completion block from your configuration source manually)", path, err)
		}
		return fmt.Errorf("write %s: %w (if your shell config is read-only or declaratively managed, load completions manually with `snowy completion %s`)", path, err, shell)
	}
	return fmt.Errorf("write %s: %w", path, err)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func fileMentionsBashrc(path string) bool {
	raw, err := os.ReadFile(filepath.Clean(path)) //nolint:gosec // G304: user ~/.bash_profile inspection
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(trimmed, "bashrc") {
			return true
		}
	}
	return false
}

func mergeCompletionNotes(parts ...string) string {
	var out []string
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, "; ")
}

func formatShellReloadCommand(shell, path string) string {
	switch shell {
	case "bash", "zsh", "fish":
		return "source " + formatPOSIXPathArg(path)
	case "powershell":
		return ". " + formatPowerShellPathArg(path)
	default:
		return ""
	}
}

func formatPOSIXPathArg(path string) string {
	if path == "" {
		return "''"
	}
	for i := range len(path) {
		ch := path[i]
		safe := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
			strings.ContainsRune("._/@%+=:,-", rune(ch))
		if !safe {
			return shellSingleQuote(path)
		}
	}
	return path
}

func formatPowerShellPathArg(path string) string {
	if path == "" {
		return "''"
	}
	for i := range len(path) {
		ch := path[i]
		safe := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
			strings.ContainsRune(`._/\:-`, rune(ch))
		if !safe {
			return "'" + strings.ReplaceAll(path, "'", "''") + "'"
		}
	}
	return path
}

func renderCompletionInstallResult(cmd *cobra.Command, format OutputFormat, quiet bool, res completionInstallResult, kind completionTargetKind, block string) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	if quiet {
		return nil
	}

	rows := [][2]string{
		{"SHELL", res.Shell},
		{"PATH", res.Path},
		{"STATUS", res.Status},
	}
	if res.DryRun {
		rows = append(rows, [2]string{"DRY_RUN", strconv.FormatBool(res.DryRun)})
	}
	if res.NoDescriptions {
		rows = append(rows, [2]string{"NO_DESCRIPTIONS", "true"})
	}
	if res.ReloadCommand != "" {
		rows = append(rows, [2]string{"RELOAD", res.ReloadCommand})
	}
	note := res.Note
	if res.DryRun && res.Changed && kind == completionTargetFile {
		summary := fmt.Sprintf("would write generated %s completion script (%s)", res.Shell, FormatIECBytes(int64(len(block)+1)))
		note = mergeCompletionNotes(summary, note)
	}
	if note != "" {
		rows = append(rows, [2]string{"NOTE", note})
	}
	if err := WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), rows); err != nil {
		return err
	}
	if res.DryRun && res.Changed && kind == completionTargetRC {
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "\n%s\n", block)
		return err
	}
	return nil
}

func renderCompletionUninstallResult(cmd *cobra.Command, format OutputFormat, quiet bool, res completionUninstallResult) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	if quiet {
		return nil
	}

	rows := [][2]string{
		{"SHELL", res.Shell},
		{"PATH", res.Path},
		{"STATUS", res.Status},
	}
	if res.DryRun {
		rows = append(rows, [2]string{"DRY_RUN", strconv.FormatBool(res.DryRun)})
	}
	if res.RemovedFile {
		rows = append(rows, [2]string{"REMOVED_FILE", "true"})
	}
	if res.Note != "" {
		rows = append(rows, [2]string{"NOTE", res.Note})
	}
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), rows)
}
