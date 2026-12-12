package docgen

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/bgalush/snowys3/internal/cli"
)

type cliSectionSpec struct {
	title    string
	intro    string
	commands []string
}

var cliSectionSpecs = []cliSectionSpec{
	{
		title:    "Server and host commands",
		intro:    "Host commands run locally on the server machine and do not inherit remote client flags. See [Configuration](../configuration/#server-flags) for the complete `snowy serve` flag and environment variable reference.",
		commands: []string{"serve", "restore", "healthcheck", "encryption", "audit"},
	},
	{
		title:    "Auth, status, and profiles",
		intro:    "Authenticate with the Control Plane, inspect server health and schemas, and manage named profiles. See [Profiles](../../guides/profiles/) for `profiles.yaml` setup and precedence.",
		commands: []string{"init", "login", "logout", "whoami", "status", "metrics", "openapi", "profile"},
	},
	{
		title:    "Buckets and storage",
		intro:    "Manage buckets, grants, versioning, Object Lock, encryption, public access blocks, static websites, event notifications, lifecycle rules, vector indexes, and online SQLite backups.",
		commands: []string{"bucket", "backup"},
	},
	{
		title:    "Access control and credentials",
		intro:    "Manage human and service principals, SigV4 S3 access keys, and Control-Plane Bearer tokens.",
		commands: []string{"user", "key", "token"},
	},
	{
		title:    "Webhooks",
		intro:    "Register and inspect outbound bucket event webhook targets.",
		commands: []string{"webhook"},
	},
	{
		title:    "S3 object client",
		intro:    "`snowy s3` communicates directly with the S3 Data Plane using SigV4. It never reads `~/.aws/credentials`, `~/.aws/config`, or cloud instance metadata; credentials resolve in order from CLI flags, `SNOWY_*` environment variables, the selected or active profile, and `AWS_*` environment variables as a final fallback.",
		commands: []string{"s3"},
	},
	{
		title:    "Utilities and shell completions",
		intro:    "Generate dynamic shell completion scripts (see [Installation](../../installation/#shell-completions)) and print binary build metadata.",
		commands: []string{"completion", "version"},
	},
}

// RenderCLICommands introspects the real Cobra command tree from internal/cli
// and renders grouped command summary tables and expandable flag tables.
func RenderCLICommands() string {
	root := cli.NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	topByName := make(map[string]*cobra.Command)
	for _, cmd := range root.Commands() {
		if cmd.Hidden {
			continue
		}
		topByName[cmd.Name()] = cmd
	}

	var b strings.Builder
	claimed := make(map[string]bool)
	first := true
	for _, spec := range cliSectionSpecs {
		var cmds []*cobra.Command
		for _, name := range spec.commands {
			if c, ok := topByName[name]; ok {
				cmds = append(cmds, c)
				claimed[name] = true
			}
		}
		if len(cmds) == 0 {
			continue
		}
		if !first {
			b.WriteString("\n")
		}
		first = false
		writeCLISection(&b, spec.title, spec.intro, cmds)
	}

	var unclaimed []*cobra.Command
	for name, cmd := range topByName {
		if !claimed[name] {
			unclaimed = append(unclaimed, cmd)
		}
	}
	if len(unclaimed) > 0 {
		slices.SortFunc(unclaimed, func(a, b *cobra.Command) int {
			return strings.Compare(a.Name(), b.Name())
		})
		b.WriteString("\n")
		writeCLISection(&b, "Additional commands", "", unclaimed)
	}

	return strings.TrimRight(b.String(), "\n") + "\n"
}

func writeCLISection(b *strings.Builder, title, intro string, topCmds []*cobra.Command) {
	fmt.Fprintf(b, "### %s\n\n", title)
	if intro != "" {
		b.WriteString(intro)
		b.WriteString("\n\n")
	}

	var leaves []*cobra.Command
	var groupAliases []string
	var flagHolders []cliFlagHolder

	for _, top := range topCmds {
		collectCLICommands(top, &leaves, &groupAliases, &flagHolders)
	}

	if len(groupAliases) > 0 {
		b.WriteString("Group aliases: ")
		b.WriteString(strings.Join(groupAliases, "; "))
		b.WriteString(".\n\n")
	}

	b.WriteString("| Command | Aliases | Description |\n")
	b.WriteString("| :--- | :--- | :--- |\n")
	for _, leaf := range leaves {
		fmt.Fprintf(b, "| %s | %s | %s |\n",
			escapeTableCell("`"+formatCommandUsage(leaf)+"`"),
			formatAliases(leaf.Aliases),
			escapeTableCell(leaf.Short),
		)
	}

	writeCLIFlagDetails(b, flagHolders)
}

type cliFlagHolder struct {
	cmd      *cobra.Command
	shared   bool
	localAll bool
}

func collectCLICommands(cmd *cobra.Command, leaves *[]*cobra.Command, groupAliases *[]string, flagHolders *[]cliFlagHolder) {
	if cmd.Hidden {
		return
	}

	visibleSubs := visibleSubcommands(cmd)
	if len(visibleSubs) > 0 {
		if len(cmd.Aliases) > 0 {
			*groupAliases = append(*groupAliases, fmt.Sprintf("`%s` (%s)", cmd.CommandPath(), formatAliases(cmd.Aliases)))
		}
		if hasDocumentableFlags(cmd.PersistentFlags()) {
			*flagHolders = append(*flagHolders, cliFlagHolder{cmd: cmd, shared: true})
		}
		if cmd.Runnable() {
			*leaves = append(*leaves, cmd)
			if hasDocumentableFlags(cmd.LocalNonPersistentFlags()) {
				*flagHolders = append(*flagHolders, cliFlagHolder{cmd: cmd, shared: false, localAll: false})
			}
		}
		for _, sub := range visibleSubs {
			collectCLICommands(sub, leaves, groupAliases, flagHolders)
		}
		return
	}

	*leaves = append(*leaves, cmd)
	// `snowy serve` flags are documented in full on the Configuration reference page.
	if cmd.CommandPath() == "snowy serve" {
		return
	}
	if hasDocumentableFlags(cmd.LocalNonPersistentFlags()) || hasDocumentableFlags(cmd.PersistentFlags()) {
		*flagHolders = append(*flagHolders, cliFlagHolder{cmd: cmd, shared: false, localAll: true})
	}
}

func visibleSubcommands(cmd *cobra.Command) []*cobra.Command {
	var subs []*cobra.Command
	for _, sub := range cmd.Commands() {
		if sub.Hidden {
			continue
		}
		subs = append(subs, sub)
	}
	return subs
}

func writeCLIFlagDetails(b *strings.Builder, holders []cliFlagHolder) {
	for _, holder := range holders {
		cmd := holder.cmd
		var flags []*pflag.Flag
		var summary string
		switch {
		case holder.shared:
			flags = collectVisibleFlags(cmd.PersistentFlags())
			summary = fmt.Sprintf("Shared flags for %s", cmd.CommandPath())
		case holder.localAll:
			flags = collectLeafFlags(cmd)
			summary = fmt.Sprintf("Flags for %s", cmd.CommandPath())
		default:
			flags = collectVisibleFlags(cmd.LocalNonPersistentFlags())
			summary = fmt.Sprintf("Flags for %s", cmd.CommandPath())
		}
		if len(flags) == 0 {
			continue
		}

		b.WriteString("\n<details>\n")
		fmt.Fprintf(b, "<summary>%s</summary>\n\n", summary)
		b.WriteString("| Flag | Default | Description |\n")
		b.WriteString("| :--- | :--- | :--- |\n")
		for _, f := range flags {
			fmt.Fprintf(b, "| %s | %s | %s |\n",
				formatFlagName(f),
				formatFlagDefault(f),
				escapeTableCell(f.Usage),
			)
		}
		b.WriteString("\n</details>\n")
	}
}

func collectLeafFlags(cmd *cobra.Command) []*pflag.Flag {
	seen := make(map[string]bool)
	var out []*pflag.Flag
	add := func(fs *pflag.FlagSet) {
		for _, f := range collectVisibleFlags(fs) {
			if seen[f.Name] {
				continue
			}
			seen[f.Name] = true
			out = append(out, f)
		}
	}
	add(cmd.LocalNonPersistentFlags())
	add(cmd.PersistentFlags())
	return out
}

func hasDocumentableFlags(fs *pflag.FlagSet) bool {
	return len(collectVisibleFlags(fs)) > 0
}

func collectVisibleFlags(fs *pflag.FlagSet) []*pflag.Flag {
	if fs == nil {
		return nil
	}
	var out []*pflag.Flag
	fs.VisitAll(func(f *pflag.Flag) {
		if f.Hidden || f.Name == "help" {
			return
		}
		out = append(out, f)
	})
	return out
}

func formatCommandUsage(cmd *cobra.Command) string {
	path := cmd.CommandPath()
	_, args, hasArgs := strings.Cut(strings.TrimSpace(cmd.Use), " ")
	if !hasArgs || strings.TrimSpace(args) == "" {
		return path
	}
	return path + " " + strings.TrimSpace(args)
}

func formatAliases(aliases []string) string {
	if len(aliases) == 0 {
		return "—"
	}
	parts := make([]string, len(aliases))
	for i, a := range aliases {
		parts[i] = "`" + a + "`"
	}
	return strings.Join(parts, ", ")
}

func formatFlagName(f *pflag.Flag) string {
	if f.Shorthand != "" {
		return fmt.Sprintf("`-%s`, `--%s`", f.Shorthand, f.Name)
	}
	return fmt.Sprintf("`--%s`", f.Name)
}

func formatFlagDefault(f *pflag.Flag) string {
	if f.DefValue == "" || f.DefValue == "[]" {
		return "—"
	}
	return escapeTableCell("`" + f.DefValue + "`")
}
