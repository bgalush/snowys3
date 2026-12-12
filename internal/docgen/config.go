package docgen

import (
	"fmt"
	"strings"

	"github.com/bgalush/snowys3/internal/cli"
)

// RenderServeConfig renders all grouped `snowy serve` configuration tables
// introspected from internal/cli.
func RenderServeConfig() (string, error) {
	groups, err := cli.ServeFlagGroups()
	if err != nil {
		return "", err
	}
	var b strings.Builder

	for i, group := range groups {
		if i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "### %s\n\n", group.Title)
		b.WriteString("| Flag | Environment variable | Default | Description |\n")
		b.WriteString("| :--- | :--- | :--- | :--- |\n")
		for _, doc := range group.Flags {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
				formatServeFlagCell(doc),
				formatServeEnvCell(doc),
				doc.Default,
				escapeTableCell(doc.Description),
			)
		}
	}

	return strings.TrimRight(b.String(), "\n") + "\n", nil
}

func formatServeFlagCell(doc cli.ServeFlagDoc) string {
	if doc.FileFlag != "" {
		return fmt.Sprintf("`--%s` / `--%s`", doc.Flag, doc.FileFlag)
	}
	return fmt.Sprintf("`--%s`", doc.Flag)
}

func formatServeEnvCell(doc cli.ServeFlagDoc) string {
	if doc.FileEnvVar != "" {
		return fmt.Sprintf("`%s` / `%s`", doc.EnvVar, doc.FileEnvVar)
	}
	return fmt.Sprintf("`%s`", doc.EnvVar)
}
