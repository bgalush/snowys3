package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

// OutputFormat identifies the CLI output encoding.
type OutputFormat string

const (
	OutputTable OutputFormat = "table"
	OutputJSON  OutputFormat = "json"
	OutputYAML  OutputFormat = "yaml"
)

var ansiRegexp = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

// ParseOutputFormat validates and normalizes -o/--output / SNOWY_OUTPUT values.
func ParseOutputFormat(raw string) (OutputFormat, error) {
	switch OutputFormat(strings.ToLower(strings.TrimSpace(raw))) {
	case "", OutputTable:
		return OutputTable, nil
	case OutputJSON:
		return OutputJSON, nil
	case OutputYAML:
		return OutputYAML, nil
	default:
		return "", usageErrorf("invalid output format %q: expected table, json, or yaml", raw)
	}
}

// WriteQuietList writes one primary identifier per line for -q/--quiet list mode.
func WriteQuietList(out io.Writer, ids []string) error {
	for _, id := range ids {
		if _, err := fmt.Fprintln(out, id); err != nil {
			return err
		}
	}
	return nil
}

// isQuiet reports whether -q/--quiet is enabled on cmd or its ancestors.
func isQuiet(cmd *cobra.Command) bool {
	if cmd == nil {
		return false
	}
	f := lookupCmdFlagAny(cmd, "quiet")
	if f == nil {
		return false
	}
	return strings.EqualFold(f.Value.String(), "true")
}

// resolveCmdOutputFormat resolves -o/--output or SNOWY_OUTPUT for commands that bind -o/--output.
func resolveCmdOutputFormat(cmd *cobra.Command) (OutputFormat, error) {
	raw := ""
	if f := lookupCmdFlagAny(cmd, "output"); f != nil && f.Changed {
		raw = f.Value.String()
	} else {
		lookup := lookupEnv(cmd)
		if lookup == nil {
			lookup = os.LookupEnv
		}
		if v, ok := lookup("SNOWY_OUTPUT"); ok && strings.TrimSpace(v) != "" {
			raw = v
		}
	}
	return ParseOutputFormat(raw)
}

func bindOutputAndQuietFlags(cmd *cobra.Command, persistent bool) {
	fs := cmd.Flags()
	if persistent {
		fs = cmd.PersistentFlags()
	}
	fs.StringP("output", "o", "", "Output format: table, json, or yaml (SNOWY_OUTPUT)")
	fs.BoolP("quiet", "q", false, "Suppress non-essential output")
	_ = cmd.RegisterFlagCompletionFunc("output", completeOutputFormats)
}

// SupportsColor reports whether ANSI escapes are permitted for out.
func SupportsColor(out io.Writer, lookup envLookup) bool {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if v, ok := lookup("NO_COLOR"); ok && v != "" {
		return false
	}
	if v, ok := lookup("TERM"); ok && strings.EqualFold(strings.TrimSpace(v), "dumb") {
		return false
	}
	return isTerminalWriter(out)
}

// StripANSI removes ANSI CSI escape sequences from s.
func StripANSI(s string) string {
	return ansiRegexp.ReplaceAllString(s, "")
}

// WriteStructured encodes v as JSON or YAML to out.
func WriteStructured(out io.Writer, format OutputFormat, v any) error {
	switch format {
	case OutputJSON:
		enc := json.NewEncoder(out)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	case OutputYAML:
		raw, err := yaml.Marshal(v)
		if err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	case OutputTable:
		return errors.New("WriteStructured called with table format")
	default:
		return fmt.Errorf("unsupported output format %q", format)
	}
}

// WriteTable writes borderless tab-aligned columns with ANSI stripped unless color is supported.
func WriteTable(out io.Writer, lookup envLookup, headers []string, rows [][]string) error {
	color := SupportsColor(out, lookup)
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)

	if len(headers) > 0 {
		h := make([]string, len(headers))
		for i, cell := range headers {
			if !color {
				cell = StripANSI(cell)
			}
			h[i] = cell
		}
		if _, err := fmt.Fprintln(tw, strings.Join(h, "\t")); err != nil {
			return err
		}
	}

	for _, row := range rows {
		r := make([]string, len(row))
		for i, cell := range row {
			if !color {
				cell = StripANSI(cell)
			}
			r[i] = cell
		}
		if _, err := fmt.Fprintln(tw, strings.Join(r, "\t")); err != nil {
			return err
		}
	}
	return tw.Flush()
}

// WriteKeyValueTable writes a two-column KEY / VALUE table with no borders.
func WriteKeyValueTable(out io.Writer, lookup envLookup, pairs [][2]string) error {
	rows := make([][]string, len(pairs))
	for i, kv := range pairs {
		rows[i] = []string{kv[0], kv[1]}
	}
	return WriteTable(out, lookup, nil, rows)
}

// WriteEmptyList handles empty list output per spec:
// - table: writes "No <resources> found.\n" to stderr (unless -q/--quiet) and nothing to stdout.
// - json/yaml: writes "[]\n" to stdout.
func WriteEmptyList(cmd *cobra.Command, format OutputFormat, resourcePlural string) error {
	switch format {
	case OutputJSON, OutputYAML:
		_, err := fmt.Fprintln(cmd.OutOrStdout(), "[]")
		return err
	case OutputTable:
		if isQuiet(cmd) {
			return nil
		}
		_, err := fmt.Fprintf(cmd.ErrOrStderr(), "No %s found.\n", resourcePlural)
		return err
	default:
		return usageErrorf("unsupported output format %q", format)
	}
}

// FormatIECBytes formats a non-negative byte count using IEC binary units (B, KiB, MiB, GiB, TiB, PiB).
func FormatIECBytes(n int64) string {
	if n < 0 {
		return fmt.Sprintf("%d B", n)
	}
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	val := float64(n)
	idx := -1
	for val >= 1024 && idx < len(units)-1 {
		val /= 1024
		idx++
	}
	return fmt.Sprintf("%.1f %s", val, units[idx])
}

// FormatTimestamp normalizes an RFC3339 timestamp string to UTC RFC3339, returning "-" when empty.
func FormatTimestamp(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "-"
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return s
	}
	return t.UTC().Format(time.RFC3339)
}

// FormatOptionalTimestamp formats a nullable timestamp pointer as UTC RFC3339 or "-".
func FormatOptionalTimestamp(raw *string) string {
	if raw == nil {
		return "-"
	}
	return FormatTimestamp(*raw)
}

// ConfirmDestructive guards destructive operations behind -y/--yes or an interactive TTY prompt.
// When stdin is not a TTY and yes is false, it fails immediately without reading stdin.
func ConfirmDestructive(cmd *cobra.Command, yes bool, prompt string) error {
	if yes {
		return nil
	}
	if !isTerminalReader(cmd.InOrStdin()) {
		return usageError("confirmation required; pass -y/--yes in non-interactive mode")
	}

	if _, err := fmt.Fprintf(cmd.ErrOrStderr(), "%s [y/N]: ", prompt); err != nil {
		return err
	}
	reader := bufio.NewReader(cmd.InOrStdin())
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read confirmation: %w", err)
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	if answer == "y" || answer == "yes" {
		return nil
	}
	return errors.New("operation canceled")
}

func fileDescriptor(f *os.File) (int, bool) {
	fd := f.Fd()
	if fd > math.MaxInt {
		return 0, false
	}
	return int(fd), true
}

func isTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	fd, ok := fileDescriptor(f)
	if !ok {
		return false
	}
	return term.IsTerminal(fd)
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fd, ok := fileDescriptor(f)
	if !ok {
		return false
	}
	return term.IsTerminal(fd)
}

func promptLine(cmd *cobra.Command, label string) (string, error) {
	if !isTerminalReader(cmd.InOrStdin()) {
		return "", fmt.Errorf("missing %s in non-interactive mode", label)
	}
	if _, err := fmt.Fprintf(cmd.ErrOrStderr(), "%s: ", label); err != nil {
		return "", err
	}
	reader := bufio.NewReader(cmd.InOrStdin())
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read %s: %w", label, err)
	}
	return strings.TrimSpace(line), nil
}

func promptSecret(cmd *cobra.Command, label string) (string, error) {
	f, ok := cmd.InOrStdin().(*os.File)
	if !ok {
		return "", fmt.Errorf("missing %s in non-interactive mode", label)
	}
	fd, ok := fileDescriptor(f)
	if !ok || !term.IsTerminal(fd) {
		return "", fmt.Errorf("missing %s in non-interactive mode", label)
	}
	if _, err := fmt.Fprintf(cmd.ErrOrStderr(), "%s: ", label); err != nil {
		return "", err
	}
	raw, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(cmd.ErrOrStderr())
	if err != nil {
		return "", fmt.Errorf("read %s: %w", label, err)
	}
	return string(raw), nil
}
