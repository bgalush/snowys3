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
	"sync"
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
	OutputXML   OutputFormat = "xml"
)

var ansiRegexp = regexp.MustCompile("\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)|(?:\x1b\\[|\u009b)[0-?]*[ -/]*[@-~]|\x1b[@-Z\\\\-_]")

// ParseOutputFormat validates and normalizes -o/--output / SNOWY_OUTPUT values.
func ParseOutputFormat(raw string) (OutputFormat, error) {
	return ParseOutputFormatWithExtras(raw)
}

// ParseOutputFormatWithExtras validates -o/--output / SNOWY_OUTPUT values allowing
// table, json, yaml, plus any command-specific extraFormats (e.g. OutputXML).
func ParseOutputFormatWithExtras(raw string, extraFormats ...OutputFormat) (OutputFormat, error) {
	norm := OutputFormat(strings.ToLower(strings.TrimSpace(raw)))
	switch norm {
	case "", OutputTable:
		return OutputTable, nil
	case OutputJSON:
		return OutputJSON, nil
	case OutputYAML:
		return OutputYAML, nil
	case OutputXML:
		// Allowed only when explicitly listed in extraFormats below.
	}
	for _, extra := range extraFormats {
		if norm == OutputFormat(strings.ToLower(strings.TrimSpace(string(extra)))) && norm != "" {
			return norm, nil
		}
	}
	allowed := []string{string(OutputTable), string(OutputJSON), string(OutputYAML)}
	for _, extra := range extraFormats {
		if s := strings.ToLower(strings.TrimSpace(string(extra))); s != "" {
			allowed = append(allowed, s)
		}
	}
	expected := strings.Join(allowed[:len(allowed)-1], ", ") + ", or " + allowed[len(allowed)-1]
	return "", usageErrorf("invalid output format %q: expected %s", raw, expected)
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

// isQuiet reports whether -q/--quiet (or SNOWY_QUIET when the flag was not explicitly set)
// is enabled on cmd or its ancestors.
func isQuiet(cmd *cobra.Command) bool {
	if cmd == nil {
		return false
	}
	if f := lookupCmdFlagAny(cmd, "quiet"); f != nil && f.Changed {
		return strings.EqualFold(f.Value.String(), "true")
	}
	q, err := resolveCmdQuiet(cmd)
	return err == nil && q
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
	fs.StringP("output", "o", "", flagDescOutput)
	fs.BoolP("quiet", "q", false, flagDescQuiet)
	_ = cmd.RegisterFlagCompletionFunc("output", completeOutputFormats)
}

const ttyProgressThrottle = 100 * time.Millisecond

// ttyProgressForceForTest can be toggled by unit tests in package cli to
// deterministically exercise interactive stderr progress without a PTY.
var ttyProgressForceForTest bool

// ttyProgressNow provides the clock for progress throttling; overridable in tests.
var ttyProgressNow = time.Now

// isTTY reports whether w is an interactive terminal writer.
func isTTY(w io.Writer) bool {
	return isTerminalWriter(w)
}

// ttyProgress writes throttled, single-line transient progress status strictly to stderr
// when stdout is rendering a non-quiet human table on an interactive TTY.
type ttyProgress struct {
	mu       sync.Mutex
	w        io.Writer
	enabled  bool
	dumb     bool
	throttle time.Duration
	lastEmit time.Time
	rendered bool
	lastLine string
}

func newTTYProgress(cmd *cobra.Command, format OutputFormat, quiet bool) *ttyProgress {
	var errOut io.Writer
	var lookup envLookup
	if cmd != nil {
		errOut = cmd.ErrOrStderr()
		lookup = lookupEnv(cmd)
	}
	return newTTYProgressWithWriter(errOut, lookup, format, quiet, ttyProgressForceForTest)
}

func newTTYProgressWithWriter(errOut io.Writer, lookup envLookup, format OutputFormat, quiet, forceTTY bool) *ttyProgress {
	if errOut == nil || quiet || format != OutputTable {
		return &ttyProgress{}
	}
	if !forceTTY && !isTTY(errOut) {
		return &ttyProgress{}
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}
	dumb := false
	if v, ok := lookup("TERM"); ok && strings.EqualFold(strings.TrimSpace(v), "dumb") {
		dumb = true
	}
	if v, ok := lookup("NO_COLOR"); ok && v != "" {
		dumb = true
	}
	return &ttyProgress{
		w:        errOut,
		enabled:  true,
		dumb:     dumb,
		throttle: ttyProgressThrottle,
	}
}

func (p *ttyProgress) Enabled() bool {
	return p != nil && p.enabled
}

func (p *ttyProgress) Update(msg string) {
	p.emit(msg, false)
}

func (p *ttyProgress) Updatef(format string, args ...any) {
	if !p.Enabled() {
		return
	}
	p.emit(fmt.Sprintf(format, args...), false)
}

func (p *ttyProgress) ForceUpdate(msg string) {
	p.emit(msg, true)
}

func (p *ttyProgress) emit(msg string, force bool) {
	if !p.Enabled() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	now := ttyProgressNow()
	if !force && !p.lastEmit.IsZero() && now.Sub(p.lastEmit) < p.throttle {
		return
	}
	clean := sanitizeTableCell(msg)
	if p.dumb {
		if clean == p.lastLine {
			return
		}
		_, _ = fmt.Fprintln(p.w, clean)
	} else {
		_, _ = fmt.Fprintf(p.w, "\r\033[K%s", clean)
	}
	p.lastEmit = now
	p.rendered = true
	p.lastLine = clean
}

// Done clears any rendered inline progress line before final stdout or error output.
func (p *ttyProgress) Done() {
	if !p.Enabled() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.rendered {
		return
	}
	if !p.dumb {
		_, _ = io.WriteString(p.w, "\r\033[K")
	}
	p.rendered = false
	p.lastLine = ""
}

type progressReader struct {
	r          io.Reader
	read       int64
	onProgress func(read int64)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.read += int64(n)
		if p.onProgress != nil {
			p.onProgress(p.read)
		}
	}
	return n, err
}

type progressReadSeeker struct {
	rs         io.ReadSeeker
	pos        int64
	onProgress func(read int64)
}

func (p *progressReadSeeker) Read(b []byte) (int, error) {
	n, err := p.rs.Read(b)
	if n > 0 {
		p.pos += int64(n)
		if p.onProgress != nil {
			p.onProgress(p.pos)
		}
	}
	return n, err
}

func (p *progressReadSeeker) Seek(offset int64, whence int) (int64, error) {
	pos, err := p.rs.Seek(offset, whence)
	if err == nil {
		p.pos = pos
	}
	return pos, err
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

// StripANSI removes ANSI CSI, OSC, and 2-byte ESC sequences from s.
func StripANSI(s string) string {
	return ansiRegexp.ReplaceAllString(s, "")
}

// sanitizeTableCell strips ANSI escape sequences and neutralizes control characters
// so untrusted remote strings can never inject terminal escapes or break table alignment.
func sanitizeTableCell(s string) string {
	cleaned := StripANSI(s)
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			// Drop remaining C0/DEL/C1 control characters.
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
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
	case OutputXML:
		return fmt.Errorf("unsupported output format %q", format)
	default:
		return fmt.Errorf("unsupported output format %q", format)
	}
}

// WriteTable writes borderless tab-aligned columns with ANSI escape sequences and
// control characters unconditionally sanitized on headers and data cells.
func WriteTable(out io.Writer, _ envLookup, headers []string, rows [][]string) error {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)

	if len(headers) > 0 {
		h := make([]string, len(headers))
		for i, cell := range headers {
			h[i] = sanitizeTableCell(cell)
		}
		if _, err := fmt.Fprintln(tw, strings.Join(h, "\t")); err != nil {
			return err
		}
	}

	for _, row := range rows {
		r := make([]string, len(row))
		for i, cell := range row {
			r[i] = sanitizeTableCell(cell)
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
	case OutputXML:
		return usageErrorf("unsupported output format %q", format)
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
