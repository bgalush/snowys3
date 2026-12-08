package bootstrap

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/audit"
)

// Diagnostic log format values.
const (
	LogFormatJSON = "json"
	LogFormatText = "text"
)

// LogConfig configures SnowyS3's unified diagnostic slog logger (stderr).
type LogConfig struct {
	Level  string
	Format string
	Dev    bool
	Writer io.Writer
	Logger *slog.Logger
}

// ParseLogLevel validates and parses a diagnostic log level string
// ("debug" | "info" | "warn" | "error"; empty defaults to "info").
func ParseLogLevel(raw string) (slog.Level, string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "info":
		return slog.LevelInfo, "info", nil
	case "debug":
		return slog.LevelDebug, "debug", nil
	case "warn", "warning":
		return slog.LevelWarn, "warn", nil
	case "error":
		return slog.LevelError, "error", nil
	default:
		return 0, "", fmt.Errorf("invalid log level %q: must be one of debug, info, warn, error", raw)
	}
}

// ParseLogFormat validates and resolves a diagnostic log format string
// ("text" | "json"; empty defaults to "text" in dev mode and "json" in production).
func ParseLogFormat(raw string, dev bool) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		if dev {
			return LogFormatText, nil
		}
		return LogFormatJSON, nil
	case LogFormatText:
		return LogFormatText, nil
	case LogFormatJSON:
		return LogFormatJSON, nil
	default:
		return "", fmt.Errorf("invalid log format %q: must be one of text, json", raw)
	}
}

// ResolveLogger validates cfg.Level and cfg.Format and returns a unified *slog.Logger
// wrapped with web.LogHandler so request_id, job_id, workflow_run, task, and trace/span IDs
// propagate automatically on slog.*Context calls. When cfg.Logger is non-nil (e.g. tests),
// it is returned verbatim after validating any explicitly provided Level/Format values.
func ResolveLogger(cfg LogConfig) (*slog.Logger, string, string, error) {
	level, levelName, err := ParseLogLevel(cfg.Level)
	if err != nil {
		return nil, "", "", err
	}
	format, err := ParseLogFormat(cfg.Format, cfg.Dev)
	if err != nil {
		return nil, "", "", err
	}

	if cfg.Logger != nil {
		return cfg.Logger, levelName, format, nil
	}

	w := cfg.Writer
	if w == nil {
		w = os.Stderr
	}

	opts := &slog.HandlerOptions{
		Level:       level,
		ReplaceAttr: audit.SanitizeLogAttr,
	}
	var base slog.Handler
	if format == LogFormatJSON {
		base = slog.NewJSONHandler(w, opts)
	} else {
		base = slog.NewTextHandler(w, opts)
	}

	return slog.New(web.LogHandler(base)), levelName, format, nil
}
