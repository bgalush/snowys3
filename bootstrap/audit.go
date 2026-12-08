package bootstrap

import (
	"fmt"
	"log/slog"
	"strings"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/sse"
)

func initAuditDispatcher(
	cfg Config,
	persistentKey bool,
	svcSecretKey string,
	logger *slog.Logger,
	metricsReg *metrics.Registry,
) (*audit.Dispatcher, error) {
	if cfg.AuditDispatcher != nil {
		return cfg.AuditDispatcher, nil
	}

	level, err := resolveAuditLevel(cfg.AuditLevel, cfg.Dev)
	if err != nil {
		return nil, err
	}
	mode, err := resolveAuditMode(cfg.AuditMode)
	if err != nil {
		return nil, err
	}
	redactPII, err := resolveAuditRedactPII(cfg.AuditRedactPII)
	if err != nil {
		return nil, err
	}

	var masterKey []byte
	if redactPII == audit.RedactHMAC {
		if !persistentKey || strings.TrimSpace(svcSecretKey) == "" {
			return nil, audit.ErrMissingMasterKey
		}
		masterKey, err = sse.ParseSecretKey(svcSecretKey)
		if err != nil {
			return nil, fmt.Errorf("parse master key for audit PII HMAC: %w", err)
		}
		defer clear(masterKey)
	}

	var sinks []audit.Sink
	if level != audit.LevelOff {
		sinks, err = buildAuditSinks(cfg)
		if err != nil {
			return nil, err
		}
	}

	var hook audit.MetricsHook
	if metricsReg != nil {
		hook = audit.MetricsHook{
			OnEvent: func(cat audit.Category, stage audit.Stage, outcome string) {
				if stage == audit.StageOutcome {
					metricsReg.RecordAuditEvent(string(cat), outcome)
				}
			},
			OnDropped: func() {
				metricsReg.RecordAuditDropped()
			},
			OnSinkError: func(sinkName string) {
				metricsReg.RecordAuditSinkError(sinkName)
			},
		}
	}

	disp, err := audit.NewDispatcher(audit.Config{
		Level:     level,
		Mode:      mode,
		RedactPII: redactPII,
		MasterKey: masterKey,
		Sinks:     sinks,
		Logger:    logger,
		Metrics:   hook,
	})
	if err != nil {
		closeAuditSinks(sinks)
		return nil, err
	}
	return disp, nil
}

func resolveAuditLevel(raw string, dev bool) (audit.Level, error) {
	if strings.TrimSpace(raw) == "" {
		if dev {
			return audit.LevelOff, nil
		}
		return audit.LevelMutations, nil
	}
	return audit.ParseLevel(raw)
}

func resolveAuditMode(raw string) (audit.Mode, error) {
	if strings.TrimSpace(raw) == "" {
		return audit.ModeBestEffort, nil
	}
	return audit.ParseMode(raw)
}

func resolveAuditRedactPII(raw string) (audit.RedactPII, error) {
	if strings.TrimSpace(raw) == "" {
		return audit.RedactNone, nil
	}
	return audit.ParseRedactPII(raw)
}

func buildAuditSinks(cfg Config) ([]audit.Sink, error) {
	if len(cfg.AuditSinks) > 0 {
		sinks := make([]audit.Sink, len(cfg.AuditSinks))
		copy(sinks, cfg.AuditSinks)
		return sinks, nil
	}

	logPath := strings.TrimSpace(cfg.AuditLogPath)
	if logPath == "" {
		return []audit.Sink{audit.NewStdoutSink(cfg.AuditStdoutWriter)}, nil
	}

	opts := audit.DefaultFileSinkOptions(logPath)
	if cfg.AuditLogMaxSize != nil {
		opts.MaxSizeBytes = *cfg.AuditLogMaxSize
	}
	if cfg.AuditLogMaxBackups != nil {
		opts.MaxBackups = *cfg.AuditLogMaxBackups
	}
	if cfg.AuditLogMaxAge != nil {
		opts.MaxAge = *cfg.AuditLogMaxAge
	}
	if cfg.AuditLogCompress != nil {
		opts.Compress = *cfg.AuditLogCompress
	}

	fileSink, err := audit.NewRotatingFileSink(opts)
	if err != nil {
		return nil, fmt.Errorf("init audit file sink: %w", err)
	}

	sinks := []audit.Sink{fileSink}
	if cfg.AuditStdout {
		sinks = append(sinks, audit.NewStdoutSink(cfg.AuditStdoutWriter))
	}
	return sinks, nil
}

func closeAuditSinks(sinks []audit.Sink) {
	for _, s := range sinks {
		if s != nil {
			_ = s.Close()
		}
	}
}
