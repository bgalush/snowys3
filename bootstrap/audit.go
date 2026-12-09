package bootstrap

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/webhook"
)

func initWebhookClient(cfg Config) (*webhook.Client, error) {
	if cfg.WebhookClient != nil {
		return cfg.WebhookClient, nil
	}
	if cfg.WebhookTimeout < 0 {
		return nil, fmt.Errorf("invalid webhook timeout %v: must be positive", cfg.WebhookTimeout)
	}
	allowed, err := webhook.ParseAllowedCIDRs(cfg.WebhookAllowedCIDRs)
	if err != nil {
		return nil, err
	}
	if cfg.Dev {
		allowed = webhook.MergeAllowedCIDRs(allowed, webhook.DevLoopbackCIDRs())
	}
	allowHTTP := cfg.Dev
	if cfg.WebhookAllowHTTP != nil {
		allowHTTP = *cfg.WebhookAllowHTTP
	}
	return webhook.NewClient(webhook.ClientConfig{
		AllowHTTP:    allowHTTP,
		AllowedCIDRs: allowed,
		Timeout:      cfg.WebhookTimeout,
	}), nil
}

func initAuditDispatcher(
	cfg Config,
	persistentKey bool,
	svcSecretKey string,
	logger *slog.Logger,
	metricsReg *metrics.Registry,
	webhookClient *webhook.Client,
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

	// Validate webhook URL and signing secret eagerly even when audit level is off
	// so invalid operator configurations fail fast at startup.
	if err := validateAuditWebhookConfig(cfg, webhookClient); err != nil {
		return nil, err
	}

	var sinks []audit.Sink
	if level != audit.LevelOff {
		sinks, err = buildAuditSinks(cfg, webhookClient)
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

func validateAuditWebhookConfig(cfg Config, webhookClient *webhook.Client) error {
	webhookURL := strings.TrimSpace(cfg.AuditWebhookURL)
	if webhookURL != "" {
		if webhookClient == nil {
			var allowed []netip.Prefix
			if cfg.Dev {
				allowed = webhook.DevLoopbackCIDRs()
			}
			webhookClient = webhook.NewClient(webhook.ClientConfig{
				AllowHTTP:    cfg.Dev,
				AllowedCIDRs: allowed,
			})
		}
		if _, err := webhookClient.ValidateURL(webhookURL); err != nil {
			return fmt.Errorf("invalid audit webhook URL: %w", err)
		}
	}
	if strings.TrimSpace(cfg.AuditWebhookSecret) != "" {
		decoded, err := webhook.DecodeSecret([]byte(cfg.AuditWebhookSecret))
		clear(decoded)
		if err != nil {
			return fmt.Errorf("invalid audit webhook secret: %w", err)
		}
	}
	if cfg.AuditWebhookBatchSize < 0 {
		return fmt.Errorf("audit-webhook-batch-size must be >= 0 (0 uses default), got %d", cfg.AuditWebhookBatchSize)
	}
	if cfg.AuditWebhookFlushInterval < 0 {
		return fmt.Errorf("audit-webhook-flush-interval must be >= 0 (0 uses default), got %v", cfg.AuditWebhookFlushInterval)
	}
	return nil
}

func buildAuditSinks(cfg Config, webhookClient *webhook.Client) ([]audit.Sink, error) {
	if len(cfg.AuditSinks) > 0 {
		sinks := make([]audit.Sink, len(cfg.AuditSinks))
		copy(sinks, cfg.AuditSinks)
		return sinks, nil
	}

	logPath := strings.TrimSpace(cfg.AuditLogPath)
	webhookURL := strings.TrimSpace(cfg.AuditWebhookURL)
	if logPath == "" && webhookURL == "" {
		return []audit.Sink{audit.NewStdoutSink(cfg.AuditStdoutWriter)}, nil
	}

	var sinks []audit.Sink
	if logPath != "" {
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
		sinks = append(sinks, fileSink)
	}

	if webhookURL != "" {
		webhookSink, err := audit.NewWebhookSink(audit.WebhookSinkOptions{
			URL:           webhookURL,
			Client:        webhookClient,
			Secret:        []byte(cfg.AuditWebhookSecret),
			AuthToken:     []byte(cfg.AuditWebhookToken),
			BatchSize:     cfg.AuditWebhookBatchSize,
			FlushInterval: cfg.AuditWebhookFlushInterval,
		})
		if err != nil {
			closeAuditSinks(sinks)
			return nil, fmt.Errorf("init audit webhook sink: %w", err)
		}
		sinks = append(sinks, webhookSink)
	}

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
