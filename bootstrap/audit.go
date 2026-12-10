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
	if cfg.Telemetry.WebhookClient != nil {
		return cfg.Telemetry.WebhookClient, nil
	}
	if cfg.Telemetry.WebhookTimeout < 0 {
		return nil, fmt.Errorf("invalid webhook timeout %v: must be positive", cfg.Telemetry.WebhookTimeout)
	}
	allowed, err := webhook.ParseAllowedCIDRs(cfg.Telemetry.WebhookAllowedCIDRs)
	if err != nil {
		return nil, err
	}
	if cfg.Dev {
		allowed = webhook.MergeAllowedCIDRs(allowed, webhook.DevLoopbackCIDRs())
	}
	allowHTTP := cfg.Dev
	if cfg.Telemetry.WebhookAllowHTTP != nil {
		allowHTTP = *cfg.Telemetry.WebhookAllowHTTP
	}
	return webhook.NewClient(webhook.ClientConfig{
		AllowHTTP:    allowHTTP,
		AllowedCIDRs: allowed,
		Timeout:      cfg.Telemetry.WebhookTimeout,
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
	if cfg.Audit.Dispatcher != nil {
		return cfg.Audit.Dispatcher, nil
	}

	level, err := resolveAuditLevel(cfg.Audit.Level, cfg.Dev)
	if err != nil {
		return nil, err
	}
	mode, err := resolveAuditMode(cfg.Audit.Mode)
	if err != nil {
		return nil, err
	}
	redactPII, err := resolveAuditRedactPII(cfg.Audit.RedactPII)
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
	webhookURL := strings.TrimSpace(cfg.Audit.WebhookURL)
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
	if strings.TrimSpace(cfg.Audit.WebhookSecret) != "" {
		decoded, err := webhook.DecodeSecret([]byte(cfg.Audit.WebhookSecret))
		clear(decoded)
		if err != nil {
			return fmt.Errorf("invalid audit webhook secret: %w", err)
		}
	}
	if cfg.Audit.WebhookBatchSize < 0 {
		return fmt.Errorf("audit-webhook-batch-size must be >= 0 (0 uses default), got %d", cfg.Audit.WebhookBatchSize)
	}
	if cfg.Audit.WebhookFlushInterval < 0 {
		return fmt.Errorf("audit-webhook-flush-interval must be >= 0 (0 uses default), got %v", cfg.Audit.WebhookFlushInterval)
	}
	return nil
}

func buildAuditSinks(cfg Config, webhookClient *webhook.Client) ([]audit.Sink, error) {
	if len(cfg.Audit.Sinks) > 0 {
		sinks := make([]audit.Sink, len(cfg.Audit.Sinks))
		copy(sinks, cfg.Audit.Sinks)
		return sinks, nil
	}

	logPath := strings.TrimSpace(cfg.Audit.LogPath)
	webhookURL := strings.TrimSpace(cfg.Audit.WebhookURL)
	if logPath == "" && webhookURL == "" {
		return []audit.Sink{audit.NewStdoutSink(cfg.Audit.StdoutWriter)}, nil
	}

	var sinks []audit.Sink
	if logPath != "" {
		opts := audit.DefaultFileSinkOptions(logPath)
		if cfg.Audit.LogMaxSize != nil {
			opts.MaxSizeBytes = *cfg.Audit.LogMaxSize
		}
		if cfg.Audit.LogMaxBackups != nil {
			opts.MaxBackups = *cfg.Audit.LogMaxBackups
		}
		if cfg.Audit.LogMaxAge != nil {
			opts.MaxAge = *cfg.Audit.LogMaxAge
		}
		if cfg.Audit.LogCompress != nil {
			opts.Compress = *cfg.Audit.LogCompress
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
			Secret:        []byte(cfg.Audit.WebhookSecret),
			AuthToken:     []byte(cfg.Audit.WebhookToken),
			BatchSize:     cfg.Audit.WebhookBatchSize,
			FlushInterval: cfg.Audit.WebhookFlushInterval,
		})
		if err != nil {
			closeAuditSinks(sinks)
			return nil, fmt.Errorf("init audit webhook sink: %w", err)
		}
		sinks = append(sinks, webhookSink)
	}

	if cfg.Audit.Stdout {
		sinks = append(sinks, audit.NewStdoutSink(cfg.Audit.StdoutWriter))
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
