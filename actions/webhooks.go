package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/webhook"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

// WebhookView is the Control-Plane JSON representation of a webhook target.
// URL, HasSecret, and HasAuthToken are populated only for admin callers and
// omitted for non-admin catalog views. Raw secret/token values are never returned.
type WebhookView struct {
	Name         string    `json:"name"`
	ARN          string    `json:"arn"`
	URL          *string   `json:"url,omitempty"`
	Enabled      bool      `json:"enabled"`
	HasSecret    *bool     `json:"has_secret,omitempty"`
	HasAuthToken *bool     `json:"has_auth_token,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// CreateWebhookInput carries fields for POST /snowy/api/v1/webhooks.
type CreateWebhookInput struct {
	Name       string
	URL        string
	Secret     string
	AuthToken  string
	SetEnabled bool
	Enabled    bool
}

// UpdateWebhookInput carries mutable fields for PATCH /snowy/api/v1/webhooks/{name}.
type UpdateWebhookInput struct {
	SetURL         bool
	URL            string
	SetEnabled     bool
	Enabled        bool
	SetSecret      bool
	Secret         string
	ClearSecret    bool
	SetAuthToken   bool
	AuthToken      string
	ClearAuthToken bool
}

// WebhookTestResult summarizes a synchronous POST /snowy/api/v1/webhooks/{name}/test ping.
type WebhookTestResult struct {
	Delivered  bool   `json:"delivered"`
	StatusCode int    `json:"status_code"`
	LatencyMS  int64  `json:"latency_ms"`
	Error      string `json:"error"`
}

type s3TestEventPayload struct {
	Service   string `json:"Service"`
	Event     string `json:"Event"`
	Time      string `json:"Time"`
	Bucket    string `json:"Bucket"`
	RequestID string `json:"RequestId"`
	HostID    string `json:"HostId"`
}

func webhookViewForUser(row models.Webhook, user *models.User) WebhookView {
	view := WebhookView{
		Name:      row.Name,
		ARN:       webhook.TargetARN(row.Name),
		Enabled:   row.Enabled,
		CreatedAt: row.CreatedAt.UTC(),
		UpdatedAt: row.UpdatedAt.UTC(),
	}
	if user != nil && user.Role == models.RoleAdmin {
		urlVal := row.URL
		hasSecret := row.EncryptedSecret != ""
		hasAuthToken := row.EncryptedAuthToken != ""
		view.URL = &urlVal
		view.HasSecret = &hasSecret
		view.HasAuthToken = &hasAuthToken
	}
	return view
}

// ListWebhooks lists all webhook targets ordered by name ASC.
// Admins receive URL and credential presence flags; members and auditors receive a safe catalog view.
func ListWebhooks(ctx context.Context) ([]WebhookView, error) {
	if err := auth.Authorize(ctx, models.ViewAnyWebhook()); err != nil {
		return nil, err
	}

	rows, err := db.Select[models.Webhook](ctx, `
		SELECT name, url, encrypted_secret, encrypted_auth_token, enabled, created_at, updated_at
		FROM webhooks
		ORDER BY name ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list webhooks: %w", err)
	}

	user := models.CurrentUser(ctx)
	views := make([]WebhookView, 0, len(rows))
	for _, row := range rows {
		views = append(views, webhookViewForUser(row, user))
	}
	return views, nil
}

// ListWebhooksPage returns a cursor-paginated page of webhook targets ordered by name ASC.
func ListWebhooksPage(ctx context.Context, q PageQuery) (Page[WebhookView], error) {
	if err := auth.Authorize(ctx, models.ViewAnyWebhook()); err != nil {
		return Page[WebhookView]{}, err
	}

	page, err := parsePageQuery(q, "webhooks")
	if err != nil {
		return Page[WebhookView]{}, err
	}
	if page.HasCursor {
		if err := validateStringKeyCursor(page.Cursor); err != nil {
			return Page[WebhookView]{}, err
		}
	}

	var rows []models.Webhook
	if page.HasCursor {
		rows, err = db.Select[models.Webhook](ctx, `
			SELECT name, url, encrypted_secret, encrypted_auth_token, enabled, created_at, updated_at
			FROM webhooks
			WHERE name > ?
			ORDER BY name ASC
			LIMIT ?
		`, page.Cursor.K, page.Limit+1)
	} else {
		rows, err = db.Select[models.Webhook](ctx, `
			SELECT name, url, encrypted_secret, encrypted_auth_token, enabled, created_at, updated_at
			FROM webhooks
			ORDER BY name ASC
			LIMIT ?
		`, page.Limit+1)
	}
	if err != nil {
		return Page[WebhookView]{}, fmt.Errorf("list webhooks: %w", err)
	}

	var nextCursor string
	if len(rows) > page.Limit {
		rows = rows[:page.Limit]
		nextCursor = encodeCursor(pageCursor{R: "webhooks", K: rows[len(rows)-1].Name})
	}

	user := models.CurrentUser(ctx)
	views := make([]WebhookView, 0, len(rows))
	for _, row := range rows {
		views = append(views, webhookViewForUser(row, user))
	}
	return NewPage(views, nextCursor), nil
}

// GetWebhook retrieves a single webhook target by name.
// Admins receive URL and credential presence flags; members and auditors receive a safe catalog view.
func GetWebhook(ctx context.Context, name string) (WebhookView, error) {
	if err := auth.Authorize(ctx, models.ViewWebhook()); err != nil {
		return WebhookView{}, err
	}

	row, err := findWebhookByName(ctx, name)
	if err != nil {
		return WebhookView{}, err
	}
	return webhookViewForUser(row, models.CurrentUser(ctx)), nil
}

// CreateWebhook validates and creates a new admin-managed webhook target.
func CreateWebhook(ctx context.Context, in CreateWebhookInput) (WebhookView, error) {
	if err := auth.Authorize(ctx, models.ManageWebhooks()); err != nil {
		return WebhookView{}, err
	}
	if !webhook.ValidTargetName(in.Name) {
		return WebhookView{}, invalidField("name", "The name must be 1-63 lowercase letters, digits, or hyphens, starting and ending with a letter or digit.")
	}

	svc := services.From(ctx)
	if err := validateWebhookURL(svc, in.URL); err != nil {
		return WebhookView{}, err
	}
	if in.Secret != "" {
		if err := validateWebhookSigningSecret(in.Secret); err != nil {
			return WebhookView{}, err
		}
	}
	if in.AuthToken != "" {
		if err := validateWebhookAuthToken(in.AuthToken); err != nil {
			return WebhookView{}, err
		}
	}

	encSecret, err := encryptWebhookField(svc, in.Name, webhook.SecretFieldSigning, in.Secret)
	if err != nil {
		return WebhookView{}, err
	}
	encToken, err := encryptWebhookField(svc, in.Name, webhook.SecretFieldAuthToken, in.AuthToken)
	if err != nil {
		return WebhookView{}, err
	}

	enabled := true
	if in.SetEnabled {
		enabled = in.Enabled
	}

	row, err := sqlitex.WriteValue(ctx, writerGate(ctx), func(txCtx context.Context) (models.Webhook, error) {
		exists, err := db.SelectOne[int](txCtx, `SELECT COUNT(*) FROM webhooks WHERE name = ?`, in.Name)
		if err != nil {
			return models.Webhook{}, fmt.Errorf("create webhook: check uniqueness: %w", err)
		}
		if exists > 0 {
			return models.Webhook{}, conflictErr("Webhook target already exists.")
		}

		now := date.Now(txCtx).UTC()
		enabledInt := 0
		if enabled {
			enabledInt = 1
		}
		if _, err := db.Exec(txCtx, `
			INSERT INTO webhooks (name, url, encrypted_secret, encrypted_auth_token, enabled, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)
		`, in.Name, in.URL, encSecret, encToken, enabledInt, now, now); err != nil {
			if db.FailureOf(err) == db.UniqueViolation {
				return models.Webhook{}, conflictErr("Webhook target already exists.")
			}
			return models.Webhook{}, fmt.Errorf("create webhook: %w", err)
		}
		return models.Webhook{
			Name:               in.Name,
			URL:                in.URL,
			EncryptedSecret:    encSecret,
			EncryptedAuthToken: encToken,
			Enabled:            enabled,
			CreatedAt:          now,
			UpdatedAt:          now,
		}, nil
	})
	if err != nil {
		return WebhookView{}, err
	}
	return webhookViewForUser(row, models.CurrentUser(ctx)), nil
}

// UpdateWebhook updates mutable fields of an admin-managed webhook target.
func UpdateWebhook(ctx context.Context, name string, in UpdateWebhookInput) (WebhookView, error) {
	if err := auth.Authorize(ctx, models.ManageWebhooks()); err != nil {
		return WebhookView{}, err
	}

	svc := services.From(ctx)
	if err := validateUpdateWebhookInput(svc, in); err != nil {
		return WebhookView{}, err
	}

	encSecret, encToken, err := encryptUpdateWebhookSecrets(svc, name, in)
	if err != nil {
		return WebhookView{}, err
	}

	row, err := sqlitex.WriteValue(ctx, writerGate(ctx), func(txCtx context.Context) (models.Webhook, error) {
		current, err := findWebhookByName(txCtx, name)
		if err != nil {
			return models.Webhook{}, err
		}

		values := buildUpdateWebhookValues(in, encSecret, encToken)
		if len(values) == 0 {
			return current, nil
		}

		values["updated_at"] = date.Now(txCtx).UTC()
		if _, err := db.Table("webhooks").Where("name", "=", name).Update(txCtx, values); err != nil {
			return models.Webhook{}, fmt.Errorf("update webhook: %w", err)
		}
		return findWebhookByName(txCtx, name)
	})
	if err != nil {
		return WebhookView{}, err
	}
	return webhookViewForUser(row, models.CurrentUser(ctx)), nil
}

func validateUpdateWebhookInput(svc *services.Services, in UpdateWebhookInput) error {
	if in.SetSecret && in.ClearSecret {
		return invalidField("secret", "Cannot specify both secret and clear_secret.")
	}
	if in.SetSecret && in.Secret == "" {
		return invalidField("secret", "The secret field must not be empty; use clear_secret to remove it.")
	}
	if in.SetAuthToken && in.ClearAuthToken {
		return invalidField("auth_token", "Cannot specify both auth_token and clear_auth_token.")
	}
	if in.SetAuthToken && in.AuthToken == "" {
		return invalidField("auth_token", "The auth_token field must not be empty; use clear_auth_token to remove it.")
	}
	if in.SetURL {
		if err := validateWebhookURL(svc, in.URL); err != nil {
			return err
		}
	}
	if in.SetSecret {
		if err := validateWebhookSigningSecret(in.Secret); err != nil {
			return err
		}
	}
	if in.SetAuthToken {
		if err := validateWebhookAuthToken(in.AuthToken); err != nil {
			return err
		}
	}
	return nil
}

func encryptUpdateWebhookSecrets(svc *services.Services, name string, in UpdateWebhookInput) (string, string, error) {
	var encSecret, encToken string
	var err error
	if in.SetSecret {
		encSecret, err = encryptWebhookField(svc, name, webhook.SecretFieldSigning, in.Secret)
		if err != nil {
			return "", "", err
		}
	}
	if in.SetAuthToken {
		encToken, err = encryptWebhookField(svc, name, webhook.SecretFieldAuthToken, in.AuthToken)
		if err != nil {
			return "", "", err
		}
	}
	return encSecret, encToken, nil
}

func buildUpdateWebhookValues(in UpdateWebhookInput, encSecret, encToken string) db.Values {
	values := db.Values{}
	if in.SetURL {
		values["url"] = in.URL
	}
	if in.SetEnabled {
		if in.Enabled {
			values["enabled"] = 1
		} else {
			values["enabled"] = 0
		}
	}
	if in.SetSecret {
		values["encrypted_secret"] = encSecret
	} else if in.ClearSecret {
		values["encrypted_secret"] = ""
	}
	if in.SetAuthToken {
		values["encrypted_auth_token"] = encToken
	} else if in.ClearAuthToken {
		values["encrypted_auth_token"] = ""
	}
	return values
}

// DeleteWebhook deletes an admin-managed webhook target, returning 409 Conflict
// if any bucket's notification_config still references the target.
func DeleteWebhook(ctx context.Context, name string) error {
	if err := auth.Authorize(ctx, models.ManageWebhooks()); err != nil {
		return err
	}

	err := writerGate(ctx).Write(ctx, func(txCtx context.Context) error {
		if _, err := findWebhookByName(txCtx, name); err != nil {
			return err
		}

		type bucketNotifRow struct {
			Name               string `db:"name"`
			NotificationConfig string `db:"notification_config"`
		}
		rows, err := db.Select[bucketNotifRow](txCtx, `
			SELECT name, notification_config
			FROM buckets
			WHERE notification_config != ''
			ORDER BY name ASC
		`)
		if err != nil {
			return fmt.Errorf("delete webhook: check bucket notification references: %w", err)
		}
		var refs []string
		for _, row := range rows {
			if storage.ReferencesWebhookTarget(row.NotificationConfig, name) {
				refs = append(refs, row.Name)
			}
		}
		if len(refs) > 0 {
			return conflictErr(fmt.Sprintf("Webhook target %q is still referenced by bucket notification rules on: %s.", name, strings.Join(refs, ", ")))
		}

		deleted, err := db.Table("webhooks").Where("name", "=", name).Delete(txCtx)
		if err != nil {
			return fmt.Errorf("delete webhook: %w", err)
		}
		if deleted == 0 {
			return notFoundErr("Webhook target not found.")
		}
		return nil
	})
	if err != nil {
		return err
	}
	if svc := services.From(ctx); svc != nil && svc.Notifications != nil {
		svc.Notifications.PruneTarget(name)
	}
	return nil
}

// TestWebhook sends a synchronous signed AWS S3 s3:TestEvent with CloudEvents v1.0 Binary
// headers to the configured webhook target using the server's SSRF-hardened webhook.Client.
func TestWebhook(ctx context.Context, name, requestID string) (WebhookTestResult, error) {
	if err := auth.Authorize(ctx, models.ManageWebhooks()); err != nil {
		return WebhookTestResult{}, err
	}
	if err := enforceExpensiveActionRateLimit(ctx, "webhook_test", adminWebhookActorLimit, adminWebhookGlobalLimit); err != nil {
		return WebhookTestResult{}, err
	}

	target, err := findWebhookByName(ctx, name)
	if err != nil {
		return WebhookTestResult{}, err
	}

	svc := services.From(ctx)
	if svc == nil || svc.WebhookClient == nil {
		return WebhookTestResult{}, errors.New("webhook client is not initialized")
	}

	secretBytes, err := decryptWebhookField(svc, target.Name, webhook.SecretFieldSigning, "signing secret", target.EncryptedSecret)
	if err != nil {
		return WebhookTestResult{}, err
	}
	defer clear(secretBytes)

	tokenBytes, err := decryptWebhookField(svc, target.Name, webhook.SecretFieldAuthToken, "auth token", target.EncryptedAuthToken)
	if err != nil {
		return WebhookTestResult{}, err
	}
	defer clear(tokenBytes)

	now := date.Now(ctx).UTC()
	deliveryID := webhook.GenerateDeliveryID()
	reqID := strings.TrimSpace(requestID)
	if reqID == "" {
		reqID = deliveryID
	}

	body, err := json.Marshal(s3TestEventPayload{
		Service:   "Amazon S3",
		Event:     "s3:TestEvent",
		Time:      now.Format(time.RFC3339),
		Bucket:    "",
		RequestID: reqID,
		HostID:    "snowys3",
	})
	if err != nil {
		return WebhookTestResult{}, fmt.Errorf("marshal s3:TestEvent: %w", err)
	}

	resp, postErr := svc.WebhookClient.Post(ctx, webhook.Request{
		URL:         target.URL,
		ContentType: "application/json",
		Body:        body,
		Secret:      secretBytes,
		AuthToken:   tokenBytes,
		DeliveryID:  deliveryID,
		Timestamp:   now,
		CloudEvents: &webhook.CloudEventsMeta{
			ID:     deliveryID,
			Source: webhook.TargetARN(target.Name),
			Type:   "s3.TestEvent",
			Time:   now,
		},
	})
	if postErr != nil {
		return WebhookTestResult{
			Delivered:  false,
			StatusCode: resp.StatusCode,
			LatencyMS:  resp.Duration.Milliseconds(),
			Error:      postErr.Error(),
		}, nil
	}

	return WebhookTestResult{
		Delivered:  true,
		StatusCode: resp.StatusCode,
		LatencyMS:  resp.Duration.Milliseconds(),
		Error:      "",
	}, nil
}

// ListWebhookDeliveries returns the bounded in-memory recent delivery ring for
// webhook target name ordered newest-first (admin or auditor only; zero SQLite writes).
func ListWebhookDeliveries(ctx context.Context, name string) ([]notifications.DeliveryRecord, error) {
	if err := auth.Authorize(ctx, models.ViewWebhookDeliveries()); err != nil {
		return nil, err
	}
	if _, err := findWebhookByName(ctx, name); err != nil {
		return nil, err
	}
	svc := services.From(ctx)
	if svc == nil || svc.Notifications == nil {
		return []notifications.DeliveryRecord{}, nil
	}
	return svc.Notifications.RecentDeliveries(name), nil
}

// ListWebhookDeliveriesPage returns a cursor-paginated page of recent deliveries
// for webhook target name ordered newest-first (admin or auditor only; zero SQLite writes).
func ListWebhookDeliveriesPage(ctx context.Context, name string, q PageQuery) (Page[notifications.DeliveryRecord], error) {
	all, err := ListWebhookDeliveries(ctx, name)
	if err != nil {
		return Page[notifications.DeliveryRecord]{}, err
	}

	page, err := parseScopedPageQuery(q, "webhook_deliveries", name)
	if err != nil {
		return Page[notifications.DeliveryRecord]{}, err
	}
	if page.HasCursor {
		if err := validateDeliveryCursor(page.Cursor); err != nil {
			return Page[notifications.DeliveryRecord]{}, err
		}
	}

	return paginateByKeyOrFallback(
		all,
		page.Limit,
		page.HasCursor,
		func(d notifications.DeliveryRecord) bool { return d.DeliveryID == page.Cursor.K },
		func(d notifications.DeliveryRecord) bool {
			// RecentDeliveries is ordered newest-first by monotonic ring insertion Seq DESC;
			// if the cursor entry was evicted from the bounded ring, resume strictly at older entries.
			return d.Seq < page.Cursor.I
		},
		func(d notifications.DeliveryRecord) pageCursor {
			return pageCursor{
				R: "webhook_deliveries",
				S: name,
				K: d.DeliveryID,
				I: d.Seq,
				T: d.CreatedAt.UTC().UnixNano(),
			}
		},
	), nil
}

func findWebhookByName(ctx context.Context, name string) (models.Webhook, error) {
	row, err := db.SelectOne[models.Webhook](ctx, `
		SELECT name, url, encrypted_secret, encrypted_auth_token, enabled, created_at, updated_at
		FROM webhooks
		WHERE name = ?
	`, name)
	if err != nil {
		if db.IsNotFound(err) {
			return models.Webhook{}, notFoundErr("Webhook target not found.")
		}
		return models.Webhook{}, err
	}
	return row, nil
}

func validateWebhookURL(svc *services.Services, rawURL string) error {
	var err error
	if svc != nil && svc.WebhookClient != nil {
		_, err = svc.WebhookClient.ValidateURL(rawURL)
	} else {
		_, err = webhook.ValidateURL(rawURL, webhook.PolicyOptions{})
	}
	if err != nil {
		return invalidField("url", err.Error())
	}
	return nil
}

func validateWebhookSigningSecret(secret string) error {
	raw := []byte(secret)
	defer clear(raw)
	decoded, err := webhook.DecodeSecret(raw)
	clear(decoded)
	if err != nil {
		return invalidField("secret", err.Error())
	}
	return nil
}

func validateWebhookAuthToken(token string) error {
	for i := range len(token) {
		if token[i] <= 0x1f || token[i] == 0x7f {
			return invalidField("auth_token", "The auth_token field must not contain control characters.")
		}
	}
	for _, r := range token {
		if unicode.IsControl(r) {
			return invalidField("auth_token", "The auth_token field must not contain control characters.")
		}
	}
	return nil
}

func encryptWebhookField(svc *services.Services, name, field, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if svc == nil || svc.WebhookSecretCodec == nil || !svc.WebhookSecretCodec.Enabled() {
		return "", web.Errorf(http.StatusUnprocessableEntity, "Storing encrypted webhook secrets or auth tokens requires a persistent --master-key.")
	}
	raw := []byte(plaintext)
	defer clear(raw)
	encoded, err := svc.WebhookSecretCodec.EncodeSecret(name, field, raw)
	if err != nil {
		if errors.Is(err, webhook.ErrMissingSecretKey) {
			return "", web.Errorf(http.StatusUnprocessableEntity, "Storing encrypted webhook secrets or auth tokens requires a persistent --master-key.")
		}
		return "", fmt.Errorf("encrypt webhook %s: %w", field, err)
	}
	return encoded, nil
}

func decryptWebhookField(svc *services.Services, name, field, label, stored string) ([]byte, error) {
	if stored == "" {
		return nil, nil
	}
	if svc == nil || svc.WebhookSecretCodec == nil || !svc.WebhookSecretCodec.Enabled() {
		return nil, web.Errorf(http.StatusUnprocessableEntity, "Unable to decrypt webhook %s: no secret key is configured.", label)
	}
	plain, err := svc.WebhookSecretCodec.DecodeSecret(name, field, stored)
	if err != nil {
		if errors.Is(err, webhook.ErrMissingSecretKey) {
			return nil, web.Errorf(http.StatusUnprocessableEntity, "Unable to decrypt webhook %s: no secret key is configured.", label)
		}
		return nil, web.Errorf(http.StatusUnprocessableEntity, "Unable to decrypt webhook %s with the configured current or previous secret keys.", label)
	}
	return plain, nil
}
