package deviceauth

import (
	"errors"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.laravel.com/date"
	"go.laravel.com/rate"
	"go.laravel.com/validation"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/apireq"
	"github.com/bgalush/snowys3/internal/audit"
	storepkg "github.com/bgalush/snowys3/internal/deviceauth"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/services"
)

const (
	maxClientLabelRunes      = 64
	deviceStartPerMinute     = 20
	devicePollPerMinute      = 120
	capacityRetryAfterSecond = 30
)

var (
	deviceStartLimit = rate.PerMinute(deviceStartPerMinute)
	devicePollLimit  = rate.PerMinute(devicePollPerMinute)
)

type startRequest struct {
	TokenName   string     `json:"token_name"`
	ExpiresAt   *time.Time `json:"expires_at"`
	ClientLabel string     `json:"client_label"`
}

type startResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

type tokenRequest struct {
	DeviceCode string `json:"device_code"`
}

type pendingResponse struct {
	Status   string `json:"status"`
	Interval int    `json:"interval"`
}

type slowDownResponse struct {
	Status   string `json:"status"`
	Interval int    `json:"interval"`
	Message  string `json:"message"`
}

type statusErrorResponse struct {
	Status  string `json:"status"`
	Message string `json:"message"`
}

// Start handles POST /snowy/api/v1/auth/device.
func Start(r *web.Request) *web.Response {
	if _, err := rate.Attempt(r, "device:start:ip:"+r.IP(), deviceStartLimit); err != nil {
		return web.Fail(err)
	}

	req, err := apireq.DecodeStrictJSON[startRequest](r, apireq.DefaultMaxJSONBytes, true)
	if err != nil {
		return web.Fail(err)
	}
	if err := validateStartRequest(r, req); err != nil {
		return web.Fail(err)
	}

	svc := services.From(r)
	if svc == nil || svc.DeviceAuth == nil {
		return web.Abort(http.StatusServiceUnavailable)
	}

	started, err := svc.DeviceAuth.Start(storepkg.StartInput{
		TokenName:   req.TokenName,
		ExpiresAt:   req.ExpiresAt,
		ClientLabel: req.ClientLabel,
	})
	if err != nil {
		if errors.Is(err, storepkg.ErrTooManyChallenges) {
			return noStoreJSON(map[string]string{
				"message": "Too many pending device login challenges. Please try again shortly.",
			}, http.StatusTooManyRequests).
				WithHeader("Retry-After", strconv.Itoa(capacityRetryAfterSecond))
		}
		return web.Fail(err)
	}

	verificationURI := svc.ResolveBaseURL(r) + "/snowy/login/device"
	return noStoreJSON(startResponse{
		DeviceCode:              started.DeviceCode,
		UserCode:                started.UserCode,
		VerificationURI:         verificationURI,
		VerificationURIComplete: verificationURI + "?code=" + url.QueryEscape(started.UserCode),
		ExpiresIn:               started.ExpiresIn,
		Interval:                started.Interval,
	}, http.StatusCreated)
}

func validateStartRequest(r *web.Request, req startRequest) error {
	var errs validation.Errors
	if req.TokenName != "" && !naming.ValidResourceSlug(req.TokenName) {
		errs.Add("token_name", "The token_name format is invalid.")
	}
	if req.ExpiresAt != nil && !req.ExpiresAt.After(date.Now(r)) {
		errs.Add("expires_at", "The expires_at field must be a date after now.")
	}
	if req.ClientLabel != "" && !isValidClientLabel(req.ClientLabel) {
		errs.Add("client_label", "The client_label must be at most 64 printable characters.")
	}
	if len(errs) > 0 {
		return &web.InputError{Fields: errs}
	}
	return nil
}

func isValidClientLabel(s string) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxClientLabelRunes {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// Token handles POST /snowy/api/v1/auth/device/token.
func Token(r *web.Request) *web.Response {
	start := time.Now()
	if _, err := rate.Attempt(r, "device:poll:ip:"+r.IP(), devicePollLimit); err != nil {
		if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
			retrySecs := max(int(math.Ceil(tooMany.RetryAfter.Seconds())), 1)
			return noStoreJSON(slowDownResponse{
				Status:   "slow_down",
				Interval: retrySecs,
				Message:  "Too many polling requests. Slow down.",
			}, http.StatusTooManyRequests).WithHeader("Retry-After", strconv.Itoa(retrySecs))
		}
		return web.Fail(err)
	}

	req, err := apireq.DecodeStrictJSON[tokenRequest](r, apireq.DefaultMaxJSONBytes, false)
	if err != nil {
		return web.Fail(err)
	}
	if strings.TrimSpace(req.DeviceCode) == "" {
		return web.Fail(&web.InputError{
			Fields: validation.Errors{{Field: "device_code", Messages: []string{"The device_code field is required."}}},
		})
	}

	svc := services.From(r)
	if svc == nil || svc.DeviceAuth == nil {
		return web.Abort(http.StatusServiceUnavailable)
	}

	if err := emitStrictPickupIntentIfReady(r, svc, req.DeviceCode); err != nil {
		return noStoreJSON(map[string]string{
			"message": "Audit logging is temporarily unavailable.",
		}, http.StatusServiceUnavailable)
	}

	res, err := svc.DeviceAuth.Poll(req.DeviceCode)
	if err != nil {
		return handlePollError(r, svc, start, err)
	}

	if res.Status == storepkg.StatusPending {
		return noStoreJSON(pendingResponse{
			Status:   "pending",
			Interval: res.Interval,
		}, http.StatusAccepted)
	}

	approved := res.Approved
	actor := audit.Actor{
		UserID:   strconv.FormatInt(approved.User.ID, 10),
		AuthType: audit.AuthTypeBearer,
	}
	emitExchangeOutcome(r, svc, start, actor, "token", approved.TokenInfo.TokenID, http.StatusOK, "")

	return noStoreJSON(actions.LoginResult{
		User:      approved.User,
		Token:     approved.Token,
		TokenInfo: approved.TokenInfo,
	}, http.StatusOK)
}

func emitStrictPickupIntentIfReady(r *web.Request, svc *services.Services, deviceCode string) error {
	if svc == nil || svc.Audit == nil || !svc.Audit.IsStrict() || !svc.Audit.ShouldAudit(audit.CategoryControl) {
		return nil
	}
	userID, tokenID, ok := svc.DeviceAuth.PeekApproved(deviceCode)
	if !ok {
		return nil
	}
	traceID, spanID := audit.ExtractTraceContext(r, r.Header.Get("traceparent"))
	return svc.Audit.EmitIntent(r, audit.Event{
		RequestID:    r.ID(),
		TraceID:      traceID,
		SpanID:       spanID,
		Category:     audit.CategoryControl,
		Action:       "ControlPlane.ExchangeDeviceToken",
		Actor:        audit.Actor{UserID: strconv.FormatInt(userID, 10), AuthType: audit.AuthTypeBearer},
		SourceIP:     r.IP(),
		UserAgent:    r.Header.Get("User-Agent"),
		ResourceType: "token",
		ResourceID:   tokenID,
	})
}

func handlePollError(r *web.Request, svc *services.Services, start time.Time, err error) *web.Response {
	if slowErr, ok := errors.AsType[*storepkg.SlowDownError](err); ok {
		return noStoreJSON(slowDownResponse{
			Status:   "slow_down",
			Interval: slowErr.Interval,
			Message:  "Polling too frequently. Slow down.",
		}, http.StatusTooManyRequests).WithHeader("Retry-After", strconv.Itoa(slowErr.Interval))
	}

	anonActor := audit.Actor{AuthType: audit.AuthTypeAnonymous}
	if errors.Is(err, storepkg.ErrDenied) {
		emitExchangeOutcome(r, svc, start, anonActor, "device_challenge", "", http.StatusForbidden, "Forbidden")
		return noStoreJSON(statusErrorResponse{
			Status:  "denied",
			Message: "The device login request was denied.",
		}, http.StatusForbidden)
	}
	if errors.Is(err, storepkg.ErrExpired) {
		emitExchangeOutcome(r, svc, start, anonActor, "device_challenge", "", http.StatusGone, "Gone")
		return noStoreJSON(statusErrorResponse{
			Status:  "expired",
			Message: "The device login request has expired or is invalid.",
		}, http.StatusGone)
	}

	return web.Fail(err)
}

func emitExchangeOutcome(r *web.Request, svc *services.Services, start time.Time, actor audit.Actor, resType, resID string, status int, errCode string) {
	if svc == nil || svc.Audit == nil || !svc.Audit.ShouldAudit(audit.CategoryControl) {
		return
	}
	traceID, spanID := audit.ExtractTraceContext(r, r.Header.Get("traceparent"))
	ev := audit.Event{
		RequestID:    r.ID(),
		TraceID:      traceID,
		SpanID:       spanID,
		Category:     audit.CategoryControl,
		Action:       "ControlPlane.ExchangeDeviceToken",
		Actor:        actor,
		SourceIP:     r.IP(),
		UserAgent:    r.Header.Get("User-Agent"),
		ResourceType: resType,
		ResourceID:   resID,
		StatusCode:   status,
		ErrorCode:    errCode,
		DurationMS:   time.Since(start).Milliseconds(),
	}
	if err := svc.Audit.EmitOutcome(r, ev); err != nil && svc.Logger != nil {
		svc.Logger.WarnContext(r, "device token exchange audit outcome emission failed", "error", err)
	}
}

func noStoreJSON(payload any, status int) *web.Response {
	return web.JSON(payload).
		WithStatus(status).
		WithHeader("Cache-Control", "no-store").
		WithHeader("Pragma", "no-cache")
}
