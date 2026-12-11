package weblogin

import (
	"errors"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/rate"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/deviceauth"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

const (
	defaultNextPath  = "/snowy"
	strictCSPHeader  = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	deviceLookupRate = 30
	deviceDecideRate = 30
)

var (
	deviceLookupLimit = rate.PerMinute(deviceLookupRate)
	deviceDecideLimit = rate.PerMinute(deviceDecideRate)
)

// SecurityHeaders attaches strict anti-framing, anti-caching, and CSP headers to
// every Control-Plane browser authentication response (including CSRF 403 rejections).
type SecurityHeaders struct{}

func (SecurityHeaders) Handle(r *web.Request, next web.Next) *web.Response {
	res := next(r)
	if res == nil || !isWebAuthPath(r.URL.Path) {
		return res
	}
	return withSecurityHeaders(res)
}

func isWebAuthPath(p string) bool {
	return p == "/snowy/login" || p == "/snowy/logout" || strings.HasPrefix(p, "/snowy/login/")
}

func withSecurityHeaders(res *web.Response) *web.Response {
	return res.
		WithHeader("Cache-Control", "no-store").
		WithHeader("Pragma", "no-cache").
		WithHeader("X-Frame-Options", "DENY").
		WithHeader("X-Content-Type-Options", "nosniff").
		WithHeader("Referrer-Policy", "no-referrer").
		WithHeader("Content-Security-Policy", strictCSPHeader)
}

// SanitizeNext restricts browser post-auth redirect targets strictly to relative
// /snowy or /snowy/... paths without leading "//", backslashes, control chars, or hosts.
func SanitizeNext(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") {
		return defaultNextPath
	}
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == '\\' {
			return defaultNextPath
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" || u.User != nil {
		return defaultNextPath
	}
	if u.Path != "/snowy" && !strings.HasPrefix(u.Path, "/snowy/") {
		return defaultNextPath
	}
	cleaned := path.Clean(u.Path)
	if cleaned != "/snowy" && !strings.HasPrefix(cleaned, "/snowy/") {
		return defaultNextPath
	}
	if u.RawQuery != "" {
		return cleaned + "?" + u.RawQuery
	}
	return cleaned
}

// ShowLogin handles GET /snowy/login (named "login").
func ShowLogin(r *web.Request) *web.Response {
	nextTarget := SanitizeNext(r.URL.Query().Get("next"))
	if models.CurrentUser(r) != nil {
		return web.Redirect(nextTarget)
	}
	return renderLoginHTML(r, http.StatusOK, nextTarget, "", "")
}

type loginForm struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Next     string `json:"next"`
}

// Login handles POST /snowy/login.
func Login(r *web.Request) *web.Response {
	start := time.Now()
	svc := services.From(r)
	anonActor := audit.Actor{AuthType: audit.AuthTypeAnonymous}

	if err := emitWebAuditIntent(r, svc, "ControlPlane.WebLogin", anonActor, "session", ""); err != nil {
		return renderStatusHTML(http.StatusServiceUnavailable, "Service Unavailable", "Audit Logging Unavailable",
			"Audit logging is temporarily unavailable.", "Please try again once audit logging recovers.", false)
	}

	form, err := r.Bind[loginForm]()
	if err != nil {
		emitWebAuditOutcome(r, svc, start, "ControlPlane.WebLogin", anonActor, "session", "", http.StatusBadRequest, "BadRequest")
		return renderLoginHTML(r, http.StatusBadRequest, defaultNextPath, "", "Invalid login submission.")
	}

	nextTarget := SanitizeNext(form.Next)
	if strings.TrimSpace(form.Username) == "" || form.Password == "" {
		emitWebAuditOutcome(r, svc, start, "ControlPlane.WebLogin", anonActor, "session", "", http.StatusUnauthorized, "Unauthorized")
		return renderLoginHTML(r, http.StatusUnauthorized, nextTarget, form.Username, "Invalid username or password.")
	}

	user, rehashed, err := actions.VerifyHumanCredentials(r, r.IP(), form.Username, form.Password)
	if err != nil {
		return handleLoginError(r, svc, start, nextTarget, form.Username, err)
	}

	if rehashed != nil {
		if err := actions.PersistRehashedPassword(r, user, *rehashed); err != nil {
			emitWebAuditOutcome(r, svc, start, "ControlPlane.WebLogin", anonActor, "session", "", http.StatusInternalServerError, "InternalError")
			return web.Fail(err)
		}
	}

	if err := auth.Login(r, user, false); err != nil {
		emitWebAuditOutcome(r, svc, start, "ControlPlane.WebLogin", anonActor, "session", "", http.StatusInternalServerError, "InternalError")
		return web.Fail(err)
	}

	sessionActor := sessionActorFor(user)
	emitWebAuditOutcome(r, svc, start, "ControlPlane.WebLogin", sessionActor, "session", "", http.StatusFound, "")
	return web.Redirect(nextTarget)
}

func handleLoginError(r *web.Request, svc *services.Services, start time.Time, nextTarget, username string, err error) *web.Response {
	anonActor := audit.Actor{AuthType: audit.AuthTypeAnonymous}

	if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
		retrySecs := max(int(math.Ceil(tooMany.RetryAfter.Seconds())), 1)
		emitWebAuditOutcome(r, svc, start, "ControlPlane.WebLogin", anonActor, "session", "", http.StatusTooManyRequests, "TooManyRequests")
		return renderLoginHTML(r, http.StatusTooManyRequests, nextTarget, username,
			fmt.Sprintf("Too many login attempts. Please wait %d seconds and try again.", retrySecs)).
			WithHeader("Retry-After", strconv.Itoa(retrySecs))
	}
	if webErr, ok := errors.AsType[*web.Error](err); ok && webErr.Status == http.StatusUnauthorized {
		emitWebAuditOutcome(r, svc, start, "ControlPlane.WebLogin", anonActor, "session", "", http.StatusUnauthorized, "Unauthorized")
		return renderLoginHTML(r, http.StatusUnauthorized, nextTarget, username, "Invalid username or password.")
	}

	emitWebAuditOutcome(r, svc, start, "ControlPlane.WebLogin", anonActor, "session", "", http.StatusInternalServerError, "InternalError")
	return web.Fail(err)
}

type logoutForm struct {
	Next string `json:"next"`
}

// Logout handles POST /snowy/logout.
func Logout(r *web.Request) *web.Response {
	start := time.Now()
	svc := services.From(r)
	actor := sessionActorFor(models.CurrentUser(r))

	if err := emitWebAuditIntent(r, svc, "ControlPlane.WebLogout", actor, "session", ""); err != nil {
		return renderStatusHTML(http.StatusServiceUnavailable, "Service Unavailable", "Audit Logging Unavailable",
			"Audit logging is temporarily unavailable.", "Please try again once audit logging recovers.", false)
	}

	form, err := r.Bind[logoutForm]()
	if err != nil {
		emitWebAuditOutcome(r, svc, start, "ControlPlane.WebLogout", actor, "session", "", http.StatusBadRequest, "BadRequest")
		return web.Fail(err)
	}

	if err := auth.Logout(r); err != nil {
		emitWebAuditOutcome(r, svc, start, "ControlPlane.WebLogout", actor, "session", "", http.StatusInternalServerError, "InternalError")
		return web.Fail(err)
	}

	dest := "/snowy/login"
	if strings.TrimSpace(form.Next) != "" {
		dest = SanitizeNext(form.Next)
	}

	emitWebAuditOutcome(r, svc, start, "ControlPlane.WebLogout", actor, "session", "", http.StatusFound, "")
	return web.Redirect(dest)
}

// ShowDevice handles GET /snowy/login/device.
func ShowDevice(r *web.Request) *web.Response {
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	user := models.CurrentUser(r)
	if user == nil {
		return web.Redirect(loginRedirectForDevice(code))
	}

	switchNext := loginRedirectForDevice(code)
	if code == "" {
		return renderDeviceCodeHTML(r, http.StatusOK, user, "", switchNext, "")
	}

	if _, err := rate.Attempt(r, "device:lookup:ip:"+r.IP(), deviceLookupLimit); err != nil {
		if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
			retrySecs := max(int(math.Ceil(tooMany.RetryAfter.Seconds())), 1)
			return renderDeviceCodeHTML(r, http.StatusTooManyRequests, user, code, switchNext,
				fmt.Sprintf("Too many code lookups. Please wait %d seconds and try again.", retrySecs)).
				WithHeader("Retry-After", strconv.Itoa(retrySecs))
		}
		return web.Fail(err)
	}

	svc := services.From(r)
	if svc == nil || svc.DeviceAuth == nil {
		return web.Abort(http.StatusServiceUnavailable)
	}

	view, err := svc.DeviceAuth.LookupByUserCode(code)
	if err != nil {
		return renderDeviceCodeHTML(r, http.StatusNotFound, user, code, switchNext,
			"That device code is invalid or has expired. Check your terminal and try again.")
	}

	return renderDeviceConfirmHTML(r, user, view)
}

type deviceDecisionForm struct {
	Code     string `json:"code"`
	Decision string `json:"decision"`
}

// DecideDevice handles POST /snowy/login/device.
func DecideDevice(r *web.Request) *web.Response {
	start := time.Now()
	svc := services.From(r)
	user := models.CurrentUser(r)

	form, err := r.Bind[deviceDecisionForm]()
	if err != nil {
		return renderStatusHTML(http.StatusBadRequest, "Invalid Request", "Invalid Device Request",
			"The submitted device authorization form was invalid.", "", false)
	}
	if user == nil {
		return web.Redirect(loginRedirectForDevice(form.Code))
	}

	if resp := checkDeviceDecideRateLimit(r, user); resp != nil {
		return resp
	}

	decision := strings.ToLower(strings.TrimSpace(form.Decision))
	if decision != "approve" && decision != "deny" {
		return renderStatusHTML(http.StatusBadRequest, "Invalid Request", "Invalid Decision",
			"Choose Approve or Deny to complete this CLI login request.", "", false)
	}

	action := "ControlPlane.ApproveDeviceLogin"
	resType := "token"
	if decision == "deny" {
		action = "ControlPlane.DenyDeviceLogin"
		resType = "device_challenge"
	}
	actor := sessionActorFor(user)

	if err := emitWebAuditIntent(r, svc, action, actor, resType, ""); err != nil {
		return renderStatusHTML(http.StatusServiceUnavailable, "Service Unavailable", "Audit Logging Unavailable",
			"Audit logging is temporarily unavailable.", "No token was minted. Please try again later.", false)
	}

	if svc == nil || svc.DeviceAuth == nil {
		return web.Abort(http.StatusServiceUnavailable)
	}

	if decision == "deny" {
		return handleDeviceDeny(r, svc, start, actor, form.Code)
	}
	return handleDeviceApprove(r, svc, start, user, actor, form.Code)
}

func handleDeviceDeny(r *web.Request, svc *services.Services, start time.Time, actor audit.Actor, code string) *web.Response {
	if _, err := svc.DeviceAuth.Deny(code); err != nil {
		emitWebAuditOutcome(r, svc, start, "ControlPlane.DenyDeviceLogin", actor, "device_challenge", "", http.StatusGone, "Gone")
		return renderStatusHTML(http.StatusGone, "Code Expired", "Login Request Expired",
			"This CLI login request has expired or was already completed.", "Re-run snowy login in your terminal to start a new request.", false)
	}

	emitWebAuditOutcome(r, svc, start, "ControlPlane.DenyDeviceLogin", actor, "device_challenge", "", http.StatusOK, "")
	return renderStatusHTML(http.StatusOK, "Request Denied", "CLI Login Denied",
		"The CLI login request was denied and no token was created.", "You may close this browser window.", true)
}

func handleDeviceApprove(r *web.Request, svc *services.Services, start time.Time, user *models.User, actor audit.Actor, code string) *web.Response {
	view, claim, err := svc.DeviceAuth.BeginApprove(code)
	if err != nil {
		emitWebAuditOutcome(r, svc, start, "ControlPlane.ApproveDeviceLogin", actor, "token", "", http.StatusGone, "Gone")
		return renderStatusHTML(http.StatusGone, "Code Expired", "Login Request Expired",
			"This CLI login request has expired or was already completed.", "Re-run snowy login in your terminal to start a new request.", false)
	}

	loginRes, err := actions.MintLoginToken(r, user, view.TokenName, view.TokenExpiresAt, nil)
	if err != nil {
		if _, isInput := errors.AsType[*web.InputError](err); isInput {
			svc.DeviceAuth.ExpireApprove(claim)
		} else {
			svc.DeviceAuth.CancelApprove(claim)
		}
		return handleApproveMintError(r, svc, start, actor, view.TokenName, err)
	}

	err = svc.DeviceAuth.CompleteApprove(claim, deviceauth.ApprovedResult{
		User:      loginRes.User,
		Token:     loginRes.Token,
		TokenInfo: loginRes.TokenInfo,
	})
	if err != nil {
		revokeExpiredApprovalToken(r, svc, loginRes.Token, loginRes.TokenInfo.TokenID)
		emitWebAuditOutcome(r, svc, start, "ControlPlane.ApproveDeviceLogin", actor, "token", "", http.StatusGone, "Gone")
		return renderStatusHTML(http.StatusGone, "Code Expired", "Login Request Expired",
			"This CLI login request expired before approval completed.", "Re-run snowy login in your terminal to start a new request.", false)
	}

	emitWebAuditOutcome(r, svc, start, "ControlPlane.ApproveDeviceLogin", actor, "token", loginRes.TokenInfo.TokenID, http.StatusOK, "")
	return renderStatusHTML(http.StatusOK, "CLI Authorized", "CLI Login Approved",
		fmt.Sprintf("Authorized CLI token %q for %s.", loginRes.TokenInfo.Name, user.Username),
		"You can return to your terminal and close this window.", true)
}

func handleApproveMintError(r *web.Request, svc *services.Services, start time.Time, actor audit.Actor, tokenName string, err error) *web.Response {
	if webErr, ok := errors.AsType[*web.Error](err); ok && webErr.Status == http.StatusConflict {
		emitWebAuditOutcome(r, svc, start, "ControlPlane.ApproveDeviceLogin", actor, "token", "", http.StatusConflict, "Conflict")
		return renderStatusHTML(http.StatusConflict, "Token Name Conflict", "Token Name Already Taken",
			fmt.Sprintf("An API token named %q already exists for your account.", tokenName),
			"Re-run snowy login with a different --token-name or revoke the existing token first.", false)
	}
	if _, ok := errors.AsType[*web.InputError](err); ok {
		emitWebAuditOutcome(r, svc, start, "ControlPlane.ApproveDeviceLogin", actor, "token", "", http.StatusUnprocessableEntity, "ValidationError")
		return renderStatusHTML(http.StatusUnprocessableEntity, "Invalid Request", "Invalid Token Parameters",
			"The requested token parameters are no longer valid (for example, expires_at has passed).",
			"Re-run snowy login in your terminal to start a new request.", false)
	}

	emitWebAuditOutcome(r, svc, start, "ControlPlane.ApproveDeviceLogin", actor, "token", "", http.StatusInternalServerError, "InternalError")
	return web.Fail(err)
}

func checkDeviceDecideRateLimit(r *web.Request, user *models.User) *web.Response {
	keys := []string{
		"device:decide:ip:" + r.IP(),
		"device:decide:user:" + strconv.FormatInt(user.ID, 10),
	}
	for _, key := range keys {
		if _, err := rate.Attempt(r, key, deviceDecideLimit); err != nil {
			if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
				retrySecs := max(int(math.Ceil(tooMany.RetryAfter.Seconds())), 1)
				return renderStatusHTML(http.StatusTooManyRequests, "Too Many Requests", "Too Many Authorization Attempts",
					fmt.Sprintf("Too many device authorization attempts. Please wait %d seconds and try again.", retrySecs), "", false).
					WithHeader("Retry-After", strconv.Itoa(retrySecs))
			}
			return web.Fail(err)
		}
	}
	return nil
}

func revokeExpiredApprovalToken(r *web.Request, svc *services.Services, rawToken, tokenID string) {
	if err := actions.RevokePresentingBearerToken(r, rawToken); err != nil {
		if retryErr := actions.RevokePresentingBearerToken(r, rawToken); retryErr != nil && svc != nil && svc.Logger != nil {
			svc.Logger.WarnContext(r, "failed to revoke orphaned token after expired device approval", "token_id", tokenID, "error", retryErr)
		}
	}
}

func loginRedirectForDevice(code string) string {
	target := "/snowy/login/device"
	if trimmed := strings.TrimSpace(code); trimmed != "" {
		target += "?code=" + url.QueryEscape(trimmed)
	}
	return "/snowy/login?next=" + url.QueryEscape(target)
}

func sessionActorFor(user *models.User) audit.Actor {
	if user == nil || user.ID <= 0 {
		return audit.Actor{AuthType: audit.AuthTypeAnonymous}
	}
	return audit.Actor{
		UserID:   strconv.FormatInt(user.ID, 10),
		AuthType: audit.AuthTypeSession,
	}
}

func emitWebAuditIntent(r *web.Request, svc *services.Services, action string, actor audit.Actor, resType, resID string) error {
	if svc == nil || svc.Audit == nil || !svc.Audit.ShouldAudit(audit.CategoryControl) {
		return nil
	}
	traceID, spanID := audit.ExtractTraceContext(r, r.Header.Get("traceparent"))
	return svc.Audit.EmitIntent(r, audit.Event{
		RequestID:    r.ID(),
		TraceID:      traceID,
		SpanID:       spanID,
		Category:     audit.CategoryControl,
		Action:       action,
		Actor:        actor,
		SourceIP:     r.IP(),
		UserAgent:    r.Header.Get("User-Agent"),
		ResourceType: resType,
		ResourceID:   resID,
	})
}

func emitWebAuditOutcome(r *web.Request, svc *services.Services, start time.Time, action string, actor audit.Actor, resType, resID string, status int, errCode string) {
	if svc == nil || svc.Audit == nil || !svc.Audit.ShouldAudit(audit.CategoryControl) {
		return
	}
	traceID, spanID := audit.ExtractTraceContext(r, r.Header.Get("traceparent"))
	ev := audit.Event{
		RequestID:    r.ID(),
		TraceID:      traceID,
		SpanID:       spanID,
		Category:     audit.CategoryControl,
		Action:       action,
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
		svc.Logger.WarnContext(r, "web auth audit outcome emission failed", "action", action, "error", err)
	}
}

func renderLoginHTML(r *web.Request, status int, nextTarget, username, errMsg string) *web.Response {
	body, err := renderTemplate(loginPageTmpl, loginPageData{
		CSS:       template.CSS(baseCSS), //nolint:gosec // G203: compile-time constant stylesheet
		CSRFToken: r.Session().Token(),
		Next:      nextTarget,
		Username:  username,
		Error:     errMsg,
	})
	if err != nil {
		return web.Fail(err)
	}
	return web.HTML(body).WithStatus(status)
}

func renderDeviceCodeHTML(r *web.Request, status int, user *models.User, code, switchNext, errMsg string) *web.Response {
	body, err := renderTemplate(deviceCodePageTmpl, deviceCodePageData{
		CSS:        template.CSS(baseCSS), //nolint:gosec // G203: compile-time constant stylesheet
		CSRFToken:  r.Session().Token(),
		Code:       code,
		Username:   user.Username,
		Role:       string(user.Role),
		SwitchNext: switchNext,
		Error:      errMsg,
	})
	if err != nil {
		return web.Fail(err)
	}
	return web.HTML(body).WithStatus(status)
}

func renderDeviceConfirmHTML(r *web.Request, user *models.User, view deviceauth.ChallengeView) *web.Response {
	expires := ""
	if view.TokenExpiresAt != nil {
		expires = view.TokenExpiresAt.UTC().Format(time.RFC3339)
	}
	body, err := renderTemplate(deviceConfirmPageTmpl, deviceConfirmPageData{
		CSS:          template.CSS(baseCSS), //nolint:gosec // G203: compile-time constant stylesheet
		CSRFToken:    r.Session().Token(),
		UserCode:     view.UserCode,
		Username:     user.Username,
		Role:         string(user.Role),
		ClientLabel:  view.ClientLabel,
		TokenName:    view.TokenName,
		TokenExpires: expires,
		SwitchNext:   loginRedirectForDevice(view.UserCode),
	})
	if err != nil {
		return web.Fail(err)
	}
	return web.HTML(body).WithStatus(http.StatusOK)
}

func renderStatusHTML(status int, title, heading, message, detail string, success bool) *web.Response {
	body, err := renderTemplate(statusPageTmpl, statusPageData{
		CSS:     template.CSS(baseCSS), //nolint:gosec // G203: compile-time constant stylesheet
		Title:   title,
		Heading: heading,
		Message: message,
		Detail:  detail,
		Success: success,
	})
	if err != nil {
		return web.Fail(err)
	}
	return web.HTML(body).WithStatus(status)
}
