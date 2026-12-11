package weblogin

import (
	"bytes"
	"html/template"
)

const baseCSS = `
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  display: grid;
  place-items: center;
  padding: 1.5rem;
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: #f4f6f9;
  color: #111827;
}
.card {
  width: 100%;
  max-width: 26rem;
  background: #ffffff;
  border: 1px solid #e5e7eb;
  border-radius: 12px;
  padding: 2rem;
  box-shadow: 0 8px 24px rgba(15, 23, 42, 0.08);
}
h1 { margin: 0 0 0.5rem; font-size: 1.35rem; line-height: 1.3; }
p { margin: 0 0 1rem; color: #4b5563; line-height: 1.5; font-size: 0.95rem; }
label { display: block; font-weight: 600; font-size: 0.875rem; margin: 0.85rem 0 0.35rem; }
input[type="text"], input[type="password"] {
  width: 100%;
  padding: 0.65rem 0.75rem;
  border: 1px solid #d1d5db;
  border-radius: 8px;
  font-size: 1rem;
  background: transparent;
  color: inherit;
}
.code-input { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; letter-spacing: 0.12em; text-transform: uppercase; text-align: center; font-size: 1.15rem; }
.code-badge {
  margin: 1rem 0;
  padding: 0.85rem 1rem;
  border-radius: 8px;
  background: #f3f4f6;
  border: 1px solid #d1d5db;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 1.5rem;
  font-weight: 700;
  letter-spacing: 0.14em;
  text-align: center;
}
.meta { margin: 1rem 0; padding: 0.75rem 1rem; border-radius: 8px; background: #f9fafb; border: 1px solid #e5e7eb; font-size: 0.9rem; }
.meta div { display: flex; justify-content: space-between; gap: 0.75rem; padding: 0.25rem 0; }
.meta dt { color: #6b7280; margin: 0; }
.meta dd { margin: 0; font-weight: 600; text-align: right; word-break: break-word; }
.alert { padding: 0.75rem 0.9rem; border-radius: 8px; margin-bottom: 1rem; font-size: 0.9rem; line-height: 1.45; }
.alert-error { background: #fef2f2; color: #991b1b; border: 1px solid #fecaca; }
.alert-success { background: #ecfdf5; color: #065f46; border: 1px solid #a7f3d0; }
.actions { display: flex; gap: 0.75rem; margin-top: 1.25rem; }
button {
  flex: 1;
  padding: 0.7rem 1rem;
  border-radius: 8px;
  border: 1px solid transparent;
  font-size: 0.95rem;
  font-weight: 600;
  cursor: pointer;
}
.btn-primary { background: #1d4ed8; color: #ffffff; }
.btn-danger { background: #ffffff; color: #b91c1c; border-color: #fca5a5; }
.btn-link {
  display: inline;
  flex: none;
  padding: 0;
  border: 0;
  background: transparent;
  color: #1d4ed8;
  font-size: 0.875rem;
  font-weight: 600;
  text-decoration: underline;
}
.footer { margin-top: 1.25rem; padding-top: 1rem; border-top: 1px solid #e5e7eb; display: flex; justify-content: space-between; align-items: center; gap: 0.75rem; font-size: 0.875rem; color: #4b5563; }
@media (prefers-color-scheme: dark) {
  body { background: #0f172a; color: #f8fafc; }
  .card { background: #1e293b; border-color: #334155; box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35); }
  p, .footer { color: #cbd5e1; }
  input[type="text"], input[type="password"] { border-color: #475569; }
  .code-badge, .meta { background: #0f172a; border-color: #334155; }
  .meta dt { color: #94a3b8; }
  .alert-error { background: #450a0a; color: #fecaca; border-color: #7f1d1d; }
  .alert-success { background: #022c22; color: #a7f3d0; border-color: #065f46; }
  .btn-primary { background: #2563eb; }
  .btn-danger { background: transparent; color: #fca5a5; border-color: #7f1d1d; }
  .btn-link { color: #93c5fd; }
  .footer { border-top-color: #334155; }
}
`

const loginPageTmplSrc = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sign in — SnowyS3</title>
  <style>{{.CSS}}</style>
</head>
<body>
  <main class="card">
    <h1>Sign in to SnowyS3</h1>
    <p>Authenticate with your SnowyS3 account to continue.</p>
    {{if .Error}}<div class="alert alert-error" role="alert">{{.Error}}</div>{{end}}
    <form method="POST" action="/snowy/login">
      <input type="hidden" name="_token" value="{{.CSRFToken}}">
      <input type="hidden" name="next" value="{{.Next}}">
      <label for="username">Username</label>
      <input id="username" name="username" type="text" value="{{.Username}}" autocomplete="username" required autofocus>
      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required>
      <div class="actions">
        <button type="submit" class="btn-primary">Sign in</button>
      </div>
    </form>
  </main>
</body>
</html>`

const deviceCodePageTmplSrc = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authorize CLI — SnowyS3</title>
  <style>{{.CSS}}</style>
</head>
<body>
  <main class="card">
    <h1>Authorize CLI Login</h1>
    <p>Enter the 8-character code displayed in your terminal.</p>
    {{if .Error}}<div class="alert alert-error" role="alert">{{.Error}}</div>{{end}}
    <form method="GET" action="/snowy/login/device">
      <label for="code">Device code</label>
      <input id="code" name="code" type="text" class="code-input" value="{{.Code}}" placeholder="XXXX-XXXX" autocomplete="off" spellcheck="false" required autofocus>
      <div class="actions">
        <button type="submit" class="btn-primary">Continue</button>
      </div>
    </form>
    <div class="footer">
      <span>Signed in as <strong>{{.Username}}</strong> ({{.Role}})</span>
      <form method="POST" action="/snowy/logout">
        <input type="hidden" name="_token" value="{{.CSRFToken}}">
        <input type="hidden" name="next" value="{{.SwitchNext}}">
        <button type="submit" class="btn-link">Switch account</button>
      </form>
    </div>
  </main>
</body>
</html>`

const deviceConfirmPageTmplSrc = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Confirm CLI Login — SnowyS3</title>
  <style>{{.CSS}}</style>
</head>
<body>
  <main class="card">
    <h1>Authorize SnowyS3 CLI?</h1>
    <p>Confirm that the code below matches the code shown in your terminal before approving.</p>
    <div class="code-badge">{{.UserCode}}</div>
    <dl class="meta">
      <div><dt>Account</dt><dd>{{.Username}} ({{.Role}})</dd></div>
      {{if .ClientLabel}}<div><dt>Client</dt><dd>{{.ClientLabel}}</dd></div>{{end}}
      <div><dt>Token name</dt><dd>{{if .TokenName}}{{.TokenName}}{{else}}Auto-generated{{end}}</dd></div>
      <div><dt>Token expires</dt><dd>{{if .TokenExpires}}{{.TokenExpires}}{{else}}No expiration{{end}}</dd></div>
    </dl>
    <form method="POST" action="/snowy/login/device">
      <input type="hidden" name="_token" value="{{.CSRFToken}}">
      <input type="hidden" name="code" value="{{.UserCode}}">
      <div class="actions">
        <button type="submit" name="decision" value="approve" class="btn-primary">Approve</button>
        <button type="submit" name="decision" value="deny" class="btn-danger">Deny</button>
      </div>
    </form>
    <div class="footer">
      <span>Not {{.Username}}?</span>
      <form method="POST" action="/snowy/logout">
        <input type="hidden" name="_token" value="{{.CSRFToken}}">
        <input type="hidden" name="next" value="{{.SwitchNext}}">
        <button type="submit" class="btn-link">Switch account</button>
      </form>
    </div>
  </main>
</body>
</html>`

const statusPageTmplSrc = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Title}} — SnowyS3</title>
  <style>{{.CSS}}</style>
</head>
<body>
  <main class="card">
    <h1>{{.Heading}}</h1>
    <div class="alert {{if .Success}}alert-success{{else}}alert-error{{end}}" role="status">{{.Message}}</div>
    {{if .Detail}}<p>{{.Detail}}</p>{{end}}
  </main>
</body>
</html>`

var (
	loginPageTmpl         = template.Must(template.New("login").Parse(loginPageTmplSrc))
	deviceCodePageTmpl    = template.Must(template.New("device_code").Parse(deviceCodePageTmplSrc))
	deviceConfirmPageTmpl = template.Must(template.New("device_confirm").Parse(deviceConfirmPageTmplSrc))
	statusPageTmpl        = template.Must(template.New("status").Parse(statusPageTmplSrc))
)

type loginPageData struct {
	CSS       template.CSS
	CSRFToken string
	Next      string
	Username  string
	Error     string
}

type deviceCodePageData struct {
	CSS        template.CSS
	CSRFToken  string
	Code       string
	Username   string
	Role       string
	SwitchNext string
	Error      string
}

type deviceConfirmPageData struct {
	CSS          template.CSS
	CSRFToken    string
	UserCode     string
	Username     string
	Role         string
	ClientLabel  string
	TokenName    string
	TokenExpires string
	SwitchNext   string
}

type statusPageData struct {
	CSS     template.CSS
	Title   string
	Heading string
	Message string
	Detail  string
	Success bool
}

func renderTemplate(tmpl *template.Template, data any) (string, error) {
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}
