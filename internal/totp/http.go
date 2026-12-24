package totp

import (
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/ui"
)

const maxJSONBody = 4 << 10

// SessionIdentity identifies the authenticated caller of a TOTP endpoint.
type SessionIdentity struct {
	Scope            Scope
	UserID           string
	AccountLabel     string
	Issuer           string
	SessionDigest    string
	CSRF             string
	MFAAuthenticated bool
}

// HTTPHandler serves JSON API endpoints and a CSP-safe HTML management page
// for RFC 6238 TOTP enrollment, confirmation, verification, and removal.
type HTTPHandler struct {
	Store                  *Store
	BasePath               func(Scope) string
	Resolve                func(*http.Request) (SessionIdentity, error)
	VerifyCSRF             func(*http.Request, SessionIdentity) bool
	AllowAttempt           func(*http.Request, SessionIdentity) bool
	RequireStepUpForEnroll func(*http.Request, SessionIdentity) bool
	OnVerified             func(ctx context.Context, id SessionIdentity, step int64) error
	OnDisabled             func(ctx context.Context, id SessionIdentity) error
	ReturnURL              func(Scope) string
	IssuerPath             string
}

var totpPageTemplate = template.Must(template.Must(ui.NewTemplates("totp-manage")).Parse(`<!doctype html>
<html lang="{{.Language}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}}</title>
{{template "goauthy-head" .IssuerPath}}
<link rel="stylesheet" href="{{.IssuerPath}}/auth/v1/theme/global.css">
</head>
<body class="auth-page ely-theme">
<main class="auth-panel">
<h1>{{.Title}}</h1>
{{if .Notice}}<p role="status">{{.Notice}}</p>{{end}}
{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}

{{if .Enrollment}}
<section>
<h2>{{if eq .Language "ko"}}인증 앱 등록{{else}}Set up authenticator app{{end}}</h2>
<p>{{if eq .Language "ko"}}아래 시크릿 키를 인증 앱(Google Authenticator, 1Password 등)에 입력한 뒤 6자리 코드를 입력하세요.{{else}}Add the secret key below to your authenticator app, then enter the 6-digit code to activate.{{end}}</p>
<p><strong>{{if eq .Language "ko"}}시크릿 키{{else}}Secret key{{end}}:</strong> <code id="totp-secret">{{.Enrollment.SecretBase32}}</code></p>
<p><strong>otpauth URI:</strong> <code id="totp-uri">{{.Enrollment.URI}}</code></p>
<form method="post" action="{{.Base}}/confirm">
<input type="hidden" name="csrf_token" value="{{.CSRF}}">
<label for="totp-confirm-code">{{if eq .Language "ko"}}6자리 인증 코드{{else}}6-digit code{{end}}
<input data-slot="input" id="totp-confirm-code" name="code" type="text" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required>
</label>
<button data-slot="button" data-variant="primary" type="submit">{{if eq .Language "ko"}}확인 및 활성화{{else}}Confirm and enable{{end}}</button>
</form>
</section>
{{else if .Status.Enrolled}}
<section>
<p>{{if eq .Language "ko"}}인증 앱(TOTP)이 활성화되어 있습니다.{{else}}Authenticator app (TOTP) is enabled.{{end}}</p>
<form method="post" action="{{.Base}}/verify">
<input type="hidden" name="csrf_token" value="{{.CSRF}}">
<label for="totp-verify-code">{{if eq .Language "ko"}}6자리 코드 확인{{else}}Verify 6-digit code{{end}}
<input data-slot="input" id="totp-verify-code" name="code" type="text" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required>
</label>
<button data-slot="button" data-variant="primary" type="submit">{{if eq .Language "ko"}}코드 확인{{else}}Verify code{{end}}</button>
</form>
<form method="post" action="{{.Base}}/disable">
<input type="hidden" name="csrf_token" value="{{.CSRF}}">
<label for="totp-disable-code">{{if eq .Language "ko"}}해제 확인용 6자리 코드{{else}}6-digit code to disable{{end}}
<input data-slot="input" id="totp-disable-code" name="code" type="text" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required>
</label>
<button type="submit" data-slot="button" data-variant="secondary">{{if eq .Language "ko"}}TOTP 해제{{else}}Disable TOTP{{end}}</button>
</form>
</section>
{{else}}
<section>
<p>{{if eq .Language "ko"}}등록된 인증 앱(TOTP)이 없습니다.{{else}}No authenticator app (TOTP) is enrolled yet.{{end}}</p>
<form method="post" action="{{.Base}}/enroll">
<input type="hidden" name="csrf_token" value="{{.CSRF}}">
<button data-slot="button" data-variant="primary" type="submit">{{if eq .Language "ko"}}TOTP 등록 시작{{else}}Start TOTP setup{{end}}</button>
</form>
</section>
{{end}}

{{if .ReturnURL}}<p><a href="{{.ReturnURL}}">{{if eq .Language "ko"}}돌아가기{{else}}Back{{end}}</a></p>{{end}}
</main>
</body>
</html>`))

func setNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func wantsJSON(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "application/json") ||
		strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	setNoStoreHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeHTTPError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if wantsJSON(r) {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	setNoStoreHeaders(w)
	http.Error(w, msg, status)
}

func readCode(r *http.Request) (string, error) {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var body struct {
			Code string `json:"code"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, maxJSONBody))
		if err := dec.Decode(&body); err != nil {
			return "", ErrInvalidCode
		}
		return strings.TrimSpace(body.Code), nil
	}
	if err := r.ParseForm(); err != nil {
		return "", ErrInvalidCode
	}
	return strings.TrimSpace(r.PostFormValue("code")), nil
}

func (h *HTTPHandler) renderHTML(w http.ResponseWriter, r *http.Request, id SessionIdentity, status CredentialStatus, enrollment *Enrollment, notice, errMsg string, code int) {
	setNoStoreHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	lang := i18n.UILanguageFromRequest(r)
	title := "Authenticator app (TOTP)"
	if lang == "ko" {
		title = "인증 앱 (TOTP)"
	}
	base := ""
	if h.BasePath != nil {
		base = h.BasePath(id.Scope)
	}
	ret := ""
	if h.ReturnURL != nil {
		ret = h.ReturnURL(id.Scope)
	}
	w.WriteHeader(code)
	_ = totpPageTemplate.Execute(w, struct {
		Language, Title, IssuerPath, Base, ReturnURL, CSRF, Notice, Error string
		Status                                                            CredentialStatus
		Enrollment                                                        *Enrollment
	}{
		Language:   lang,
		Title:      title,
		IssuerPath: h.IssuerPath,
		Base:       base,
		ReturnURL:  ret,
		CSRF:       id.CSRF,
		Notice:     notice,
		Error:      errMsg,
		Status:     status,
		Enrollment: enrollment,
	})
}

func (h *HTTPHandler) auth(w http.ResponseWriter, r *http.Request, requireCSRF bool) (SessionIdentity, bool) {
	if h == nil || h.Store == nil || h.Resolve == nil {
		writeHTTPError(w, r, http.StatusServiceUnavailable, "totp unavailable")
		return SessionIdentity{}, false
	}
	id, err := h.Resolve(r)
	if err != nil {
		writeHTTPError(w, r, http.StatusUnauthorized, "unauthorized")
		return SessionIdentity{}, false
	}
	if requireCSRF && (h.VerifyCSRF == nil || !h.VerifyCSRF(r, id)) {
		writeHTTPError(w, r, http.StatusForbidden, "invalid csrf token")
		return SessionIdentity{}, false
	}
	return id, true
}

func (h *HTTPHandler) allowAttempt(w http.ResponseWriter, r *http.Request, id SessionIdentity) bool {
	if h.AllowAttempt != nil && !h.AllowAttempt(r, id) {
		writeHTTPError(w, r, http.StatusTooManyRequests, "too many attempts")
		return false
	}
	return true
}

// ServeStatus handles GET (status JSON or HTML page) and DELETE (disable).
func (h *HTTPHandler) ServeStatus(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		id, ok := h.auth(w, r, false)
		if !ok {
			return
		}
		st, err := h.Store.Status(r.Context(), id.Scope, id.UserID)
		if err != nil {
			writeHTTPError(w, r, http.StatusInternalServerError, "failed to load totp status")
			return
		}
		if wantsJSON(r) {
			resp := map[string]any{
				"enrolled": st.Enrolled,
				"pending":  st.Pending,
				"revision": st.Revision,
			}
			if !st.VerifiedAt.IsZero() {
				resp["verified_at"] = st.VerifiedAt.Format(time.RFC3339)
			}
			if !st.UpdatedAt.IsZero() {
				resp["updated_at"] = st.UpdatedAt.Format(time.RFC3339)
			}
			writeJSON(w, http.StatusOK, resp)
			return
		}
		h.renderHTML(w, r, id, st, nil, "", "", http.StatusOK)
	case http.MethodDelete:
		h.ServeDisable(w, r)
	default:
		w.Header().Set("Allow", "GET, DELETE")
		writeHTTPError(w, r, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// ServeEnroll handles POST .../enroll.
func (h *HTTPHandler) ServeEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeHTTPError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id, ok := h.auth(w, r, true)
	if !ok {
		return
	}
	if h.RequireStepUpForEnroll != nil && !h.RequireStepUpForEnroll(r, id) {
		writeHTTPError(w, r, http.StatusForbidden, "recent authentication required")
		return
	}
	enrollment, err := h.Store.StartEnrollment(r.Context(), id.Scope, id.UserID, id.Issuer, id.AccountLabel)
	if err != nil {
		code := http.StatusInternalServerError
		msg := "failed to start totp enrollment"
		if errors.Is(err, ErrAlreadyEnabled) {
			code, msg = http.StatusConflict, "totp already enabled"
		}
		if wantsJSON(r) {
			writeJSON(w, code, map[string]string{"error": msg})
			return
		}
		st, _ := h.Store.Status(r.Context(), id.Scope, id.UserID)
		h.renderHTML(w, r, id, st, nil, "", msg, code)
		return
	}
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{
			"secret":   enrollment.SecretBase32,
			"uri":      enrollment.URI,
			"revision": enrollment.Revision,
		})
		return
	}
	st, _ := h.Store.Status(r.Context(), id.Scope, id.UserID)
	h.renderHTML(w, r, id, st, &enrollment, "", "", http.StatusOK)
}

// ServeConfirm handles POST .../confirm.
func (h *HTTPHandler) ServeConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeHTTPError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id, ok := h.auth(w, r, true)
	if !ok {
		return
	}
	if !h.allowAttempt(w, r, id) {
		return
	}
	codeStr, err := readCode(r)
	if err != nil {
		writeHTTPError(w, r, http.StatusBadRequest, "invalid code")
		return
	}
	step, err := h.Store.ConfirmEnrollment(r.Context(), id.Scope, id.UserID, codeStr)
	if err != nil {
		status := http.StatusBadRequest
		msg := "invalid or replayed code"
		if errors.Is(err, ErrNotFound) {
			status, msg = http.StatusNotFound, "no pending enrollment"
		} else if errors.Is(err, ErrAlreadyEnabled) {
			status, msg = http.StatusConflict, "totp already enabled"
		} else if !errors.Is(err, ErrInvalidCodeOrReplay) {
			status, msg = http.StatusInternalServerError, "failed to confirm totp"
		}
		if wantsJSON(r) {
			writeJSON(w, status, map[string]string{"error": msg})
			return
		}
		st, _ := h.Store.Status(r.Context(), id.Scope, id.UserID)
		h.renderHTML(w, r, id, st, nil, "", msg, status)
		return
	}
	if h.OnVerified != nil {
		if cbErr := h.OnVerified(r.Context(), id, step); cbErr != nil {
			writeHTTPError(w, r, http.StatusInternalServerError, "failed to record mfa verification")
			return
		}
	}
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{"enrolled": true, "step": step})
		return
	}
	st, _ := h.Store.Status(r.Context(), id.Scope, id.UserID)
	notice := "Authenticator app enabled."
	if i18n.UILanguageFromRequest(r) == "ko" {
		notice = "인증 앱(TOTP)이 활성화되었습니다."
	}
	h.renderHTML(w, r, id, st, nil, notice, "", http.StatusOK)
}

// ServeVerify handles POST .../verify.
func (h *HTTPHandler) ServeVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeHTTPError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id, ok := h.auth(w, r, true)
	if !ok {
		return
	}
	if !h.allowAttempt(w, r, id) {
		return
	}
	codeStr, err := readCode(r)
	if err != nil {
		writeHTTPError(w, r, http.StatusBadRequest, "invalid code")
		return
	}
	step, err := h.Store.VerifyCode(r.Context(), id.Scope, id.UserID, codeStr)
	if err != nil {
		status := http.StatusUnauthorized
		msg := "invalid or replayed code"
		if errors.Is(err, ErrNotFound) {
			status, msg = http.StatusNotFound, "totp not enrolled"
		} else if !errors.Is(err, ErrInvalidCodeOrReplay) {
			status, msg = http.StatusInternalServerError, "failed to verify totp"
		}
		if wantsJSON(r) {
			writeJSON(w, status, map[string]string{"error": msg})
			return
		}
		st, _ := h.Store.Status(r.Context(), id.Scope, id.UserID)
		h.renderHTML(w, r, id, st, nil, "", msg, status)
		return
	}
	if h.OnVerified != nil {
		if cbErr := h.OnVerified(r.Context(), id, step); cbErr != nil {
			writeHTTPError(w, r, http.StatusInternalServerError, "failed to record mfa verification")
			return
		}
	}
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{"verified": true, "step": step})
		return
	}
	st, _ := h.Store.Status(r.Context(), id.Scope, id.UserID)
	notice := "Code verified."
	if i18n.UILanguageFromRequest(r) == "ko" {
		notice = "인증 코드가 확인되었습니다."
	}
	h.renderHTML(w, r, id, st, nil, notice, "", http.StatusOK)
}

// ServeDisable handles POST .../disable and DELETE .../.
func (h *HTTPHandler) ServeDisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "POST, DELETE")
		writeHTTPError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id, ok := h.auth(w, r, true)
	if !ok {
		return
	}
	if !h.allowAttempt(w, r, id) {
		return
	}
	st, err := h.Store.Status(r.Context(), id.Scope, id.UserID)
	if err != nil {
		writeHTTPError(w, r, http.StatusInternalServerError, "failed to load totp status")
		return
	}
	if st.Enrolled {
		codeStr, codeErr := readCode(r)
		if codeErr != nil || codeStr == "" {
			msg := "current totp code required to disable"
			if wantsJSON(r) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": msg})
				return
			}
			h.renderHTML(w, r, id, st, nil, "", msg, http.StatusForbidden)
			return
		}
		if _, verErr := h.Store.VerifyCode(r.Context(), id.Scope, id.UserID, codeStr); verErr != nil {
			status := http.StatusUnauthorized
			msg := "invalid or replayed code"
			if !errors.Is(verErr, ErrInvalidCodeOrReplay) {
				status, msg = http.StatusInternalServerError, "failed to verify totp"
			}
			if wantsJSON(r) {
				writeJSON(w, status, map[string]string{"error": msg})
				return
			}
			h.renderHTML(w, r, id, st, nil, "", msg, status)
			return
		}
	}
	removed, err := h.Store.Disable(r.Context(), id.Scope, id.UserID)
	if err != nil {
		writeHTTPError(w, r, http.StatusInternalServerError, "failed to disable totp")
		return
	}
	if (removed || id.Scope.isAdmin()) && h.OnDisabled != nil {
		if cbErr := h.OnDisabled(r.Context(), id); cbErr != nil {
			writeHTTPError(w, r, http.StatusInternalServerError, "failed to revoke sessions after totp disable")
			return
		}
	}
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{"enrolled": false, "removed": removed})
		return
	}
	st, _ = h.Store.Status(r.Context(), id.Scope, id.UserID)
	notice := "Authenticator app disabled."
	if i18n.UILanguageFromRequest(r) == "ko" {
		notice = "인증 앱(TOTP)이 해제되었습니다."
	}
	h.renderHTML(w, r, id, st, nil, notice, "", http.StatusOK)
}
