// Package device provides the HTTP boundary for RFC 8628 device authorization.
package device

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/ui"
)

const (
	deviceAuthorizationPath = "/oidc/device"
	verificationPath        = "/oidc/device/verify"
	deviceFormLimit         = 8 << 10
	csrfCookieName          = "__Host-goauthy_device_csrf"
	localCSRFCookieName     = "goauthy_device_csrf"
	resultCookieName        = "__Host-goauthy_device_result"
	localResultCookieName   = "goauthy_device_result"
	resultCookieMaxAge      = 60
)

const (
	defaultRateWindow        = time.Minute
	defaultCreationLimit     = 20
	defaultVerificationLimit = 20
)

var verificationPage = template.Must(template.Must(ui.NewTemplates("device-verification")).Parse(`<!doctype html><html lang="{{.Language}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{{if eq .Language "ko"}}기기 확인{{else}}Device verification{{end}}</title>{{template "goauthy-head" .BasePath}}<link rel="stylesheet" href="{{.CSS}}">{{if .Brand.ThemeURL}}<link rel="stylesheet" href="{{.BasePath}}{{.Brand.ThemeURL}}">{{end}}{{if or .Complete .Review}}<script defer src="{{.BasePath}}/auth/v1/ui/device-verify.js"></script>{{end}}</head><body class="auth-page"><header><a class="auth-brand" href="{{.Account}}">{{template "goauthy-brand" (dict "Base" .BasePath "LogoURL" .Brand.LogoURL "LogoDarkURL" .Brand.LogoDarkURL "Name" .Brand.Name)}}</a></header><main class="auth-panel"><p class="auth-eyebrow">{{if eq .Language "ko"}}기기 접근{{else}}Device access{{end}}</p><h1>{{if eq .Language "ko"}}기기 확인{{else}}Device verification{{end}}</h1>
{{if .Message}}<p class="auth-error" role="alert">{{.Message}}</p>{{end}}
{{if .Complete}}<div id="device-complete-panel" class="auth-complete"{{if .AutoClose}} data-auto-close="3" data-auto-close-template="{{if eq .Language "ko"}}{seconds}초 후 이 창이 자동으로 닫힙니다.{{else}}This window will attempt to close in {seconds}s.{{end}}"{{end}} data-close-blocked-message="{{if .Approved}}{{if eq .Language "ko"}}기기와 연결이 완료되었습니다. 이 창을 닫고 앱으로 돌아가세요.{{else}}Your device is now connected. You can close this window and return to your app.{{end}}{{else if .AutoClose}}{{if eq .Language "ko"}}기기 요청이 거부되었습니다. 이 창을 닫고 앱으로 돌아가세요.{{else}}The device request was denied. You can close this window and return to your app.{{end}}{{else}}{{if eq .Language "ko"}}이 창을 닫거나 기기에서 새 요청을 시작하세요.{{else}}You can close this window or start a new request on your device.{{end}}{{end}}"><p id="device-status" class="auth-sample-status{{if .Approved}} auth-sample-approved{{end}}" role="status">{{.StatusMessage}}</p><p id="device-close-hint" class="auth-return">{{if .Approved}}{{if eq .Language "ko"}}기기와 연결이 완료되었습니다. 이 창을 닫고 앱으로 돌아가세요.{{else}}Your device is now connected. You can close this window and return to your app.{{end}}{{else if .AutoClose}}{{if eq .Language "ko"}}기기 요청이 거부되었습니다. 이 창을 닫고 앱으로 돌아가세요.{{else}}The device request was denied. You can close this window and return to your app.{{end}}{{else}}{{if eq .Language "ko"}}이 창을 닫거나 기기에서 새 요청을 시작하세요.{{else}}You can close this window or start a new request on your device.{{end}}{{end}}</p><div class="auth-actions">{{$closeLabel := "Close window"}}{{if eq .Language "ko"}}{{$closeLabel = "창 닫기"}}{{end}}{{template "button" (dict "ID" "device-close-btn" "Type" "button" "Label" $closeLabel "Variant" "secondary")}}{{$accountLabel := "Return to account"}}{{if eq .Language "ko"}}{{$accountLabel = "계정으로 돌아가기"}}{{end}}{{template "button" (dict "ID" "device-account-link" "Href" .Account "Label" $accountLabel "Variant" "default")}}</div></div>
{{else if .Review}}<p>{{if eq .Language "ko"}}직접 시작했고 코드가 기기의 코드와 일치할 때만 승인하세요. 로그인만으로는 접근 권한이 부여되지 않습니다.{{else}}Only approve if you started this request and the code matches your device. Signing in has not granted access.{{end}}</p><dl class="connection-key-settings"><dt>{{if eq .Language "ko"}}요청 앱(클라이언트 ID){{else}}Requesting app (client ID){{end}}</dt><dd id="device-client">{{.Review.ClientID}}</dd>{{if .Review.Resource}}<dt>{{if eq .Language "ko"}}접근 권한을 받는 리소스{{else}}Resource receiving access{{end}}</dt><dd>{{.Review.Resource}}</dd>{{end}}</dl><h2>{{if eq .Language "ko"}}요청된 권한{{else}}Requested permissions{{end}}</h2><ul id="device-scopes">{{range .Review.Scopes}}<li>{{.}}</li>{{else}}<li>{{if eq .Language "ko"}}이름이 지정된 권한이 없습니다{{else}}No named permissions requested{{end}}</li>{{end}}</ul><p id="device-expiry-countdown" class="auth-return"></p><p id="device-expiry-status" class="auth-error" role="alert" hidden></p>
<form id="device-verify-form" method="post" action="verify"{{if .ExpiresInMS}} data-expires-in-ms="{{.ExpiresInMS}}" data-expiry-template="{{if eq .Language "ko"}}남은 유효 시간: {time}{{else}}Code expires in {time}{{end}}" data-expired-message="{{if eq .Language "ko"}}코드가 만료되었습니다. 기기에서 새 요청을 시작하세요.{{else}}This code has expired. Start a new request on your device.{{end}}"{{end}}><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><label>{{if eq .Language "ko"}}코드{{else}}Code{{end}} {{template "input" (dict "Name" "user_code" "Value" .UserCode "Readonly" true "Required" true)}}</label>{{ $buttonLabel := "" }}{{if eq .Language "ko"}}{{$buttonLabel = "기기 승인"}}{{else}}{{$buttonLabel = "Approve device"}}{{end}}{{template "button" (dict "Label" $buttonLabel "Type" "submit" "Name" "action" "Value" "approve")}}{{ $buttonLabel := "" }}{{if eq .Language "ko"}}{{$buttonLabel = "요청 거부"}}{{else}}{{$buttonLabel = "Deny request"}}{{end}}{{template "button" (dict "Label" $buttonLabel "Variant" "secondary" "Type" "submit" "Name" "action" "Value" "deny")}}</form><p class="auth-return"><a href="verify">{{if eq .Language "ko"}}다른 코드 입력{{else}}Enter a different code{{end}}</a> · <a href="{{.Account}}">{{if eq .Language "ko"}}계정으로 나가기{{else}}Exit to account{{end}}</a></p>
{{else}}<p>{{if eq .Language "ko"}}기기에 표시된 코드를 입력하여 요청된 접근 권한을 검토하세요.{{else}}Enter the code shown on your device to review its requested access.{{end}}</p><form method="get" action="verify"><label>{{if eq .Language "ko"}}기기 코드{{else}}Device code{{end}} {{template "input" (dict "Name" "user_code" "Autocomplete" "one-time-code" "MaxLength" "64" "Required" true)}}</label>{{ $buttonLabel := "" }}{{if eq .Language "ko"}}{{$buttonLabel = "요청 검토"}}{{else}}{{$buttonLabel = "Review request"}}{{end}}{{template "button" (dict "Label" $buttonLabel "Type" "submit")}}</form><p class="auth-return"><a href="{{.Account}}">{{if eq .Language "ko"}}계정으로 나가기{{else}}Exit to account{{end}}</a></p>{{end}}</main></body></html>`))

type verificationPageData struct {
	UserCode, CSRFToken, CSS, Message string
	StatusMessage                     string
	BasePath                          string
	Language, Account                 string
	Brand                             branding.Brand
	Review                            *Review
	ExpiresInMS                       int64
	Complete                          bool
	Approved                          bool
	AutoClose                         bool
}

// ClientAuthorizer authenticates the parsed request and checks device grant/scope
// policy. OAuth client representations and secret verification stay in the OAuth layer.
type ClientAuthorizer func(*http.Request, string, []string) error

var ErrClientAuthentication = errors.New("device client authentication failed")

// AuthenticatedSubject identifies the browser session that authenticated a
// device decision. SessionGuard evaluates that same session in the persistence
// mutation so a concurrent revocation cannot race the decision.
type AuthenticatedSubject struct {
	Session      browser.Session
	SessionGuard func() (string, []any)
	// TableID and TableSessionID identify a table-local session. They are set
	// together by the table login boundary; global browser sessions leave them
	// empty and retain the existing Session fields.
	TableID, TableSessionID, TableSubject string
	MFAVerified                           bool
}

// Subject resolves the current browser-authenticated session. A nil callback,
// missing session, or missing persistence guard fails closed.
type Subject func(*http.Request) (AuthenticatedSubject, bool)

type authenticatedSubjectContextKey struct{}

// WithAuthenticatedSubject supplies a table-scoped authenticated session to a
// table-owned verification route. The route must validate its own cookie and
// continuation before calling this function.
func WithAuthenticatedSubject(r *http.Request, subject AuthenticatedSubject) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), authenticatedSubjectContextKey{}, subject))
}

func (h *Handler) authenticatedSubject(r *http.Request) (AuthenticatedSubject, bool) {
	if subject, ok := r.Context().Value(authenticatedSubjectContextKey{}).(AuthenticatedSubject); ok {
		return subject, validApprover(subject)
	}
	if h.subject == nil {
		return AuthenticatedSubject{}, false
	}
	subject, ok := h.subject(r)
	return subject, ok && validApprover(subject)
}

// Limits controls the distributed, fixed-window abuse boundaries. A zero
// value uses conservative defaults; disabling these limits is not supported.
type Limits struct {
	Window            time.Duration
	CreationLimit     int
	VerificationLimit int
}

// Handler serves the device authorization and verification endpoints.
type Handler struct {
	store          *Store
	issuer         *url.URL
	authorize      ClientAuthorizer
	subject        Subject
	reauthenticate func(http.ResponseWriter, *http.Request, string)
	limits         Limits
	now            func() time.Time
	brand          func(context.Context) (branding.Brand, error)
	clientBrand    func(context.Context, string) (branding.Brand, error)
}

// SetBrandResolver configures common branding for the device verification page.
func (h *Handler) SetBrandResolver(resolve func(context.Context) (branding.Brand, error)) {
	h.brand = resolve
}

// SetClientBrandResolver configures per-client branding after a valid code review.
func (h *Handler) SetClientBrandResolver(resolve func(context.Context, string) (branding.Brand, error)) {
	h.clientBrand = resolve
}

func (h *Handler) resolveClientBrand(ctx context.Context, clientID string) branding.Brand {
	if h.clientBrand != nil && clientID != "" {
		if resolved, err := h.clientBrand(ctx, clientID); err == nil {
			if strings.TrimSpace(resolved.Name) == "" {
				resolved.Name = "GoAuthy"
			}
			return resolved
		}
	}
	return branding.ResolveOptional(ctx, h.brand)
}

// SetReauthentication configures the same-subject MFA login continuation.
func (h *Handler) SetReauthentication(fn func(http.ResponseWriter, *http.Request, string)) {
	h.reauthenticate = fn
}

// NewHandler constructs the narrowly scoped device HTTP boundary. subject may
// be nil until browser-session wiring exists; in that state approval is denied.
func NewHandler(store *Store, issuer string, authorize ClientAuthorizer, subject Subject) (*Handler, error) {
	return NewHandlerWithLimits(store, issuer, authorize, subject, Limits{})
}

// NewHandlerWithLimits is provided for runtime policy wiring and deterministic
// tests. All limits must be positive after defaults are applied.
func NewHandlerWithLimits(store *Store, issuer string, authorize ClientAuthorizer, subject Subject, limits Limits) (*Handler, error) {
	if store == nil || authorize == nil {
		return nil, errors.New("device handler requires store and client authorizer")
	}
	u, err := parseIssuer(issuer)
	if err != nil {
		return nil, err
	}
	limits, err = normalizedLimits(limits)
	if err != nil {
		return nil, err
	}
	return &Handler{store: store, issuer: u, authorize: authorize, subject: subject, limits: limits, now: time.Now}, nil
}

// ServeHTTP retains route boundaries even if a parent mux mounts a subtree.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	switch {
	case r.Method == http.MethodPost && r.URL.Path == deviceAuthorizationPath:
		h.authorizeDevice(w, r)
	case r.Method == http.MethodGet && r.URL.Path == verificationPath:
		h.verifyPage(w, r)
	case r.Method == http.MethodPost && r.URL.Path == verificationPath:
		h.verifyDevice(w, r)
	default:
		writeJSONError(w, http.StatusNotFound, "not_found")
	}
}

func (h *Handler) authorizeDevice(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	r = WithClientBinding(r)
	clientID, scopes, err := parseDeviceForm(w, r)
	if err != nil {
		if errors.Is(err, ErrInvalidTarget) {
			writeJSONError(w, http.StatusBadRequest, "invalid_target")
		} else {
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
		}
		return
	}
	// Bound failed authentication attempts before the OAuth layer hashes secrets.
	if !h.allow(w, r, "create/"+clientID, h.limits.CreationLimit) {
		return
	}
	if err := h.authorize(r, clientID, scopes); err != nil {
		if errors.Is(err, ErrClientAuthentication) {
			w.Header().Set("WWW-Authenticate", `Basic realm="goauthy"`)
			writeJSONError(w, http.StatusUnauthorized, "invalid_client")
			return
		}
		if errors.Is(err, ErrInvalidTarget) {
			writeJSONError(w, http.StatusBadRequest, "invalid_target")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "invalid_client")
		return
	}
	binding := ClientBindingFromRequest(r)
	if values, present := r.PostForm["resource"]; present && values[0] != binding.Resource {
		writeJSONError(w, http.StatusBadRequest, "invalid_target")
		return
	}
	grant, err := h.store.CreateWithBinding(r.Context(), clientID, scopes, binding, h.now().UTC())
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	expiresIn := int64(grant.ExpiresAt.Sub(h.now().UTC()).Seconds())
	if expiresIn < 1 || grant.DeviceCode == "" || grant.UserCode == "" || grant.Interval < time.Second {
		writeJSONError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	verificationURI := h.endpoint(verificationPath)
	if binding.UserTableID != "" && binding.UserTableID != "_admin" {
		verificationURI = h.endpoint("/auth/user-tables/" + url.PathEscape(binding.UserTableID) + "/device/verify")
	}
	complete, err := url.Parse(verificationURI)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	query := complete.Query()
	query.Set("user_code", grant.UserCode)
	complete.RawQuery = query.Encode()
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code":               grant.DeviceCode,
		"user_code":                 grant.UserCode,
		"verification_uri":          verificationURI,
		"verification_uri_complete": complete.String(),
		"expires_in":                expiresIn,
		"interval":                  int64(grant.Interval / time.Second),
	})
}

func (h *Handler) verifyPage(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || !validVerificationQuery(query) {
		writeHTMLStatus(w, http.StatusBadRequest, "Invalid verification request")
		return
	}
	approver, ok := h.authenticatedSubject(r)
	if !ok {
		h.redirectToDeviceLogin(w, r)
		return
	}
	subject := approver.subject()
	mfa := approver.mfaVerified()
	data := verificationPageData{BasePath: strings.TrimRight(h.issuer.Path, "/"), CSS: h.endpoint("/auth/v1/theme/global.css"), Language: i18n.UILanguageFromRequest(r), Account: h.approverAccountEndpoint(approver), Brand: branding.ResolveOptional(r.Context(), h.brand)}
	render := func(status int) {
		formAction := "'self'"
		if data.Complete {
			formAction = "'none'"
		}
		scriptSrc := ""
		if data.Complete || data.Review != nil {
			scriptSrc = " script-src 'self';"
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self';"+scriptSrc+" font-src 'self'; img-src 'self'; base-uri 'none'; form-action "+formAction+"; frame-ancestors 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Language", data.Language)
		w.Header().Add("Vary", "Accept-Language")
		w.Header().Add("Vary", "Cookie")
		w.WriteHeader(status)
		_ = verificationPage.Execute(w, data)
	}
	if query.Get("done") == "1" {
		data.Complete = true
		cookies := r.CookiesNamed(h.approverResultCookieName(approver))
		if len(cookies) == 1 {
			if outcome, ok := parseDeviceResultCookie(cookies[0].Value, approver, h.now().UTC()); ok {
				data.Approved = outcome == "approved"
				data.AutoClose = true
				if data.Language == "ko" {
					if data.Approved {
						data.StatusMessage = "기기가 승인되었습니다."
					} else {
						data.StatusMessage = "기기 요청을 거부했습니다."
					}
				} else {
					if data.Approved {
						data.StatusMessage = "Device approved"
					} else {
						data.StatusMessage = "Device denied"
					}
				}
				render(http.StatusOK)
				return
			}
		}
		if len(cookies) > 0 {
			http.SetCookie(w, &http.Cookie{Name: h.approverResultCookieName(approver), Value: "", Path: h.approverCSRFCookiePath(approver), HttpOnly: true, Secure: h.issuer.Scheme == "https", SameSite: http.SameSiteLaxMode, MaxAge: -1})
		}
		data.StatusMessage = "This request has already been completed or has expired."
		if data.Language == "ko" {
			data.StatusMessage = "이미 처리되었거나 만료된 요청입니다."
		}
		render(http.StatusOK)
		return
	}
	code := query.Get("user_code")
	if code == "" {
		render(http.StatusOK)
		return
	}
	if !h.allow(w, r, "review/"+subject, h.limits.VerificationLimit) {
		return
	}
	review, err := h.store.Review(r.Context(), code, h.now().UTC())
	if err != nil {
		if !errors.Is(err, ErrInvalid) {
			writeHTMLStatus(w, http.StatusServiceUnavailable, http.StatusText(http.StatusServiceUnavailable))
			return
		}
		data.Message = "This code is unavailable. Check the code or start a new request on your device."
		if data.Language == "ko" {
			data.Message = "사용할 수 없는 코드입니다. 코드를 확인하거나 기기에서 새 요청을 시작하세요."
		}
		render(http.StatusBadRequest)
		return
	}
	if review.ForceMFA && !mfa && h.reauthenticate != nil {
		h.reauthenticate(w, r, code)
		return
	}
	token, err := csrfToken()
	if err != nil {
		writeHTMLStatus(w, http.StatusServiceUnavailable, http.StatusText(http.StatusServiceUnavailable))
		return
	}
	now := h.now().UTC()
	remaining := review.ExpiresAt.Sub(now)
	if remaining < time.Second {
		remaining = time.Second
	}
	csrfMaxAge := int(remaining / time.Second)
	if maxAge := int(DefaultExpiry / time.Second); csrfMaxAge > maxAge {
		csrfMaxAge = maxAge
	}
	http.SetCookie(w, &http.Cookie{Name: h.approverCSRFCookieName(approver, code), Value: token, Path: h.approverCSRFCookiePath(approver), HttpOnly: true, Secure: h.issuer.Scheme == "https", SameSite: http.SameSiteLaxMode, MaxAge: csrfMaxAge})
	data.Brand = h.resolveClientBrand(r.Context(), review.ClientID)
	data.UserCode, data.CSRFToken, data.Review, data.ExpiresInMS = FormatUserCode(code), reviewedDeviceCSRF(token, code), &review, remaining.Milliseconds()
	render(http.StatusOK)
}

// Bind the form to the immutable grant that was displayed, not an editable code.
// The random HttpOnly cookie remains secret; knowing this MAC cannot sign another code.
func reviewedDeviceCSRF(cookie, code string) string {
	mac := hmac.New(sha256.New, []byte(cookie))
	mac.Write([]byte("goauthy/device-review/v1\x00" + NormalizeUserCode(code)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (h *Handler) redirectToDeviceLogin(w http.ResponseWriter, r *http.Request) {
	u := h.endpoint("/oidc/device/login")
	login, err := url.Parse(u)
	if err != nil {
		writeHTMLStatus(w, http.StatusServiceUnavailable, http.StatusText(http.StatusServiceUnavailable))
		return
	}
	query := login.Query()
	query.Set("user_code", r.URL.Query().Get("user_code"))
	login.RawQuery = query.Encode()
	http.Redirect(w, r, login.String(), http.StatusSeeOther)
}

func (h *Handler) verifyDevice(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || crossSite(r.Header.Values("Sec-Fetch-Site")) || !sameOrigin(r, h.issuer) {
		writeHTMLStatus(w, http.StatusForbidden, "Invalid verification request")
		return
	}
	userCode, token, action, err := parseVerificationForm(w, r)
	if err != nil {
		writeHTMLStatus(w, http.StatusBadRequest, "Invalid verification request")
		return
	}
	approver, ok := h.authenticatedSubject(r)
	if !ok {
		writeHTMLStatus(w, http.StatusForbidden, "Authentication required")
		return
	}
	cookies := r.CookiesNamed(h.approverCSRFCookieName(approver, userCode))
	if len(cookies) != 1 || !validCSRFToken(cookies[0].Value) || subtle.ConstantTimeCompare([]byte(reviewedDeviceCSRF(cookies[0].Value, userCode)), []byte(token)) != 1 {
		writeHTMLStatus(w, http.StatusForbidden, "Invalid verification request")
		return
	}
	subject := approver.subject()
	mfa := approver.mfaVerified()
	if !h.allow(w, r, "verify/"+subject, h.limits.VerificationLimit) {
		return
	}
	var decisionErr error
	outcome := "approved"
	if action == "deny" {
		decisionErr = h.store.DenyWithSessionGuard(r.Context(), userCode, approver.sessionID(), approver.SessionGuard, h.now().UTC())
		outcome = "denied"
	} else if approver.TableID != "" {
		decisionErr = h.store.ApproveUserTableWithMFAAndSessionGuard(r.Context(), userCode, subject, approver.TableID, approver.sessionID(), mfa, approver.SessionGuard, h.now().UTC())
	} else {
		decisionErr = h.store.ApproveWithMFAAndSessionGuard(r.Context(), userCode, subject, approver.sessionID(), mfa, approver.SessionGuard, h.now().UTC())
	}
	if decisionErr != nil {
		if action == "approve" && !mfa && h.reauthenticate != nil && errors.Is(decisionErr, ErrInvalid) {
			if review, err := h.store.Review(r.Context(), userCode, h.now().UTC()); err == nil && review.ForceMFA {
				h.reauthenticate(w, r, userCode)
				return
			}
		}
		writeHTMLStatus(w, http.StatusBadRequest, "Invalid verification request")
		return
	}
	// One-use cookie reduces accidental repeated approval from a browser back button.
	http.SetCookie(w, &http.Cookie{Name: h.approverCSRFCookieName(approver, userCode), Value: "", Path: h.approverCSRFCookiePath(approver), HttpOnly: true, Secure: h.issuer.Scheme == "https", SameSite: http.SameSiteLaxMode, MaxAge: -1})
	exp := h.now().UTC().Add(time.Duration(resultCookieMaxAge) * time.Second).Unix()
	http.SetCookie(w, &http.Cookie{Name: h.approverResultCookieName(approver), Value: signDeviceResultCookie(outcome, exp, approver), Path: h.approverCSRFCookiePath(approver), HttpOnly: true, Secure: h.issuer.Scheme == "https", SameSite: http.SameSiteLaxMode, MaxAge: resultCookieMaxAge})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, h.approverVerifyPath(approver)+"?done=1", http.StatusSeeOther)
}

func (h *Handler) approverVerifyPath(approver AuthenticatedSubject) string {
	if approver.TableID != "" {
		return strings.TrimRight(h.issuer.Path, "/") + "/auth/user-tables/" + url.PathEscape(approver.TableID) + "/device/verify"
	}
	return strings.TrimRight(h.issuer.Path, "/") + verificationPath
}

func (h *Handler) approverResultCookieName(approver AuthenticatedSubject) string {
	if approver.TableID != "" {
		return "goauthy_table_device_result_" + approver.TableID
	}
	return h.resultCookieName()
}

func (h *Handler) resultCookieName() string {
	if h.issuer.Scheme == "https" {
		return resultCookieName
	}
	return localResultCookieName
}

func deviceResultCookieMAC(outcome string, rawExp string, approver AuthenticatedSubject) string {
	mac := hmac.New(sha256.New, []byte(approver.sessionID()))
	mac.Write([]byte("goauthy/device-result/v1\x00" + approver.TableID + "\x00" + outcome + "\x00" + rawExp))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func signDeviceResultCookie(outcome string, exp int64, approver AuthenticatedSubject) string {
	rawExp := strconv.FormatInt(exp, 10)
	return outcome + ":" + rawExp + ":" + deviceResultCookieMAC(outcome, rawExp, approver)
}

func parseDeviceResultCookie(value string, approver AuthenticatedSubject, now time.Time) (string, bool) {
	parts := strings.Split(value, ":")
	if len(parts) != 3 {
		return "", false
	}
	outcome, rawExp, gotMAC := parts[0], parts[1], parts[2]
	if outcome != "approved" && outcome != "denied" {
		return "", false
	}
	exp, err := strconv.ParseInt(rawExp, 10, 64)
	if err != nil {
		return "", false
	}
	nowSec := now.UTC().Unix()
	if exp <= nowSec || exp > nowSec+resultCookieMaxAge+5 {
		return "", false
	}
	wantMAC := deviceResultCookieMAC(outcome, rawExp, approver)
	if subtle.ConstantTimeCompare([]byte(gotMAC), []byte(wantMAC)) != 1 {
		return "", false
	}
	return outcome, true
}

func (h *Handler) approverCSRFCookieName(approver AuthenticatedSubject, code string) string {
	if approver.TableID != "" {
		return "goauthy_table_device_csrf_" + approver.TableID + "_" + digest(NormalizeUserCode(code))[:16]
	}
	return h.csrfCookieName()
}
func (h *Handler) approverCSRFCookiePath(approver AuthenticatedSubject) string {
	if approver.TableID != "" {
		return strings.TrimRight(h.issuer.Path, "/") + "/auth/user-tables/" + url.PathEscape(approver.TableID) + "/device"
	}
	return "/"
}

func (h *Handler) approverAccountEndpoint(approver AuthenticatedSubject) string {
	if approver.TableID != "" {
		return h.endpoint("/auth/user-tables/" + url.PathEscape(approver.TableID) + "/account")
	}
	return h.endpoint("/account")
}

func validApprover(approver AuthenticatedSubject) bool {
	if approver.TableID != "" || approver.TableSessionID != "" || approver.TableSubject != "" {
		return approver.TableID != "" && len(approver.TableSessionID) == 43 && approver.TableSubject != "" && approver.SessionGuard != nil
	}
	return approver.Session.ID != "" && approver.Session.Authenticated() && validSubject(approver.Session.Subject) && approver.SessionGuard != nil
}

func (approver AuthenticatedSubject) subject() string {
	if approver.TableID != "" {
		return approver.TableSubject
	}
	return approver.Session.Subject
}

func (approver AuthenticatedSubject) sessionID() string {
	if approver.TableID != "" {
		return approver.TableSessionID
	}
	return approver.Session.ID
}

func (approver AuthenticatedSubject) mfaVerified() bool {
	return approver.MFAVerified || approver.Session.AuthenticationMethod == "mfa"
}

func parseDeviceForm(w http.ResponseWriter, r *http.Request) (string, []string, error) {
	if err := formContentType(r); err != nil {
		return "", nil, err
	}
	r.Body = http.MaxBytesReader(w, r.Body, deviceFormLimit)
	if err := r.ParseForm(); err != nil {
		return "", nil, errors.New("invalid device form")
	}
	for key, values := range r.PostForm {
		if (key != "client_id" && key != "scope" && key != "client_secret" && key != "resource") || len(values) != 1 || values[0] == "" {
			if key == "resource" {
				return "", nil, ErrInvalidTarget
			}
			return "", nil, errors.New("invalid device form")
		}
	}
	if resource, ok := r.PostForm["resource"]; ok && (!validResource(resource[0])) {
		return "", nil, ErrInvalidTarget
	}
	clientID := r.PostForm.Get("client_id")
	if len(r.Header.Values("Authorization")) > 1 {
		return "", nil, errors.New("ambiguous client authentication")
	}
	if len(r.Header.Values("Authorization")) == 1 {
		basicID, _, ok := r.BasicAuth()
		decodedID, err := url.QueryUnescape(basicID)
		if !ok || err != nil || r.PostForm.Has("client_secret") || (clientID != "" && clientID != decodedID) {
			return "", nil, errors.New("invalid client authentication")
		}
		clientID = decodedID
	}
	if !validClientID(clientID) {
		return "", nil, errors.New("invalid client ID")
	}
	scope, ok := oneFormValue(r.PostForm, "scope")
	if !ok {
		return "", nil, errors.New("invalid scope")
	}
	scopes, ok := parseScopes(scope)
	if !ok {
		return "", nil, errors.New("invalid scope")
	}
	return clientID, scopes, nil
}

func parseVerificationForm(w http.ResponseWriter, r *http.Request) (string, string, string, error) {
	if err := formContentType(r); err != nil {
		return "", "", "", err
	}
	r.Body = http.MaxBytesReader(w, r.Body, deviceFormLimit)
	if err := r.ParseForm(); err != nil || len(r.PostForm) != 3 {
		return "", "", "", errors.New("invalid verification form")
	}
	userCode, userOK := oneFormValue(r.PostForm, "user_code")
	token, tokenOK := oneFormValue(r.PostForm, "csrf_token")
	action, actionOK := oneFormValue(r.PostForm, "action")
	if !userOK || !tokenOK || !actionOK || !validUserCode(userCode) || !validCSRFToken(token) || (action != "approve" && action != "deny") {
		return "", "", "", errors.New("invalid verification form")
	}
	return userCode, token, action, nil
}

func formContentType(r *http.Request) error {
	if len(r.Header.Values("Content-Type")) != 1 {
		return errors.New("invalid content type")
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return errors.New("invalid content type")
	}
	return nil
}

func oneFormValue(form url.Values, key string) (string, bool) {
	values, ok := form[key]
	returnValue := ""
	if ok && len(values) == 1 {
		returnValue = values[0]
	}
	return returnValue, ok && len(values) == 1 && returnValue != ""
}

func parseScopes(value string) ([]string, bool) {
	if !utf8.ValidString(value) || value == "" || len(value) > 512 || strings.TrimSpace(value) != value {
		return nil, false
	}
	scopes := strings.Fields(value)
	if len(scopes) == 0 || strings.Join(scopes, " ") != value {
		return nil, false
	}
	seen := make(map[string]struct{}, len(scopes))
	for _, scope := range scopes {
		if len(scope) > 128 {
			return nil, false
		}
		if _, duplicate := seen[scope]; duplicate {
			return nil, false
		}
		seen[scope] = struct{}{}
	}
	return scopes, true
}

func validClientID(value string) bool {
	return utf8.ValidString(value) && value == strings.TrimSpace(value) && len(value) <= 256 && value != ""
}

func validUserCode(value string) bool {
	if !utf8.ValidString(value) || value != strings.TrimSpace(value) || len(value) < 4 || len(value) > 64 {
		return false
	}
	for _, r := range value {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

func validSubject(value string) bool {
	return utf8.ValidString(value) && value == strings.TrimSpace(value) && value != "" && len(value) <= 256
}

func validVerificationQuery(query url.Values) bool {
	if len(query) == 0 {
		return true
	}
	if len(query) != 1 {
		return false
	}
	if values, ok := query["done"]; ok {
		return len(values) == 1 && values[0] == "1"
	}
	values, ok := query["user_code"]
	if !ok || len(values) != 1 {
		return false
	}
	return values[0] == "" || validUserCode(values[0])
}

func csrfToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(bytes), nil
}

func validCSRFToken(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func (h *Handler) endpoint(path string) string {
	u := *h.issuer
	u.Path = strings.TrimRight(u.Path, "/") + path
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func (h *Handler) csrfCookieName() string {
	if h.issuer.Scheme == "https" {
		return csrfCookieName
	}
	return localCSRFCookieName
}

func parseIssuer(issuer string) (*url.URL, error) {
	normalized, err := oidc.NormalizeIssuer(issuer)
	if err != nil {
		return nil, errors.New("invalid device issuer")
	}
	u, err := url.Parse(normalized)
	if err != nil {
		return nil, errors.New("invalid device issuer")
	}
	return u, nil
}

func normalizedLimits(limits Limits) (Limits, error) {
	if limits.Window == 0 {
		limits.Window = defaultRateWindow
	}
	if limits.CreationLimit == 0 {
		limits.CreationLimit = defaultCreationLimit
	}
	if limits.VerificationLimit == 0 {
		limits.VerificationLimit = defaultVerificationLimit
	}
	if limits.Window < time.Second || limits.CreationLimit < 1 || limits.VerificationLimit < 1 {
		return Limits{}, errors.New("invalid device rate limits")
	}
	return limits, nil
}

func (h *Handler) allow(w http.ResponseWriter, r *http.Request, suffix string, limit int) bool {
	ip := browser.PeerIPFromContext(r.Context())
	if ip == "" {
		var ok bool
		ip, ok = directRemoteIP(r.RemoteAddr)
		if !ok {
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
			return false
		}
	}
	allowed, err := h.store.Allow(r.Context(), ip+"/"+suffix, h.now().UTC(), h.limits.Window, limit)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return false
	}
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int((h.limits.Window+time.Second-1)/time.Second)))
		writeJSONError(w, http.StatusTooManyRequests, "temporarily_unavailable")
		return false
	}
	return true
}

func directRemoteIP(remoteAddr string) (string, bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", false
	}
	return ip.String(), true
}

func crossSite(values []string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), "cross-site") {
			return true
		}
	}
	return false
}

func sameOrigin(r *http.Request, issuer *url.URL) bool {
	values := r.Header.Values("Origin")
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 {
		return false
	}
	if values[0] == "null" {
		// Match the login form boundary: no-referrer native forms emit null
		// Origin. Require same-origin browser metadata; verifyDevice still
		// checks the authenticated subject and double-submit CSRF token.
		var protection http.CrossOriginProtection
		return len(r.Header.Values("Sec-Fetch-Site")) == 1 && r.Header.Get("Sec-Fetch-Site") == "same-origin" && protection.Check(r) == nil
	}
	u, err := url.Parse(values[0])
	return err == nil && u.Scheme == issuer.Scheme && u.Host == issuer.Host && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}

func securityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeJSONError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func writeHTMLStatus(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(message))
}
