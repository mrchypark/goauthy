// Package login serves the small browser boundary for OAuth authorization.
package login

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/jsonstrict"
	"github.com/mrchypark/goauthy/internal/loginpolicy"
	"github.com/mrchypark/goauthy/internal/metrics"
	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/passkey"
	"github.com/mrchypark/goauthy/internal/recovery"
	"github.com/mrchypark/goauthy/internal/security"
	"github.com/mrchypark/goauthy/internal/tracing"
	"github.com/mrchypark/goauthy/internal/ui"
	"github.com/mrchypark/rhiza"
	"go.opentelemetry.io/otel/trace"
)

const nonceLen = 16

const (
	authorizePath       = "/oidc/authorize"
	interactionLifetime = 15 * time.Minute
	sessionLifetime     = 4 * time.Hour
	formLimit           = 8 << 10
	passkeyStartLimit   = 8 << 10
	passkeyFinishLimit  = 64 << 10
	failureWriteGrace   = 5 * time.Second
)

var loginPage = template.Must(template.Must(ui.NewTemplates("login")).Parse(`<!doctype html><html lang="{{.Language}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="theme-color" content="#faf9f5">{{template "goauthy-head" .IssuerPath}}{{if .Brand.FaviconURL}}<link rel="icon" href="{{.Brand.FaviconURL}}">{{end}}<link rel="stylesheet" href="{{.IssuerPath}}/auth/v1/theme/global.css">{{if .ThemeURL}}<link rel="stylesheet" href="{{.ThemeURL}}">{{end}}<title data-i18n="Sign in" data-brand-en="{{.Brand.English.Title}}" data-brand-ko="{{.Brand.Korean.Title}}">{{if .BrandTitle}}{{.BrandTitle}}{{else}}{{.SignIn}}{{end}}</title></head><body class="auth-page" data-locale-mode="in-place"><header class="auth-topbar"><a class="auth-brand" href="{{.IssuerPath}}/">{{template "goauthy-brand" (dict "Base" "" "LogoURL" .Brand.LogoURL "LogoDarkURL" .Brand.LogoDarkURL "Name" .Brand.Name)}}</a><div class="auth-topbar-controls">{{template "button" (dict "Type" "button" "Variant" "outline" "Size" "icon" "AriaLabel" "Switch theme" "Class" "theme-toggle-btn" "Attrs" (dict "data-theme-cycle" ""))}} {{template "select" (dict "Class" "language-select" "AriaLabel" "Language" "Value" .Language "Options" (list (dict "Value" "en" "Label" "English") (dict "Value" "ko" "Label" "한국어")) "Attrs" (dict "data-language-select" ""))}}</div></header><main class="auth-panel">{{if .ManagementLogin}}<p class="auth-eyebrow" id="login-management-context" data-i18n="Account and management sign-in">{{if eq .Language "ko"}}계정·관리용 로그인{{else}}Account and management sign-in{{end}}</p>{{else if and (not .PasskeyChallenge) .ClientID}}<p class="auth-eyebrow" id="login-client-context"><span data-i18n="Service sign-in">{{if eq .Language "ko"}}서비스 로그인{{else}}Service sign-in{{end}}</span> · <span data-i18n="Continue to">{{.ContinueTo}}</span> {{.ClientID}}</p>{{end}}<h1 data-i18n="Sign in" data-brand-en="{{.Brand.English.Title}}" data-brand-ko="{{.Brand.Korean.Title}}">{{if .BrandTitle}}{{.BrandTitle}}{{else}}{{.SignIn}}{{end}}</h1>{{if .PasskeyChallenge}}<p class="auth-intro" data-i18n="Complete the security key verification to continue.">{{if eq .Language "ko"}}계속하려면 등록된 보안 키로 본인을 확인하세요.{{else}}Complete the security key verification to continue.{{end}}</p>{{ $buttonLabel := "" }}{{if eq .Language "ko"}}{{$buttonLabel = "보안 키로 계속"}}{{else}}{{$buttonLabel = "Continue with security key"}}{{end}}{{template "button" (dict "Label" $buttonLabel "Type" "button" "ID" "passkey-challenge-btn" "Attrs" (dict "data-i18n" "Continue with security key"))}}<div id="passkey-error" role="status" aria-live="polite"></div><nav class="auth-links" aria-label="Account help"><a href="{{.IssuerPath}}/account/login" data-i18n="Use another account">{{if eq .Language "ko"}}다른 계정으로 로그인{{else}}Use another account{{end}}</a></nav>{{else}}{{if or .BrandDescription .Intro}}<p class="auth-intro">{{if .BrandDescription}}<span data-i18n="" data-brand-en="{{.Brand.English.Description}}" data-brand-ko="{{.Brand.Korean.Description}}">{{.BrandDescription}}</span>{{else if .Intro}}<span data-i18n="{{.IntroKey}}">{{.Intro}}</span>{{end}}</p>{{end}}<p class="auth-intro auth-login-progress" role="status" aria-live="polite" data-login-progress hidden data-i18n="Signing in…">Signing in…</p><form id="login-form" method="post" action="{{.Action}}"><input type="hidden" name="interaction" value="{{.Interaction}}">{{if .CSRFToken}}<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">{{end}}<label><span data-i18n="Email or username">{{.Username}}</span> {{template "input" (dict "Name" "username" "Autocomplete" "username" "Value" .UsernameValue "MaxLength" "254" "Required" true)}}</label>{{if or (eq .Status 401) (eq .Status 429) (eq .Status 503)}}<p id="login-error" class="auth-error" role="alert" tabindex="-1"><span class="auth-error-icon" aria-hidden="true">⚠</span><span><strong class="auth-error-title" data-i18n="{{if eq .Status 429}}Too many attempts{{else if eq .Status 503}}Sign-in temporarily unavailable{{else}}Login failed{{end}}">{{if eq .Status 429}}{{if eq .Language "ko"}}시도 횟수가 많습니다.{{else}}Too many attempts{{end}}{{else if eq .Status 503}}{{if eq .Language "ko"}}로그인 서비스를 일시적으로 사용할 수 없습니다.{{else}}Sign-in temporarily unavailable{{end}}{{else if eq .Language "ko"}}로그인하지 못했습니다{{else}}Login failed{{end}}</strong> <span class="auth-error-detail" data-i18n="{{if eq .Status 429}}Please wait before trying again.{{else if eq .Status 503}}Please try again shortly.{{else}}Check your email/username or password{{end}}">{{if eq .Status 429}}{{if eq .Language "ko"}}잠시 후 다시 시도하세요.{{else}}Please wait before trying again.{{end}}{{else if eq .Status 503}}{{if eq .Language "ko"}}잠시 후 다시 시도하세요.{{else}}Please try again shortly.{{end}}{{else if eq .Language "ko"}}이메일/사용자 이름 또는 비밀번호를 확인하세요.{{else}}Check your email/username or password{{end}}</span>{{if eq .Status 401}} <span class="auth-error-detail" data-i18n="Repeated failed attempts add a security delay before the next response.">{{if eq .Language "ko"}}로그인 실패가 반복되면 보안을 위해 응답이 지연될 수 있습니다.{{else}}Repeated failed attempts add a security delay before the next response.{{end}}</span>{{end}}</span></p>{{end}}<label><span data-i18n="Password">{{.Password}}</span> {{template "input" (dict "Type" "password" "Name" "password" "Autocomplete" "current-password" "Required" true)}}</label>{{ $buttonLabel := "" }}{{if .BrandButton}}{{$buttonLabel = .BrandButton}}{{else}}{{$buttonLabel = .SignIn}}{{end}}{{template "button" (dict "Label" $buttonLabel "Type" "submit" "ID" "login-submit" "Attrs" (dict "data-i18n" "Sign in" "data-brand-en" .Brand.English.Button "data-brand-ko" .Brand.Korean.Button))}}{{if .PasskeyLogin}}{{$buttonLabel := .PasskeyButton}}{{template "button" (dict "Label" $buttonLabel "Class" "secondary passkey-button" "Variant" "secondary" "Type" "button" "ID" "passkey-btn" "Attrs" (dict "data-i18n" "Sign in with a passkey"))}}<div id="passkey-error" role="status" aria-live="polite"></div>{{end}}</form>{{template "login-providers" .}}{{end}}{{if not .PasskeyChallenge}}<nav class="auth-links" aria-label="Account help"><a href="{{.IssuerPath}}/oidc/device/verify" data-i18n="Enter a device code">{{if eq .Language "ko"}}기기 코드 입력{{else}}Enter a device code{{end}}</a>{{if .RecoveryPage}}<a href="{{.IssuerPath}}/auth/v1/users/password_reset" target="_blank" rel="noopener noreferrer" data-i18n="Forgot password?">{{if eq .Language "ko"}}비밀번호를 잊으셨나요?{{else}}Forgot password?{{end}}</a>{{end}}{{if .RegistrationPage}}<a href="{{.IssuerPath}}/auth/v1/users/register" target="_blank" rel="noopener noreferrer" data-i18n="Create an account">{{if eq .Language "ko"}}계정 만들기{{else}}Create an account{{end}}</a>{{end}}</nav>{{end}}</main><script src="{{.IssuerPath}}/auth/v1/ui/theme.js" data-mode-only nonce="{{.PasskeyNonce}}" defer></script><script src="{{.IssuerPath}}/auth/v1/branding/locale.js" nonce="{{.PasskeyNonce}}" defer></script>{{if .PasskeyLogin}}<script nonce="{{.PasskeyNonce}}">
(function(){
  var btn=document.getElementById('passkey-btn');
  var err=document.getElementById('passkey-error');
  function translatePasskeyMessage(key){return globalThis.GoAuthyI18n&&typeof globalThis.GoAuthyI18n.t==='function'?globalThis.GoAuthyI18n.t(key):key;}
  function clearPasskeyError(){err.replaceChildren();err.classList.remove('auth-error');err.setAttribute('role','status');err.setAttribute('aria-live','polite');}
  function showPasskeyError(titleKey,detailKey){
    var icon=document.createElement('span');icon.className='auth-error-icon';icon.setAttribute('aria-hidden','true');icon.textContent='⚠';
    var title=document.createElement('strong');title.className='auth-error-title';title.setAttribute('data-i18n',titleKey);title.textContent=translatePasskeyMessage(titleKey);
    var detail=document.createElement('span');detail.className='auth-error-detail';detail.setAttribute('data-i18n',detailKey);detail.textContent=translatePasskeyMessage(detailKey);
    err.classList.add('auth-error');err.removeAttribute('aria-live');err.setAttribute('role','alert');
    var text=document.createElement('span');text.append(title,document.createTextNode(' '),detail);err.replaceChildren(icon,text);
  }
  function toBase64URL(buf){return btoa(String.fromCharCode.apply(null,new Uint8Array(buf))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
  function padB64(s){return s+Array((4-s.length%4)%4+1).join('=');}
  function b64urlToBytes(s){return Uint8Array.from(atob(padB64(s.replace(/-/g,'+').replace(/_/g,'/'))),function(c){return c.charCodeAt(0);});}
  function submitAssertion(code,data){
    var form=document.createElement('form');
    form.method='POST';
    form.action='{{.IssuerPath}}/auth/v1/users/webauthn_finish';
    var codeInput=document.createElement('input');
    codeInput.type='hidden';
    codeInput.name='code';
    codeInput.value=code;
    form.appendChild(codeInput);
    var dataInput=document.createElement('input');
    dataInput.type='hidden';
    dataInput.name='data';
    dataInput.value=data;
    form.appendChild(dataInput);
    document.body.appendChild(form);
    form.submit();
  }
  async function finishPasskey(startJSON){
    var rcr=startJSON.rcr;
    var pk=rcr.publicKey;
    pk.challenge=b64urlToBytes(pk.challenge);
    if(pk.allowCredentials){pk.allowCredentials.forEach(function(c){c.id=b64urlToBytes(c.id);});}
    var assertion=await navigator.credentials.get({publicKey:pk});
    var uh=assertion.response.userHandle;
    var response={clientDataJSON:toBase64URL(assertion.response.clientDataJSON),authenticatorData:toBase64URL(assertion.response.authenticatorData),signature:toBase64URL(assertion.response.signature),userHandle:uh?toBase64URL(uh):null};
    var data=JSON.stringify({id:assertion.id,rawId:toBase64URL(assertion.rawId),type:assertion.type,response:response,clientExtensionResults:assertion.getClientExtensionResults()});
    submitAssertion(startJSON.code,data);
  }
{{if .PasskeyChallenge}}
  var challengeButton=document.getElementById('passkey-challenge-btn');
  challengeButton.addEventListener('click',async function(){
    challengeButton.disabled=true;
    clearPasskeyError();
    try{await finishPasskey({{.PasskeyChallenge}});}
    catch(e){showPasskeyError('Passkey sign-in failed','Please try your passkey again.');challengeButton.disabled=false;}
  });
{{end}}
  if(!btn||!err)return;
  btn.addEventListener('click',async function(){
    var usernameField=document.querySelector('input[name="username"]');
    if(!usernameField||!usernameField.reportValidity())return;
    btn.disabled=true;
    clearPasskeyError();
    try{
      var startResp=await fetch('{{.IssuerPath}}/auth/v1/users/webauthn_start',{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify({purpose:{Login:document.querySelector('input[name="interaction"]').value},username:usernameField.value})});
      if(!startResp.ok){showPasskeyError('Passkey sign-in failed','Please try your passkey again.');btn.disabled=false;return;}
      await finishPasskey(await startResp.json());
    }catch(e){showPasskeyError('Passkey sign-in failed','Please try your passkey again.');btn.disabled=false;}
  });
})();
</script>{{end}}</body></html>`))

// otpStepUpPage is the browser continuation for a client that forces MFA when
// the password step succeeded and the only available second factor is an email
// OTP. The native form posts the code to the OTP verify boundary, which keeps
// the one-time authorization interaction and the session protections of the
// shared completion path authoritative.
var otpStepUpPage = template.Must(template.Must(ui.NewTemplates("otp-stepup")).Parse(`<!doctype html>
<html lang="{{.Language}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="theme-color" content="#faf9f5">{{template "goauthy-head" .IssuerPath}}{{if .Brand.FaviconURL}}<link rel="icon" href="{{.Brand.FaviconURL}}">{{end}}<link rel="stylesheet" href="{{.IssuerPath}}/auth/v1/theme/global.css">{{if .ThemeURL}}<link rel="stylesheet" href="{{.ThemeURL}}">{{end}}<title>{{.SignIn}}</title></head>
<body class="auth-page"><header class="auth-brand">{{template "goauthy-brand" (dict "Base" "" "LogoURL" .Brand.LogoURL "LogoDarkURL" .Brand.LogoDarkURL "Name" .Brand.Name)}}</header><main class="auth-panel"><h1>{{.SignIn}}</h1>
{{if eq .Status 401}}<div class="auth-error" role="alert"><span class="auth-error-icon" aria-hidden="true">⚠</span><span><strong class="auth-error-title" data-i18n="Please check this message.">{{if eq .Language "ko"}}메시지를 확인해 주세요.{{else}}Please check this message.{{end}}</strong> <span class="auth-error-detail" data-i18n="Check the code and try again.">{{if eq .Language "ko"}}인증 코드를 확인하고 다시 시도하세요.{{else}}Check the code and try again.{{end}}</span></span></div>{{end}}
<p role="status" aria-live="polite">{{if eq .Language "ko"}}이메일로 전송된 일회용 코드를 입력하세요.{{else}}Enter the one-time code sent to your email.{{end}}</p><form method="post" action="{{.IssuerPath}}/auth/v1/users/otp/verify"><label>{{if eq .Language "ko"}}인증 코드{{else}}One-time code{{end}} {{template "input" (dict "Name" "code" "Class" "otp-input" "Pattern" "[0-9]{6}" "InputMode" "numeric" "Autocomplete" "one-time-code" "MaxLength" "6" "Required" true "Autofocus" true)}}</label>{{$buttonLabel := .SignIn}}{{template "button" (dict "Label" $buttonLabel "Type" "submit")}}</form><nav class="auth-links" aria-label="Account help"><a href="{{.IssuerPath}}/account/login">{{if eq .Language "ko"}}로그인으로 돌아가기{{else}}Back to sign-in{{end}}</a></nav></main></body></html>`))

const fedCMLandingPayload = "goauthy-fedcm-login/v1"

var fedCMLandingPage = template.Must(template.Must(ui.NewTemplates("fedcm-login")).Parse(`<!doctype html><html lang="{{.Language}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="theme-color" content="#faf9f5">{{template "goauthy-head" .IssuerPath}}{{if .Brand.FaviconURL}}<link rel="icon" href="{{.Brand.FaviconURL}}">{{end}}<link rel="stylesheet" href="{{.IssuerPath}}/auth/v1/theme/global.css">{{if .ThemeURL}}<link rel="stylesheet" href="{{.ThemeURL}}">{{end}}<title>{{.SignIn}}</title></head><body class="auth-page"><header class="auth-brand">{{template "goauthy-brand" (dict "Base" "" "LogoURL" .Brand.LogoURL "LogoDarkURL" .Brand.LogoDarkURL "Name" .Brand.Name)}}</header><main class="auth-panel"><h1>{{.SignIn}}</h1><form method="post" action=""><input type="hidden" name="fedcm" value="1"><input type="hidden" name="interaction" value="{{.Interaction}}"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><label>{{.Username}} {{template "input" (dict "Name" "username" "Autocomplete" "username" "Required" true)}}</label><label>{{.Password}} {{template "input" (dict "Type" "password" "Name" "password" "Autocomplete" "current-password" "Required" true)}}</label>{{$buttonLabel := .SignIn}}{{template "button" (dict "Label" $buttonLabel "Type" "submit")}}</form></main></body></html>`))

var fedCMSuccessPage = template.Must(template.Must(ui.NewTemplates("fedcm-success")).Parse(`<!doctype html><html lang="{{.Language}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="theme-color" content="#faf9f5">{{template "goauthy-head" .IssuerPath}}{{if .Brand.FaviconURL}}<link rel="icon" href="{{.Brand.FaviconURL}}">{{end}}<link rel="stylesheet" href="{{.IssuerPath}}/auth/v1/theme/global.css">{{if .ThemeURL}}<link rel="stylesheet" href="{{.ThemeURL}}">{{end}}<title>{{.SignedIn}}</title></head><body class="auth-page"><header class="auth-brand">{{template "goauthy-brand" (dict "Base" "" "LogoURL" .Brand.LogoURL "LogoDarkURL" .Brand.LogoDarkURL "Name" .Brand.Name)}}</header><main class="auth-panel">{{template "alert" (dict "Content" .SignedIn)}}</main></body></html>`))

// ErrExternalAuthentication deliberately does not reveal which upstream
// binding check failed.
var (
	ErrExternalAuthentication = errors.New("invalid external authentication")
	ErrAccountLocked          = errors.New("account locked")
)

// UpstreamProvider is a display-oriented description of an upstream identity
// provider available for login.
type UpstreamProvider struct {
	ID          string
	Name        string
	LogoURL     string
	CallbackURI string
}

// Handler wires the concrete state stores to two browser endpoints.
type Handler struct {
	userTableAuthorization          func(http.ResponseWriter, *http.Request, oauth.AuthorizationRequest)
	recoveryPages, registrationPage bool
	issuer                          string
	browser                         *browser.Store
	identity                        *identity.Store
	oauth                           *oauth.Server
	policy                          *loginpolicy.Store
	passkeys                        *passkey.Service
	otp                             *recovery.OTPHandler
	now                             func() time.Time
	wait                            func(context.Context, time.Duration) error
	deadline                        func(http.ResponseWriter, time.Time) error
	onPasswordExpired               func(context.Context, string) error
	onLoginLocation                 func(*http.Request, string, string, string, string) error
	themeURLResolver                func(context.Context, string) (string, error)
	loginBrandingResolver           func(context.Context, string) (LoginBranding, error)
	clientNameResolver              func(context.Context, string) (string, error)
	browserIDPolicy                 *browser.BrowserIDPolicy
	trustedProxies                  []netip.Prefix
	metrics                         *metrics.Registry
	fedcmEnabled                    bool
	fedcmForceMFA                   bool
	approvalForceMFA                bool
	upstreamProviders               func(ctx context.Context) ([]UpstreamProvider, error)
	lockdown                        *loginpolicy.LockdownStore
	userValuesPolicy                *identity.UserValuesPolicy
	lastPolicySuccessMs             atomic.Int64
}

// SetRecoveryPages exposes only routes enabled by the runtime.
func (h *Handler) SetRecoveryPages(recovery, registration bool) {
	h.recoveryPages, h.registrationPage = recovery, registration
}

// SetMetrics attaches a metrics registry for authentication counters.
func (h *Handler) SetMetrics(reg *metrics.Registry) { h.metrics = reg }

// SetThemeURLResolver supplies the versioned stylesheet URL for a login page.
// The resolver owns client fallback and URL construction; an unset resolver
// keeps the legacy page available with only the global stylesheet.
func (h *Handler) SetThemeURLResolver(resolver func(context.Context, string) (string, error)) {
	h.themeURLResolver = resolver
}

// SetClientNameResolver supplies the human-readable OAuth client name used on
// the login page. The stable client ID remains the fallback.
func (h *Handler) SetClientNameResolver(resolver func(context.Context, string) (string, error)) {
	h.clientNameResolver = resolver
}

func (h *Handler) resolveThemeURL(ctx context.Context, clientID string) (string, error) {
	if h.themeURLResolver == nil {
		return "", nil
	}
	return h.themeURLResolver(ctx, clientID)
}

func authorizeStoreErrorClass(err error) string {
	switch {
	case errors.Is(err, rhiza.ErrCommitUnknown):
		return "write_outcome_unknown"
	case errors.Is(err, rhiza.ErrNotReady):
		return "node_not_ready"
	case errors.Is(err, rhiza.ErrQuorumUnavailable):
		return "quorum_unavailable"
	case errors.Is(err, rhiza.ErrDurabilityUnavailable):
		return "ack_durability_unavailable"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "unknown"
	}
}

func logPasswordLoginRejection(reason string, err error) {
	attrs := []any{"operation", "password_login", "reason", reason}
	if err != nil {
		attrs = append(attrs, "error_class", authorizeStoreErrorClass(err), "error_type", fmt.Sprintf("%T", err))
	}
	slog.Info("password login rejected", attrs...)
}

// EnableFedCM opts this handler into issuing the separate cross-site session
// cookie after successful authentication. It is HTTPS-only by browser policy.
func (h *Handler) EnableFedCM(enabled bool) error {
	if enabled {
		u, err := url.Parse(h.issuer)
		if err != nil || strings.ToLower(u.Scheme) != "https" {
			return errors.New("FedCM requires an HTTPS issuer")
		}
	}
	h.fedcmEnabled = enabled
	return nil
}

// SetFedCMForceMFA carries the deployment's existing forced-MFA policy to the
// direct landing. A password alone is never upgraded to a FedCM session when
// this policy is active; a future passkey UI can complete the same marker.
func (h *Handler) SetFedCMForceMFA(enabled bool) { h.fedcmForceMFA = enabled }

// SetUpstreamProviderCatalog supplies the function used to discover upstream
// identity providers for the login page.
func (h *Handler) SetUpstreamProviderCatalog(fn func(ctx context.Context) ([]UpstreamProvider, error)) {
	h.upstreamProviders = fn
}

// SetLockdownStore attaches a global lockdown store for emergency login blocking.
func (h *Handler) SetLockdownStore(store *loginpolicy.LockdownStore) {
	h.lockdown = store
}

// SetOTPHandler attaches the OTP handler for email-based 2FA.
func (h *Handler) SetOTPHandler(handler *recovery.OTPHandler) {
	h.otp = handler
}

// SetPolicy attaches the replicated login rate-limit and brute-force policy store.
func (h *Handler) SetPolicy(policy *loginpolicy.Store) {
	h.policy = policy
}

// SetOnPasswordExpired attaches the callback invoked when a password has expired.
func (h *Handler) SetOnPasswordExpired(fn func(context.Context, string) error) {
	h.onPasswordExpired = fn
}

// SetPasskeyService attaches the WebAuthn/passkey service for passwordless and MFA flows.
func (h *Handler) SetPasskeyService(passkeys *passkey.Service) {
	h.passkeys = passkeys
}

// SetTrustedProxies configures trusted proxy prefixes for peer IP resolution.
func (h *Handler) SetTrustedProxies(proxies []netip.Prefix) {
	h.trustedProxies = proxies
}

// New constructs a browser authentication Handler.
func New(issuer string, browserStore *browser.Store, identityStore *identity.Store, oauthServer *oauth.Server) (*Handler, error) {
	normalizedIssuer, err := oidc.NormalizeIssuer(issuer)
	if err != nil {
		return nil, err
	}
	if _, err := browser.CookieName(normalizedIssuer); err != nil {
		return nil, err
	}
	if browserStore == nil || identityStore == nil || oauthServer == nil {
		return nil, errors.New("login handler requires browser, identity, and OAuth stores")
	}
	return &Handler{
		issuer: normalizedIssuer, browser: browserStore, identity: identityStore, oauth: oauthServer,
		now: time.Now, wait: waitContext,
		deadline: func(w http.ResponseWriter, deadline time.Time) error {
			return http.NewResponseController(w).SetWriteDeadline(deadline)
		},
	}, nil
}

// resolvePeerIP returns the canonical peer IP. The middleware resolves this
// once at the HTTP boundary and stores it in context; this method reads the
// context value first. When context is empty (standalone handler use or
// embedding outside cmd/goauthy) it falls back to its own resolution using
// the configured trusted proxies.
func (h *Handler) resolvePeerIP(r *http.Request) (string, bool) {
	if peerIP := browser.PeerIPFromContext(r.Context()); peerIP != "" {
		return peerIP, true
	}
	if len(h.trustedProxies) > 0 {
		return loginpolicy.PeerIPFromRequest(r.RemoteAddr, r.Header, h.trustedProxies)
	}
	return loginpolicy.PeerIP(r.RemoteAddr)
}

func (h *Handler) SetUserTableAuthorization(start func(http.ResponseWriter, *http.Request, oauth.AuthorizationRequest)) {
	h.userTableAuthorization = start
}

func (h *Handler) Authorize(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	validateStart := time.Now()
	request, valid := h.oauth.ValidateAuthorizationRequestForLogin(w, r)
	h.recordAuthStage(r.Context(), metrics.AuthStageAuthorizeValidate, validateStart)
	if !valid {
		return
	}
	if request.UserTableID != "" && request.UserTableID != oauth.AdminUserTableID {
		if h.userTableAuthorization == nil {
			h.oauth.WriteLoginRequired(w, r)
			return
		}
		h.userTableAuthorization(w, r, request)
		return
	}
	var err error
	initialSession, initialSessionToken, initialSessionOK := h.sessionReadOnly(r)
	if !request.UntrustedClient && initialSessionOK && initialSession.Authenticated() && !reauthenticate(request, initialSession, h.now()) {
		session, sessionToken := initialSession, initialSessionToken
		if _, err := h.identity.UserBySubject(r.Context(), session.Subject); err == nil && (!request.ForceMFA || session.AuthenticationMethod == "mfa") {
			needs, checkErr := h.needsProfileUpdate(r, session.Subject, request.ClientID)
			if checkErr != nil {
				http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				return
			}
			needsConsent, consentErr := h.consentNeeded(r.Context(), session.Subject, request)
			if consentErr != nil {
				http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				return
			}
			if needsConsent && prompted(request.Prompt, "none") {
				h.oauth.WriteConsentRequired(w, r)
				return
			}
			if prompted(request.Prompt, "none") {
				if needs {
					h.oauth.CompleteAuthorizationWithSession(w, r, session.Subject, request.RequestedScopes, session.CreatedAt, session.ID, session.AuthenticationMethod)
					return
				}
			}
			if needs {
				h.createProfileInteraction(w, r, sessionToken, request.RequestID, session, r.URL.RequestURI())
				return
			}
			if needsConsent {
				h.createConsentInteraction(w, r, sessionToken, request.RequestID, r.URL.RequestURI())
				return
			}
			// Legacy sessions have no peer binding. They remain usable for the
			// normal browser flow, but must not cross the FedCM credential
			// boundary because FedCM resolution requires a bound peer.
			if session.PeerIP != "" {
				if err := h.setFedCMSessionCookie(w, sessionToken, session.ExpiresAt); err != nil {
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
			}
			h.oauth.CompleteAuthorizationWithSession(w, r, session.Subject, request.RequestedScopes, session.CreatedAt, session.ID, session.AuthenticationMethod)
			return
		}
	}
	if prompted(request.Prompt, "none") {
		h.oauth.WriteLoginRequired(w, r)
		return
	}
	themeURL, err := h.resolveThemeURL(r.Context(), request.ClientID)
	if err != nil {
		slog.Error("authorize request failed", "operation", "theme_lookup", "error_class", authorizeStoreErrorClass(err), "error_type", fmt.Sprintf("%T", err))
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}

	sessionStart := time.Now()
	var session browser.IssuedSession
	var interaction browser.IssuedAuthorizationInteraction
	reusedSession := false
	reusedSessionPeerIP := ""
	if initialSessionOK && !initialSession.Authenticated() {
		session = browser.IssuedSession{Session: initialSession, Token: initialSessionToken}
		reusedSession = true
	} else if !initialSessionOK && h.hasSessionCookie(r) {
		// Retry only when a session cookie was actually presented and the
		// initial read failed; skip the redundant DB call for cookie-less requests.
		current, token, ok := h.sessionReadOnly(r)
		if ok && !current.Authenticated() {
			session = browser.IssuedSession{Session: current, Token: token}
			reusedSession = true
		}
	}
	if reusedSession {
		var peerOK bool
		reusedSessionPeerIP, peerOK = h.resolvePeerIP(r)
		if !peerOK {
			h.recordAuthStage(r.Context(), metrics.AuthStageAuthorizeSession, sessionStart)
			http.Error(w, "Invalid login request", http.StatusBadRequest)
			return
		}
		current, refreshErr := h.browser.RefreshSessionForPeerIfTouchDue(r.Context(), session.Token, reusedSessionPeerIP, session.Session)
		if refreshErr != nil {
			// A failed peer-aware refresh followed the old second-load behavior:
			// abandon the stale init cookie and create a fresh init pair.
			reusedSession = false
		} else {
			session.Session = current
		}
	}
	if !reusedSession {
		peerIP, peerOK := h.resolvePeerIP(r)
		if !peerOK {
			h.recordAuthStage(r.Context(), metrics.AuthStageAuthorizeSession, sessionStart)
			http.Error(w, "Invalid login request", http.StatusBadRequest)
			return
		}
		// One guarded durable batch persists the new init session together with
		// its authorization interaction, so a failure leaves neither row behind.
		session, interaction, err = h.browser.CreateInitSessionWithAuthorizationInteraction(r.Context(), peerIP, request.RequestID, []byte(r.URL.RequestURI()), h.now().Add(interactionLifetime))
		h.recordAuthStage(r.Context(), metrics.AuthStageAuthorizeSession, sessionStart)
		if err != nil {
			slog.Error("authorize request failed", "operation", "init_session_authorization_interaction", "error_class", authorizeStoreErrorClass(err), "error_type", fmt.Sprintf("%T", err))
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
	}
	if reusedSession {
		interaction, err = h.browser.CreateAuthorizationInteractionForInitSession(r.Context(), session.Token, reusedSessionPeerIP, request.RequestID, []byte(r.URL.RequestURI()), h.now().Add(interactionLifetime))
		h.recordAuthStage(r.Context(), metrics.AuthStageAuthorizeSession, sessionStart)
		if err != nil {
			slog.Error("authorize request failed", "operation", "authorization_interaction", "error_class", authorizeStoreErrorClass(err), "error_type", fmt.Sprintf("%T", err))
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		if interaction.ExpiresAt.After(session.ExpiresAt) {
			session.ExpiresAt = interaction.ExpiresAt
		}
	}
	cookie, err := browser.SessionCookie(h.issuer, session.Token, session.ExpiresAt)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, cookie)
	if err := h.setBrowserIDCookie(w, r); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	h.renderLoginPage(w, r, request, interaction.Token, themeURL)
}

func (h *Handler) renderLoginPage(w http.ResponseWriter, r *http.Request, request oauth.AuthorizationRequest, interactionToken, themeURL string) {
	h.renderAuthenticationPage(w, r, request, loginPageData{ClientID: request.ClientID, Interaction: interactionToken, ThemeURL: themeURL})
}

func (h *Handler) renderAuthenticationPage(w http.ResponseWriter, r *http.Request, request oauth.AuthorizationRequest, pageData loginPageData) {
	issuerURL, _ := url.Parse(h.issuer)
	issuerPath := strings.TrimRight(issuerURL.Path, "/")
	messages := i18n.MessagesFor(i18n.UILanguageFromRequest(r))
	clientName := request.ClientID
	if h.clientNameResolver != nil {
		if resolved, err := h.clientNameResolver(r.Context(), request.ClientID); err == nil && strings.TrimSpace(resolved) != "" {
			clientName = strings.TrimSpace(resolved)
		}
	}
	pageData.ClientID = clientName
	localizedHTMLHeaders(w, messages.Language)
	// Chromium applies form-action to the callback redirect after the login
	// POST too. Use only this already-validated request's callback origin.
	w.Header().Set("Content-Security-Policy", authorizationFormCSP(request.RedirectURI))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var providers []UpstreamProvider
	if h.upstreamProviders != nil {
		if list, err := h.upstreamProviders(r.Context()); err == nil {
			providers = list
		}
	}
	if idpHint := r.URL.Query().Get("idp_hint"); idpHint != "" && len(providers) > 0 {
		for _, p := range providers {
			if p.ID == idpHint {
				http.Redirect(w, r, issuerPath+"/upstream/"+p.ID+"/start?redirect_uri="+url.QueryEscape(p.CallbackURI)+"&interaction="+url.QueryEscape(pageData.Interaction), http.StatusFound)
				return
			}
		}
	}
	pageData.IntroKey = pageData.Intro
	if messages.Language == "ko" {
		switch pageData.Intro {
		case "Sign in to manage your account.":
			pageData.Intro = "내 계정을 관리하려면 로그인하세요."
		case "Sign in to review the code from your device. Signing in does not approve it.":
			pageData.Intro = "기기에 표시된 코드를 확인하려면 로그인하세요. 로그인만으로 접근이 승인되지는 않습니다."
		case "Sign in to review this connection handoff. Signing in does not approve it.":
			pageData.Intro = "연결 요청을 검토하려면 로그인하세요. 접근 권한은 검토 후 직접 승인합니다."
		}
	}
	pageData.RecoveryPage, pageData.RegistrationPage = h.recoveryPages, h.registrationPage
	pageData.IssuerPath, pageData.Providers, pageData.Messages = issuerPath, providers, messages
	if pageData.Action == "" {
		pageData.Action = issuerPath + "/auth/login"
	}
	pageData.ManagementLogin = pageData.Action == issuerPath+"/account/login"
	if pageData.ManagementLogin {
		pageData.ThemeURL = ""
		pageData.Brand = LoginBranding{Name: "GoAuthy"}
	}
	nonce, err := generateNonce()
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if h.loginBrandingResolver != nil && !pageData.ManagementLogin {
		brandID := request.ClientID
		if pageData.Action != issuerPath+"/auth/login" {
			brandID = ""
		}
		brand, err := h.loginBrandingResolver(r.Context(), brandID)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		// Security-step instructions remain server-owned; account sign-in may use common copy.
		if pageData.PasskeyChallenge != nil || (pageData.Action != issuerPath+"/auth/login" && pageData.Action != issuerPath+"/account/login") {
			brand = LoginBranding{Name: brand.Name, LogoURL: brand.LogoURL, LogoDarkURL: brand.LogoDarkURL, FaviconURL: brand.FaviconURL}
		}
		if brand.English.Description != "" || brand.Korean.Description != "" {
			if brand.English.Description == "" {
				brand.English.Description = pageData.Intro
				if brand.English.Description == "" {
					brand.English.Description = "Continue to " + clientName
				}
			}
			if brand.Korean.Description == "" {
				brand.Korean.Description = pageData.Intro
				if brand.Korean.Description == "" {
					brand.Korean.Description = "연결 서비스: " + clientName
				}
			}
		}
		pageData.Brand = brand
		copy := brand.English
		if messages.Language == "ko" {
			copy = brand.Korean
		}
		pageData.BrandTitle, pageData.BrandDescription, pageData.BrandButton = copy.Title, copy.Description, copy.Button
	}
	if pageData.ManagementLogin {
		brand := managementLoginBranding(pageData.Brand)
		pageData.Brand = brand
		copy := brand.English
		if messages.Language == "ko" {
			copy = brand.Korean
		}
		pageData.BrandTitle, pageData.BrandDescription, pageData.BrandButton = copy.Title, copy.Description, copy.Button
	}
	pageData.PasskeyLogin = h.passkeys != nil
	pageData.PasskeyNonce = nonce
	w.Header().Set("Content-Security-Policy", authorizationFormCSPWithNonce(request.RedirectURI, nonce))
	if pageData.Status != 0 {
		w.WriteHeader(pageData.Status)
	}
	if err := loginPage.Execute(w, pageData); err != nil {
		return
	}
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	ctx, span := tracing.NewTracer("goauthy/login").Start(r.Context(), "login",
		trace.WithSpanKind(trace.SpanKindServer),
	)
	defer span.End()
	r = r.WithContext(ctx)
	securityHeaders(w)
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if crossSite(r.Header.Values("Sec-Fetch-Site")) {
		logPasswordLoginRejection("cross_site", nil)
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	form, err := parseLoginForm(w, r)
	if err != nil {
		http.Error(w, "Invalid login request", http.StatusBadRequest)
		return
	}
	h.loginPassword(w, r, form)
}

func (h *Handler) loginPassword(w http.ResponseWriter, r *http.Request, form loginForm) {
	session, sessionToken, ok := h.sessionReadOnly(r)
	if !ok {
		logPasswordLoginRejection("session_missing_or_invalid", nil)
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	if session.Authenticated() {
		logPasswordLoginRejection("session_already_authenticated", nil)
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	auth, _, started, ok := h.authenticatePassword(w, r, form.username, form.password)
	if !ok {
		return
	}
	// Read the immutable original request before any interaction transition.
	// A force-MFA client must never receive a password-only session or code.
	interaction, err := h.browser.LoadAuthorizationInteractionReadOnly(r.Context(), sessionToken, form.interaction)
	if err != nil {
		logPasswordLoginRejection("interaction_load_failed", err)
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	target, err := h.resolveAuthenticationRequest(r, interaction.Payload)
	request := target.policy
	if err != nil {
		logPasswordLoginRejection("authentication_request_invalid", err)
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	if !target.acceptsSubject(auth.Subject) {
		logPasswordLoginRejection("subject_policy_rejected", nil)
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	if request.ForceMFA {
		if h.passkeys != nil {
			user, err := h.identity.UserBySubject(r.Context(), auth.Subject)
			if err != nil {
				http.Error(w, "Invalid login request", http.StatusUnauthorized)
				return
			}
			rcr, code, exp, err := h.passkeys.BeginMFALogin(r.Context(), auth.Subject, user.Username, form.interaction, session.ID)
			if err == nil {
				challenge := passkeyStartResponse{Code: code, RCR: rcr, Exp: exp.UTC()}
				if strings.Contains(r.Header.Get("Accept"), "text/html") {
					theme, themeErr := h.resolveThemeURL(r.Context(), request.ClientID)
					if themeErr != nil {
						http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
						return
					}
					h.renderAuthenticationPage(w, r, request, loginPageData{ThemeURL: theme, PasskeyChallenge: &challenge})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(challenge)
				return
			}
			// Only confirmed absence of an eligible key permits OTP selection.
			// Corrupt credentials, invalid state and storage failures fail closed.
			if !errors.Is(err, passkey.ErrNotFound) || h.otp == nil || !h.otp.Enabled() {
				if errors.Is(err, passkey.ErrNotFound) || errors.Is(err, passkey.ErrInvalid) {
					http.Error(w, "Invalid login request", http.StatusNotAcceptable)
				} else {
					http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				}
				return
			}
		}
		if h.otp != nil && h.otp.Enabled() {
			lang := ""
			if langHeader := r.Header.Get("Accept-Language"); langHeader != "" {
				lang = parseAcceptLanguage(langHeader)
			}
			// The OTP is keyed by the identity subject but must reach the
			// subject's mailbox: a subject is an opaque identifier, never an
			// address. Without a deliverable address forced MFA fails closed.
			profile, profileErr := h.identity.AccountProfileBySubject(r.Context(), auth.Subject)
			if profileErr != nil || profile.Email == "" {
				http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				return
			}
			expiresAt := time.Now().UTC().Add(5 * time.Minute)
			if err := h.otp.SendOTPForSubject(r.Context(), auth.Subject, profile.Email, lang, expiresAt); err != nil {
				http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				return
			}
			// The binding carries the first-factor generations the password step just
			// proved, so a later password or authentication-mode change makes this
			// continuation ineligible (GA66-OTP-002).
			if err := h.otp.StoreInteraction(session.ID, auth.Subject, form.interaction, auth.PasswordGeneration, auth.AuthenticationGeneration, expiresAt); err != nil {
				http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				return
			}
			h.renderOTPStepUp(w, r, request, http.StatusOK)
			return
		}
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	// A due timing sample is batched directly into CompletePasswordLogin so
	// ordinary password logins do not split into consume + timing + rotate commits.
	if h.policy != nil && policySuccessDue(h.lastPolicySuccessMs.Load(), h.now().UTC().UnixMilli()) {
		mean := h.now().Sub(started).Milliseconds()
		if mean < 1 {
			mean = 1
		}
		if mean > 30000 {
			mean = 30000
		}
		r = r.WithContext(context.WithValue(r.Context(), pendingSuccessMeanKey{}, mean))
	}
	h.completeAuthenticationWithInteraction(w, r, sessionToken, form.interaction, interaction, auth.Subject, "pwd", auth.PasswordGeneration, auth.AuthenticationGeneration, nil)
}

// renderOTPStepUp answers a successful password step of a forced-MFA client
// with the OTP continuation page instead of a JSON body no form can consume.
// The page only collects the code; the OTP verify boundary owns verification,
// the session binding and the interaction consumption.
func (h *Handler) renderOTPStepUp(w http.ResponseWriter, r *http.Request, request oauth.AuthorizationRequest, status int) {
	themeURL, err := h.resolveThemeURL(r.Context(), request.ClientID)
	if err != nil {
		if status == http.StatusUnauthorized {
			http.Error(w, "Invalid OTP", status)
		} else {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		}
		return
	}
	brand, err := h.resolveBranding(r.Context(), request.ClientID)
	if err != nil {
		if status == http.StatusUnauthorized {
			http.Error(w, "Invalid OTP", status)
		} else {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		}
		return
	}
	messages := i18n.MessagesFor(i18n.UILanguageFromRequest(r))
	localizedHTMLHeaders(w, messages.Language)
	// Chromium applies form-action to the code submission and to the callback
	// redirect that follows it. Use only this already-validated request origin.
	w.Header().Set("Content-Security-Policy", authorizationFormCSP(request.RedirectURI))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	issuerURL, _ := url.Parse(h.issuer)
	_ = otpStepUpPage.Execute(w, loginPageData{IssuerPath: strings.TrimRight(issuerURL.Path, "/"), ThemeURL: themeURL, Brand: brand, Status: status, Messages: messages})
}

// FedCMLanding serves the same password authentication and browser-session
// rotation used by OAuth login, without inventing an OAuth client or redirect.
// The one-time browser interaction is retained as the replay/concurrency claim
// for this direct account-login surface.
func (h *Handler) FedCMLanding(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	if !h.fedcmEnabled {
		http.NotFound(w, r)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "Invalid login request", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodGet:
		h.fedCMGet(w, r)
	case http.MethodPost:
		h.fedCMPost(w, r)
	default:
		methodNotAllowed(w, http.MethodGet+", "+http.MethodPost)
	}
}

func (h *Handler) fedCMGet(w http.ResponseWriter, r *http.Request) {
	initial, initialToken, initialOK := h.sessionReadOnly(r)
	if initialOK && initial.Authenticated() {
		if _, err := h.identity.UserBySubject(r.Context(), initial.Subject); initial.PeerIP == "" || err != nil || h.fedcmForceMFA && initial.AuthenticationMethod != "mfa" {
			http.Error(w, "Invalid login request", http.StatusForbidden)
			return
		}
		if err := h.setFedCMSessionCookie(w, initialToken, initial.ExpiresAt); err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		h.writeFedCMSuccess(w, r)
		return
	}
	peerIP, ok := h.resolvePeerIP(r)
	if !ok || peerIP == "" {
		http.Error(w, "Invalid login request", http.StatusBadRequest)
		return
	}
	requestID, err := newFedCMRequestID()
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	var (
		session     browser.IssuedSession
		interaction browser.IssuedAuthorizationInteraction
	)
	if initialOK && !initial.Authenticated() && initial.PeerIP != "" {
		session = browser.IssuedSession{Session: initial, Token: initialToken}
		interaction, err = h.browser.CreateAuthorizationInteractionForInitSession(r.Context(), session.Token, peerIP, requestID, []byte(fedCMLandingPayload), h.now().Add(interactionLifetime))
		if err == nil && interaction.ExpiresAt.After(session.ExpiresAt) {
			session.ExpiresAt = interaction.ExpiresAt
		}
	} else {
		session, interaction, err = h.browser.CreateInitSessionWithAuthorizationInteraction(r.Context(), peerIP, requestID, []byte(fedCMLandingPayload), h.now().Add(interactionLifetime))
	}
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	csrf, err := browser.DeriveCSRFToken(session.Token)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	cookie, err := browser.SessionCookie(h.issuer, session.Token, session.ExpiresAt)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, cookie)
	if err := h.setBrowserIDCookie(w, r); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	themeURL, err := h.resolveThemeURL(r.Context(), "")
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	messages := i18n.MessagesFor(i18n.UILanguageFromRequest(r))
	localizedHTMLHeaders(w, messages.Language)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	brand, err := h.resolveBranding(r.Context(), "")
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	issuerURL, _ := url.Parse(h.issuer)
	if err := fedCMLandingPage.Execute(w, fedCMLandingPageData{IssuerPath: strings.TrimRight(issuerURL.Path, "/"), Interaction: interaction.Token, CSRFToken: csrf, ThemeURL: themeURL, Brand: brand, Messages: messages}); err != nil {
		return
	}
}

type loginPageData struct {
	ManagementLogin                             bool
	RecoveryPage, RegistrationPage              bool
	Brand                                       LoginBranding
	BrandTitle, BrandDescription, BrandButton   string
	UsernameValue                               string
	PasskeyChallenge                            *passkeyStartResponse
	Status                                      int
	Action, CSRFToken, Intro, IntroKey          string
	ClientID, Interaction, ThemeURL, IssuerPath string
	Providers                                   []UpstreamProvider
	PasskeyLogin                                bool
	PasskeyNonce                                string
	i18n.Messages
}

type fedCMLandingPageData struct {
	IssuerPath                       string
	Interaction, CSRFToken, ThemeURL string
	Brand                            LoginBranding
	i18n.Messages
}

type fedCMSuccessPageData struct {
	IssuerPath string
	ThemeURL   string
	Brand      LoginBranding
	i18n.Messages
}

func newFedCMRequestID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "fedcm:" + base64.RawURLEncoding.EncodeToString(raw), nil
}

func generateNonce() (string, error) {
	raw := make([]byte, nonceLen)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (h *Handler) fedCMPost(w http.ResponseWriter, r *http.Request) {
	if crossSite(r.Header.Values("Sec-Fetch-Site")) || !sameIssuerOrigin(r, h.issuer) {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	form, err := parseFedCMLandingForm(w, r)
	if err != nil {
		http.Error(w, "Invalid login request", http.StatusBadRequest)
		return
	}
	session, sessionToken, ok := h.session(r)
	if !ok || session.Authenticated() || session.PeerIP == "" || browser.ValidateCSRFToken(sessionToken, form.csrfToken) != nil {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	auth, peerIP, started, ok := h.authenticatePassword(w, r, form.username, form.password)
	if !ok {
		return
	}
	if h.fedcmForceMFA {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	interaction, err := h.browser.ConsumeAuthorizationInteraction(r.Context(), sessionToken, form.interaction)
	if err != nil || string(interaction.Payload) != fedCMLandingPayload {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	if err := h.recordSuccessfulAuthentication(r.Context(), peerIP, h.now().Sub(started), nil); err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	if _, err := h.rotateBrowserSession(w, r, sessionToken, auth.Subject, "pwd", peerIP, auth.PasswordGeneration, auth.AuthenticationGeneration); err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	h.writeFedCMSuccess(w, r)
}

func (h *Handler) writeFedCMSuccess(w http.ResponseWriter, r *http.Request) {
	themeURL, err := h.resolveThemeURL(r.Context(), "")
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	messages := i18n.MessagesFor(i18n.UILanguageFromRequest(r))
	localizedHTMLHeaders(w, messages.Language)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	brand, err := h.resolveBranding(r.Context(), "")
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	issuerURL, _ := url.Parse(h.issuer)
	_ = fedCMSuccessPage.Execute(w, fedCMSuccessPageData{IssuerPath: strings.TrimRight(issuerURL.Path, "/"), ThemeURL: themeURL, Brand: brand, Messages: messages})
}

type fedCMLandingForm struct{ interaction, username, password, csrfToken string }

func parseFedCMLandingForm(w http.ResponseWriter, r *http.Request) (fedCMLandingForm, error) {
	if len(r.Header.Values("Content-Type")) != 1 {
		return fedCMLandingForm{}, errors.New("invalid content type")
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return fedCMLandingForm{}, errors.New("invalid content type")
	}
	r.Body = http.MaxBytesReader(w, r.Body, formLimit)
	if err := r.ParseForm(); err != nil || len(r.PostForm) != 5 {
		return fedCMLandingForm{}, errors.New("invalid form")
	}
	fedCM, ok := r.PostForm["fedcm"]
	if !ok || len(fedCM) != 1 || fedCM[0] != "1" {
		return fedCMLandingForm{}, errors.New("invalid form marker")
	}
	form := fedCMLandingForm{}
	for key, target := range map[string]*string{"interaction": &form.interaction, "username": &form.username, "password": &form.password, "csrf_token": &form.csrfToken} {
		values, ok := r.PostForm[key]
		if !ok || len(values) != 1 || values[0] == "" {
			return fedCMLandingForm{}, errors.New("invalid form field")
		}
		*target = values[0]
	}
	if !utf8.ValidString(form.password) || utf8.RuneCountInString(form.password) > 256 {
		return fedCMLandingForm{}, errors.New("invalid password")
	}
	return form, nil
}

func sameIssuerOrigin(r *http.Request, issuer string) bool {
	values := r.Header.Values("Origin")
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 || values[0] == "" {
		return false
	}
	if values[0] == "null" {
		// Native forms under no-referrer suppress Origin. Require browser-owned
		// same-origin Fetch Metadata as well as the caller's existing CSRF guard.
		var protection http.CrossOriginProtection
		return len(r.Header.Values("Sec-Fetch-Site")) == 1 && r.Header.Get("Sec-Fetch-Site") == "same-origin" && protection.Check(r) == nil
	}
	origin, err := url.Parse(values[0])
	if err != nil || origin.Scheme == "" || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" || origin.Fragment != "" || origin.Opaque != "" {
		return false
	}
	want, err := url.Parse(issuer)
	if err != nil || want.Scheme == "" || want.Host == "" {
		return false
	}
	return strings.EqualFold(origin.Scheme, want.Scheme) && strings.EqualFold(origin.Hostname(), want.Hostname()) && originPort(origin) == originPort(want)
}

func originPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

func (h *Handler) authenticatePassword(w http.ResponseWriter, r *http.Request, username, password string) (identity.Authentication, string, time.Time, bool) {
	if h.lockdown != nil {
		locked, reason, until, lockdownErr := h.lockdown.IsLockedDown(r.Context())
		if lockdownErr != nil {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return identity.Authentication{}, "", time.Time{}, false
		}
		if locked {
			isAdmin, adminErr := h.lockdown.IsAdminByUsername(r.Context(), username)
			if adminErr == nil && isAdmin {
				goto checkRateLimit
			}
			w.Header().Set("Content-Type", "application/json")
			if !until.IsZero() {
				seconds := int(time.Until(until).Seconds())
				if seconds < 1 {
					seconds = 1
				}
				w.Header().Set("Retry-After", strconv.Itoa(seconds))
			}
			if reason == "" {
				reason = "system is in lockdown mode"
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "service_unavailable", "message": reason})
			return identity.Authentication{}, "", time.Time{}, false
		}
	}
checkRateLimit:
	peerIP, valid := h.resolvePeerIP(r)
	if !valid || peerIP == "" {
		http.Error(w, "Invalid login request", http.StatusBadRequest)
		return identity.Authentication{}, "", time.Time{}, false
	}
	if h.policy != nil {
		checkStart := time.Now()
		status, err := h.policy.Check(r.Context(), peerIP, h.now().UTC())
		h.recordAuthStage(r.Context(), metrics.AuthStagePolicyCheck, checkStart)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return identity.Authentication{}, "", time.Time{}, false
		}
		if !status.BlockedUntil.IsZero() {
			setRetryAfter(w, h.now, status.BlockedUntil)
			if h.renderServiceLoginFailure(w, r, http.StatusTooManyRequests) {
				return identity.Authentication{}, "", time.Time{}, false
			}
			writeBlocked(w, h.now, status.BlockedUntil)
			return identity.Authentication{}, "", time.Time{}, false
		}
		allowStart := time.Now()
		allowed, err := h.policy.Allow(r.Context(), peerIP, h.now().UTC())
		h.recordAuthStage(r.Context(), metrics.AuthStagePolicyAllow, allowStart)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return identity.Authentication{}, "", time.Time{}, false
		}
		if !allowed {
			until := h.now().Add(loginpolicy.DefaultAttemptWindow)
			setRetryAfter(w, h.now, until)
			if h.renderServiceLoginFailure(w, r, http.StatusTooManyRequests) {
				return identity.Authentication{}, "", time.Time{}, false
			}
			writeRetryAfter(w, h.now, until)
			return identity.Authentication{}, "", time.Time{}, false
		}
	}
	accountKey := username
	if resolved, resolveErr := h.identity.ResolveCanonicalUsername(r.Context(), username); resolveErr == nil {
		accountKey = resolved
	}
	accountHash := loginpolicy.AccountStuffingDigest(accountKey)
	if h.policy != nil {
		lockStart := time.Now()
		locked, remaining, lockErr := h.policy.CheckAccountLock(r.Context(), accountHash, h.now().UTC())
		h.recordAuthStage(r.Context(), metrics.AuthStagePolicyAccountLock, lockStart)
		if lockErr != nil {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return identity.Authentication{}, "", time.Time{}, false
		}
		if locked {
			seconds := int(remaining.Seconds())
			if seconds < 1 {
				seconds = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
			if h.renderServiceLoginFailure(w, r, http.StatusTooManyRequests) {
				return identity.Authentication{}, "", time.Time{}, false
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "account_locked", "retry_after_seconds": seconds})
			return identity.Authentication{}, "", time.Time{}, false
		}
	}
	started := h.now()
	auth, err := h.identity.Authenticate(r.Context(), username, []byte(password))
	if errors.Is(err, identity.ErrPasswordExpired) {
		if auth.Subject == "" || h.onPasswordExpired == nil || h.onPasswordExpired(r.Context(), auth.Subject) != nil {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return identity.Authentication{}, "", time.Time{}, false
		}
		http.Error(w, "Password reset required", http.StatusForbidden)
		return identity.Authentication{}, "", time.Time{}, false
	}
	if errors.Is(err, identity.ErrInvalidCredentials) {
		if h.metrics != nil {
			h.metrics.AuthFailure()
		}
		if h.policy != nil {
			status, policyErr := h.policy.Failure(r.Context(), peerIP, h.now().UTC())
			if policyErr != nil {
				http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				return identity.Authentication{}, "", time.Time{}, false
			}
			// Account-level accounting is part of the failure outcome, so it is
			// persisted before the punitive delay and before any early return.
			// A caller that disconnects while the delay runs must not drop it.
			if _, _, accountErr := h.policy.RecordAccountFailure(r.Context(), accountHash, peerIP, h.now().UTC()); accountErr != nil {
				http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				return identity.Authentication{}, "", time.Time{}, false
			}
			if !status.BlockedUntil.IsZero() {
				setRetryAfter(w, h.now, status.BlockedUntil)
				if h.renderServiceLoginFailure(w, r, http.StatusTooManyRequests) {
					return identity.Authentication{}, "", time.Time{}, false
				}
				writeBlocked(w, h.now, status.BlockedUntil)
				return identity.Authentication{}, "", time.Time{}, false
			}
			delay := loginpolicy.Delay(status, h.now().Sub(started))
			if delay > 0 {
				if err := h.deadline(w, h.now().Add(delay+failureWriteGrace)); err != nil {
					http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
					return identity.Authentication{}, "", time.Time{}, false
				}
			}
			if err := h.wait(r.Context(), delay); err != nil {
				return identity.Authentication{}, "", time.Time{}, false
			}
		}
		if h.renderServiceLoginFailure(w, r, http.StatusUnauthorized) {
			return identity.Authentication{}, "", time.Time{}, false
		}
		http.Error(w, "Invalid user credentials", http.StatusUnauthorized)
		return identity.Authentication{}, "", time.Time{}, false
	}
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return identity.Authentication{}, "", time.Time{}, false
	}
	if h.onLoginLocation != nil {
		if !security.ValidHeaderText(r.UserAgent()) {
			http.Error(w, "Invalid User-Agent", http.StatusBadRequest)
			return identity.Authentication{}, "", time.Time{}, false
		}
		// Notify on a correct password even when the later MFA step cannot finish.
		if err := h.recordLoginLocation(w, r, auth.Subject, peerIP); err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return identity.Authentication{}, "", time.Time{}, false
		}
	}
	if h.policy != nil {
		h.policy.ClearAccountLock(r.Context(), accountHash)
	}
	return auth, peerIP, started, true
}

func (h *Handler) renderServiceLoginFailure(w http.ResponseWriter, r *http.Request, status int) bool {
	issuerURL, err := url.Parse(h.issuer)
	if err != nil || !strings.Contains(r.Header.Get("Accept"), "text/html") {
		return false
	}
	issuerPath := strings.TrimRight(issuerURL.Path, "/")
	isAccountLogin := r.URL.Path == "/account/login"
	isDeviceLogin := r.URL.Path == "/oidc/device/login"
	isConnectionLogin := r.URL.Path == "/account/connection-login"
	isApprovalLogin := isAccountLogin || isDeviceLogin || isConnectionLogin
	if r.URL.Path != "/auth/login" && !isApprovalLogin {
		return false
	}
	session, sessionToken, ok := h.session(r)
	if !ok || session.Authenticated() {
		return false
	}
	if isApprovalLogin && browser.ValidateCSRFToken(sessionToken, r.PostForm.Get("csrf_token")) != nil {
		return false
	}
	interaction, err := h.browser.LoadAuthorizationInteractionReadOnly(r.Context(), sessionToken, r.PostForm.Get("interaction"))
	if err != nil {
		return false
	}
	target, err := h.resolveAuthenticationRequest(r, interaction.Payload)
	if err != nil || (!isApprovalLogin && target.original == nil) ||
		(isAccountLogin && (target.approval == nil || !target.approval.Account)) ||
		(isDeviceLogin && (target.approval == nil || target.approval.DeviceCode == nil)) ||
		(isConnectionLogin && (target.approval == nil || target.approval.HandoffID == "")) {
		return false
	}
	brandID := target.policy.ClientID
	if isApprovalLogin {
		brandID = ""
	}
	theme := ""
	if !isAccountLogin {
		var themeErr error
		theme, themeErr = h.resolveThemeURL(r.Context(), brandID)
		if themeErr != nil {
			return false
		}
	}
	// The failed POST must not let idp_hint turn this retry page into a redirect.
	pageRequest := r.Clone(r.Context())
	pageURL := *r.URL
	pageURL.RawQuery, pageURL.ForceQuery = "", false
	pageRequest.URL = &pageURL
	action, introKey := "", ""
	switch {
	case isAccountLogin:
		action = issuerPath + "/account/login"
		introKey = "Sign in to manage your account."
	case isDeviceLogin:
		action = issuerPath + "/oidc/device/login"
		introKey = "Sign in to review the code from your device. Signing in does not approve it."
	case isConnectionLogin:
		action = issuerPath + "/account/connection-login"
		introKey = "Sign in to review this connection handoff. Signing in does not approve it."
	}
	h.renderAuthenticationPage(w, pageRequest, target.policy, loginPageData{
		Action:   action,
		IntroKey: introKey,
		ClientID: target.policy.ClientID, Interaction: r.PostForm.Get("interaction"), ThemeURL: theme, Status: status,
		CSRFToken:     r.PostForm.Get("csrf_token"),
		UsernameValue: boundedLoginUsername(r.PostForm.Get("username")),
	})
	return true
}

func boundedLoginUsername(username string) string {
	runes := []rune(username)
	if len(runes) > 254 {
		runes = runes[:254]
	}
	return string(runes)
}

// CompleteExternalAuthentication completes an already-verified upstream
// authentication. The adapter supplies the raw init-session token and the
// persisted interaction digest; it cannot choose the authentication method.
func (h *Handler) CompleteExternalAuthentication(w http.ResponseWriter, r *http.Request, sessionToken, interactionDigest, subject string) {
	h.completeExternalAuthentication(w, r, sessionToken, interactionDigest, subject, nil)
}

// CompleteUpstreamAuthentication completes an already-verified upstream
// authentication and atomically binds its replacement browser session to the
// verified upstream session. The binding is stored before a cookie or
// authorization code can be emitted, so later upstream logout can revoke it.
func (h *Handler) CompleteUpstreamAuthentication(w http.ResponseWriter, r *http.Request, sessionToken, interactionDigest, subject string, binding *browser.UpstreamSessionBinding) {
	h.completeExternalAuthentication(w, r, sessionToken, interactionDigest, subject, binding)
}

func (h *Handler) completeExternalAuthentication(w http.ResponseWriter, r *http.Request, sessionToken, interactionDigest, subject string, binding *browser.UpstreamSessionBinding) {
	securityHeaders(w)
	peerIP, peerOK := h.resolvePeerIP(r)
	if !peerOK {
		http.Error(w, "Invalid login request", http.StatusBadRequest)
		return
	}
	session, err := h.browser.LoadSessionForPeer(r.Context(), sessionToken, peerIP)
	if err != nil || session.Authenticated() {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	interaction, err := h.browser.LoadAuthorizationInteractionReadOnlyByDigest(r.Context(), sessionToken, interactionDigest)
	if err != nil {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	target, err := h.resolveAuthenticationRequest(r, interaction.Payload)
	request := target.policy
	if err != nil {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	// A fresh nonce binds a transaction, not the time of user authentication.
	// OIDC NumericDate is second-granularity; compare at that same precision.
	if target.approval != nil && target.approval.ParentSessionDigest != "" &&
		(binding == nil || binding.AuthenticationTime <= 0 || binding.AuthenticationTime < session.CreatedAt.Unix() || binding.AuthenticationTime > h.now().Unix()) {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	authMethod := "external"
	if request.ForceMFA {
		if binding == nil || !binding.MFAPassed {
			http.Error(w, "Invalid login request", http.StatusForbidden)
			return
		}
		authMethod = "mfa"
	}
	// Preserve verified upstream MFA even when ForceMFA is not set.
	// The session carries the stronger authentication proof regardless
	// of whether the current authorization request demands it.
	if authMethod == "external" && binding != nil && binding.MFAPassed {
		authMethod = "mfa"
	}
	if _, err := h.identity.UserBySubject(r.Context(), subject); err != nil {
		http.Error(w, "Invalid login request", http.StatusUnauthorized)
		return
	}
	if binding != nil && target.acceptsSubject(subject) && (target.approval == nil || target.approval.ParentSessionDigest == "") {
		pending := &browser.PasswordInteraction{Digest: interactionDigest, RequestID: interaction.RequestID, Payload: interaction.Payload}
		h.completeLoginSession(w, r, sessionToken, subject, authMethod, 0, 0, target, peerIP, nil, binding, pending, target.approval == nil)
		return
	}
	consumed, err := h.consumeAuthenticationRequest(r, target, sessionToken, interactionDigest, subject, peerIP, func(ctx context.Context) (browser.AuthorizationInteraction, error) {
		return h.browser.ConsumeAuthorizationInteractionByDigest(ctx, sessionToken, interactionDigest)
	})
	if err != nil || consumed.RequestID != interaction.RequestID || !bytes.Equal(consumed.Payload, interaction.Payload) {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	// The authorization-code path already checked the subject before it
	// consumed the interaction. Approval continuations keep their second check.
	h.completeLoginSession(w, r, sessionToken, subject, authMethod, 0, 0, target, peerIP, nil, binding, nil, target.approval == nil)
}

// CurrentExternalInitSession returns the cookie bearer token and its canonical
// persisted digest only for a live, unauthenticated session bound to this peer.
func (h *Handler) CurrentExternalInitSession(r *http.Request) (string, string, error) {
	name, err := browser.CookieName(h.issuer)
	if err != nil {
		return "", "", ErrExternalAuthentication
	}
	cookie, err := r.Cookie(name)
	if errors.Is(err, http.ErrNoCookie) {
		return "", "", errors.Join(ErrExternalAuthentication, browser.ErrNotFound)
	}
	if err != nil || cookie.Value == "" {
		return "", "", ErrExternalAuthentication
	}
	peerIP, ok := h.resolvePeerIP(r)
	if !ok {
		return "", "", ErrExternalAuthentication
	}
	session, err := h.browser.LoadSessionReadOnlyForPeer(r.Context(), cookie.Value, peerIP)
	if errors.Is(err, browser.ErrNotFound) || errors.Is(err, browser.ErrExpired) {
		return "", "", errors.Join(ErrExternalAuthentication, err)
	}
	if err != nil || session.Authenticated() {
		return "", "", ErrExternalAuthentication
	}
	return cookie.Value, session.ID, nil
}

// PrepareExternalAuthentication proves that an upstream flow is bound to the
// current live init session without consuming its OAuth interaction.
func (h *Handler) PrepareExternalAuthentication(r *http.Request, rawInteractionToken string) (string, string, string, error) {
	sessionToken, sessionDigest, err := h.CurrentExternalInitSession(r)
	if err != nil {
		return "", "", "", err
	}
	interaction, err := h.browser.LoadAuthorizationInteractionReadOnly(r.Context(), sessionToken, rawInteractionToken)
	if errors.Is(err, browser.ErrNotFound) || errors.Is(err, browser.ErrExpired) {
		return "", "", "", errors.Join(ErrExternalAuthentication, err)
	}
	if err != nil {
		return "", "", "", ErrExternalAuthentication
	}
	_, err = h.resolveAuthenticationRequest(r, interaction.Payload)
	if err != nil {
		return "", "", "", ErrExternalAuthentication
	}
	interactionDigest, err := browser.CanonicalTokenDigest(rawInteractionToken)
	if err != nil {
		return "", "", "", ErrExternalAuthentication
	}
	return sessionToken, sessionDigest, interactionDigest, nil
}

// completeAuthentication is the sole transition from an init browser session
// into an authenticated OAuth browser session. Both password and passkey
// authenticators intentionally use this path.
func (h *Handler) completeAuthentication(w http.ResponseWriter, r *http.Request, sessionToken, interactionToken, subject, authMethod string, onConsumed func() error) {
	digest, err := browser.CanonicalTokenDigest(interactionToken)
	if err != nil {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	h.completeAuthenticationInteraction(w, r, sessionToken, digest, subject, authMethod, onConsumed, func(ctx context.Context) (browser.AuthorizationInteraction, error) {
		return h.browser.LoadAuthorizationInteractionReadOnly(ctx, sessionToken, interactionToken)
	}, func(ctx context.Context) (browser.AuthorizationInteraction, error) {
		return h.browser.ConsumeAuthorizationInteraction(ctx, sessionToken, interactionToken)
	})
}

// completeAuthenticationByDigest completes a ceremony whose authorization
// interaction is known only by its canonical persisted digest, so the raw
// continuation token never enters durable state or the caller (GA66-OTP-003).
func (h *Handler) completeAuthenticationByDigest(w http.ResponseWriter, r *http.Request, sessionToken, interactionDigest, subject, authMethod string, onConsumed func() error) {
	h.completeAuthenticationByDigestWithProof(w, r, sessionToken, interactionDigest, subject, authMethod, 0, 0, onConsumed)
}

func (h *Handler) completeAuthenticationByDigestWithProof(w http.ResponseWriter, r *http.Request, sessionToken, interactionDigest, subject, authMethod string, passwordGeneration, authenticationGeneration int64, onConsumed func() error) {
	h.completeAuthenticationInteractionWithProof(w, r, sessionToken, interactionDigest, subject, authMethod, passwordGeneration, authenticationGeneration, onConsumed, func(ctx context.Context) (browser.AuthorizationInteraction, error) {
		return h.browser.LoadAuthorizationInteractionReadOnlyByDigest(ctx, sessionToken, interactionDigest)
	}, func(ctx context.Context) (browser.AuthorizationInteraction, error) {
		return h.browser.ConsumeAuthorizationInteractionByDigest(ctx, sessionToken, interactionDigest)
	})
}

func (h *Handler) completeAuthenticationInteraction(w http.ResponseWriter, r *http.Request, sessionToken, interactionDigest, subject, authMethod string, onConsumed func() error, load, consume func(context.Context) (browser.AuthorizationInteraction, error)) {
	h.completeAuthenticationInteractionWithProof(w, r, sessionToken, interactionDigest, subject, authMethod, 0, 0, onConsumed, load, consume)
}

func (h *Handler) completeAuthenticationInteractionWithProof(w http.ResponseWriter, r *http.Request, sessionToken, interactionDigest, subject, authMethod string, passwordGeneration, authenticationGeneration int64, onConsumed func() error, load, consume func(context.Context) (browser.AuthorizationInteraction, error)) {
	peerIP, peerOK := h.resolvePeerIP(r)
	if !peerOK {
		http.Error(w, "Invalid login request", http.StatusBadRequest)
		return
	}
	interaction, err := load(r.Context())
	if err != nil {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	h.finishAuthentication(w, r, sessionToken, interactionDigest, subject, authMethod, passwordGeneration, authenticationGeneration, onConsumed, consume, peerIP, interaction)
}

// completeAuthenticationWithInteraction completes an account login from an
// interaction already loaded in the same request. The loaded snapshot is reused,
// but the authorization request is re-resolved fresh at the original gate so a
// concurrent client/ForceMFA change is fenced before the one-time interaction is
// consumed and the session is rotated.
func (h *Handler) completeAuthenticationWithInteraction(w http.ResponseWriter, r *http.Request, sessionToken, interactionToken string, interaction browser.AuthorizationInteraction, subject, authMethod string, passwordGeneration, authenticationGeneration int64, onConsumed func() error) {
	peerIP, peerOK := h.resolvePeerIP(r)
	if !peerOK {
		http.Error(w, "Invalid login request", http.StatusBadRequest)
		return
	}
	digest, err := browser.CanonicalTokenDigest(interactionToken)
	if err != nil {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	consume := func(ctx context.Context) (browser.AuthorizationInteraction, error) {
		return h.browser.ConsumeAuthorizationInteraction(ctx, sessionToken, interactionToken)
	}
	h.finishAuthentication(w, r, sessionToken, digest, subject, authMethod, passwordGeneration, authenticationGeneration, onConsumed, consume, peerIP, interaction)
}

type pendingSuccessMeanKey struct{}

// finishAuthentication re-resolves the current authorization request from the
// loaded interaction, enforces the ForceMFA gate, consumes the one-time
// interaction atomically, and rotates the session only after every fence passes.
func (h *Handler) finishAuthentication(w http.ResponseWriter, r *http.Request, sessionToken, interactionDigest, subject, authMethod string, passwordGeneration, authenticationGeneration int64, onConsumed func() error, consume func(context.Context) (browser.AuthorizationInteraction, error), peerIP string, interaction browser.AuthorizationInteraction) {
	target, err := h.resolveAuthenticationRequest(r, interaction.Payload)
	if err != nil || (target.policy.ForceMFA && authMethod != "mfa") {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	// Only ordinary password proofs without an intervening callback can
	// atomically consume the interaction while rotating the init session.
	if authMethod == "pwd" && passwordGeneration > 0 && authenticationGeneration > 0 && onConsumed == nil && target.acceptsSubject(subject) && (target.approval == nil || target.approval.ParentSessionDigest == "") {
		successMeanMs, _ := r.Context().Value(pendingSuccessMeanKey{}).(int64)
		pending := &browser.PasswordInteraction{Digest: interactionDigest, RequestID: interaction.RequestID, Payload: interaction.Payload, SuccessMeanMs: successMeanMs}
		// Authenticate revalidated the subject after hashing. CompletePasswordLogin
		// checks activity and both generations again in the guarded insert.
		h.completeLoginSession(w, r, sessionToken, subject, authMethod, passwordGeneration, authenticationGeneration, target, peerIP, nil, nil, pending, true)
		return
	}
	consumeStart := time.Now()
	consumed, err := h.consumeAuthenticationRequest(r, target, sessionToken, interactionDigest, subject, peerIP, consume)
	h.recordAuthStage(r.Context(), metrics.AuthStageInteractionConsume, consumeStart)
	if err != nil || consumed.RequestID != interaction.RequestID || !bytes.Equal(consumed.Payload, interaction.Payload) {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	h.completeLoginSession(w, r, sessionToken, subject, authMethod, passwordGeneration, authenticationGeneration, target, peerIP, onConsumed, nil, nil, false)
}

// completeBrowserAuthentication performs the shared post-proof transition.
// The interaction is already consumed unless pending is supplied for atomic rotation.
func (h *Handler) completeBrowserAuthentication(w http.ResponseWriter, r *http.Request, sessionToken, subject, authMethod, peerIP string, passwordGeneration, authenticationGeneration int64, parentDigest string, onConsumed func() error, binding *browser.UpstreamSessionBinding, pending *browser.PasswordInteraction, subjectVerified bool) (browser.IssuedSession, bool) {
	if h.lockdown != nil {
		locked, _, _, lockdownErr := h.lockdown.IsLockedDown(r.Context())
		if lockdownErr != nil {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return browser.IssuedSession{}, false
		}
		if locked {
			isAdmin, adminErr := h.lockdown.IsAdmin(r.Context(), subject)
			if adminErr != nil || !isAdmin {
				http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				return browser.IssuedSession{}, false
			}
		}
	}
	if onConsumed != nil {
		if err := onConsumed(); err != nil {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return browser.IssuedSession{}, false
		}
	}
	newSession, err := h.rotateBrowserSessionWithParent(w, r, sessionToken, subject, authMethod, peerIP, passwordGeneration, authenticationGeneration, parentDigest, binding, pending, subjectVerified)
	if err != nil {
		if pending != nil && errors.Is(err, browser.ErrNotFound) {
			http.Error(w, "Invalid login request", http.StatusForbidden)
			return browser.IssuedSession{}, false
		}
		if errors.Is(err, errLoginLocation) {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return browser.IssuedSession{}, false
		}
		if errors.Is(err, identity.ErrInvalidUserAgent) {
			http.Error(w, "Invalid User-Agent", http.StatusBadRequest)
			return browser.IssuedSession{}, false
		}
		if errors.Is(err, identity.ErrInactiveSubject) || errors.Is(err, identity.ErrInvalidSubject) {
			http.Error(w, "Invalid login request", http.StatusUnauthorized)
			return browser.IssuedSession{}, false
		}
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return browser.IssuedSession{}, false
	}
	if pending != nil {
		h.recordAuthStage(r.Context(), metrics.AuthStageInteractionConsume, time.Now())
		if binding == nil && h.policy != nil {
			if pending.SuccessMeanMs > 0 {
				h.lastPolicySuccessMs.Store(h.now().UTC().UnixMilli())
			}
			// Keep policy-success stage series complete on the atomic
			// CompletePasswordLogin fast path.
			h.recordAuthStage(r.Context(), metrics.AuthStagePolicySuccess, time.Now())
		}
	}
	if h.metrics != nil {
		h.metrics.AuthSuccess()
	}
	return newSession, true
}

func (h *Handler) completeLoginSession(w http.ResponseWriter, r *http.Request, sessionToken, subject, authMethod string, passwordGeneration, authenticationGeneration int64, target authenticationRequest, peerIP string, onConsumed func() error, binding *browser.UpstreamSessionBinding, pending *browser.PasswordInteraction, subjectVerified bool) {
	parentDigest := ""
	if target.approval != nil {
		parentDigest = target.approval.ParentSessionDigest
	}
	// ponytail: a failed code issuance consumes this interaction; restart authorize rather than risking duplicate codes.
	newSession, ok := h.completeBrowserAuthentication(w, r, sessionToken, subject, authMethod, peerIP, passwordGeneration, authenticationGeneration, parentDigest, onConsumed, binding, pending, subjectVerified)
	if !ok {
		return
	}
	original, request := target.original, target.policy
	needs, checkErr := h.needsProfileUpdate(r, subject, request.ClientID)
	if checkErr != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	if needs {
		if target.approval != nil {
			saved := *target.approval
			saved.ExpectedSubject, saved.ParentSessionDigest = "", ""
			saved.ProfileSubject = subject
			payload, err := json.Marshal(saved)
			requestID, idErr := randomDeviceLoginID()
			if err != nil || idErr != nil {
				http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				return
			}
			h.createProfileInteractionPayload(w, r, newSession.Token, requestID, payload)
		} else {
			h.createProfileInteraction(w, r, newSession.Token, request.RequestID, newSession.Session, original.URL.RequestURI())
		}
		return
	}
	if target.approval == nil {
		needsConsent, consentErr := h.consentNeeded(r.Context(), subject, request)
		if consentErr != nil {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		if needsConsent {
			h.createConsentInteraction(w, r, newSession.Token, request.RequestID, original.URL.RequestURI())
			return
		}
	}
	if target.approval != nil {
		h.redirectApproval(w, target.approval)
		return
	}
	issueStart := time.Now()
	h.oauth.CompleteAuthorizationWithSession(w, original, subject, request.RequestedScopes, newSession.CreatedAt, newSession.ID, newSession.AuthenticationMethod)
	h.recordAuthStage(r.Context(), metrics.AuthStageOAuthIssue, issueStart)
}

// rotateBrowserSession is the common post-authentication browser transition.
// Callers must consume any one-time challenge before invoking it. Rotation
// retires the old session and preserves the peer binding.
func (h *Handler) rotateBrowserSession(w http.ResponseWriter, r *http.Request, sessionToken, subject, authMethod, peerIP string, passwordGeneration, authenticationGeneration int64) (browser.IssuedSession, error) {
	return h.rotateBrowserSessionWithBinding(w, r, sessionToken, subject, authMethod, peerIP, passwordGeneration, authenticationGeneration, nil)
}

func (h *Handler) rotateBrowserSessionWithBinding(w http.ResponseWriter, r *http.Request, sessionToken, subject, authMethod, peerIP string, passwordGeneration, authenticationGeneration int64, binding *browser.UpstreamSessionBinding) (browser.IssuedSession, error) {
	return h.rotateBrowserSessionWithParent(w, r, sessionToken, subject, authMethod, peerIP, passwordGeneration, authenticationGeneration, "", binding, nil, false)
}

func (h *Handler) rotateBrowserSessionWithParent(w http.ResponseWriter, r *http.Request, sessionToken, subject, authMethod, peerIP string, passwordGeneration, authenticationGeneration int64, parentDigest string, binding *browser.UpstreamSessionBinding, pending *browser.PasswordInteraction, subjectVerified bool) (browser.IssuedSession, error) {
	rotateStart := time.Now()
	defer h.recordAuthStage(r.Context(), metrics.AuthStageSessionRotate, rotateStart)
	hasPasswordProof := passwordGeneration != 0 || authenticationGeneration != 0
	if hasPasswordProof && (passwordGeneration < 1 || authenticationGeneration < 1) {
		return browser.IssuedSession{}, errors.New("password session requires authentication generations")
	}
	if hasPasswordProof && authMethod != "pwd" && authMethod != "mfa" {
		return browser.IssuedSession{}, errors.New("password proof is invalid for authentication method")
	}
	if hasPasswordProof && binding != nil {
		return browser.IssuedSession{}, errors.New("password proof cannot use an upstream session binding")
	}
	if authMethod == "pwd" && !hasPasswordProof {
		return browser.IssuedSession{}, errors.New("password session requires authentication generations")
	}
	if h.onLoginLocation != nil && (authMethod == "webauthn" || authMethod == "mfa") && !security.ValidHeaderText(r.UserAgent()) {
		return browser.IssuedSession{}, identity.ErrInvalidUserAgent
	}
	if !subjectVerified {
		if _, err := h.identity.UserBySubject(r.Context(), subject); err != nil {
			return browser.IssuedSession{}, err
		}
	}
	if authMethod != "pwd" {
		if err := h.recordLoginLocation(w, r, subject, peerIP); err != nil {
			return browser.IssuedSession{}, err
		}
	}
	var (
		newSession browser.IssuedSession
		err        error
		combined   bool
	)
	if parentDigest != "" {
		if hasPasswordProof {
			if authMethod != "mfa" {
				return browser.IssuedSession{}, errors.New("password proof reauthentication requires mfa")
			}
			newSession, err = h.browser.CreateReauthenticatedPasswordMFASession(r.Context(), subject, passwordGeneration, authenticationGeneration, h.now().Add(sessionLifetime), peerIP, parentDigest)
		} else {
			newSession, err = h.browser.CreateReauthenticatedSession(r.Context(), subject, authMethod, h.now().Add(sessionLifetime), peerIP, parentDigest, binding)
		}
	} else if binding != nil {
		if authMethod != "external" && authMethod != "mfa" {
			return browser.IssuedSession{}, errors.New("upstream binding requires external or mfa authentication")
		}
		if pending != nil {
			newSession, err = h.browser.CompleteUpstreamLoginWithInteraction(r.Context(), subject, *binding, authMethod, h.now().Add(sessionLifetime), peerIP, sessionToken, *pending)
		} else {
			newSession, err = h.browser.CompleteUpstreamLogin(r.Context(), subject, *binding, authMethod, h.now().Add(sessionLifetime), peerIP, sessionToken)
		}
		combined = true
	} else if pending != nil {
		newSession, err = h.browser.CompletePasswordLogin(r.Context(), subject, passwordGeneration, authenticationGeneration, h.now().Add(sessionLifetime), peerIP, sessionToken, *pending)
		combined = true
	} else if authMethod == "pwd" {
		newSession, err = h.browser.CreatePasswordSession(r.Context(), subject, authMethod, passwordGeneration, authenticationGeneration, h.now().Add(sessionLifetime), peerIP, sessionToken)
		combined = true
	} else if authMethod == "mfa" && hasPasswordProof {
		newSession, err = h.browser.CreatePasswordMFASession(r.Context(), subject, passwordGeneration, authenticationGeneration, h.now().Add(sessionLifetime), peerIP, sessionToken)
		combined = true
	} else {
		newSession, err = h.browser.CreateSession(r.Context(), subject, authMethod, h.now().Add(sessionLifetime), peerIP)
	}
	if err != nil {
		return browser.IssuedSession{}, err
	}
	if !combined {
		if err := h.identity.RecordLoginForSession(r.Context(), subject, newSession.ID); err != nil {
			// The replacement must not become usable if bookkeeping cannot prove
			// that it belongs to the active authenticated session.
			_ = h.browser.RevokeSessionID(r.Context(), newSession.ID)
			return browser.IssuedSession{}, err
		}
		if err := h.browser.RevokeSession(r.Context(), sessionToken); err != nil {
			return browser.IssuedSession{}, err
		}
	}
	cookie, err := browser.SessionCookie(h.issuer, newSession.Token, newSession.ExpiresAt)
	if err != nil {
		return browser.IssuedSession{}, err
	}
	fedcmCookie, err := h.fedCMSessionCookie(newSession.Token, newSession.ExpiresAt)
	if err != nil {
		return browser.IssuedSession{}, err
	}
	http.SetCookie(w, cookie)
	if fedcmCookie != nil {
		http.SetCookie(w, fedcmCookie)
	}
	return newSession, nil
}

func (h *Handler) fedCMSessionCookie(token string, expiresAt time.Time) (*http.Cookie, error) {
	if !h.fedcmEnabled {
		return nil, nil
	}
	return browser.FedCMSessionCookie(h.issuer, token, expiresAt)
}

func (h *Handler) setFedCMSessionCookie(w http.ResponseWriter, token string, expiresAt time.Time) error {
	cookie, err := h.fedCMSessionCookie(token, expiresAt)
	if err != nil {
		return err
	}
	if cookie != nil {
		http.SetCookie(w, cookie)
	}
	return nil
}

// WebAuthnStart begins a passkey assertion bound to the current unauthenticated
// browser session and its original OAuth authorization interaction.
//
// Two entry points share this endpoint:
//   - Cookie present: normal passwordless passkey login (subject from cookie).
//   - Cookie absent + Username: passkey-only login (subject from
//     LookupPasskeyOnlySubject).  Absent cookie without username, or a
//     tampered/invalid cookie, is rejected—no fallback.
func (h *Handler) WebAuthnStart(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if crossSite(r.Header.Values("Sec-Fetch-Site")) {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	payload, err := decodePasskeyStart(w, r)
	if err != nil || payload.Purpose.Login == "" {
		http.Error(w, "Invalid login request", http.StatusBadRequest)
		return
	}
	if h.passkeys == nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	session, sessionToken, ok := h.session(r)
	if !ok || session.Authenticated() {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}

	_, allowed := h.allowPasskeyLogin(w, r)
	if !allowed {
		return
	}

	// Parse/validate the passkey cookie BEFORE interaction validation so that
	// a present-but-invalid cookie always yields 401 (not a different error
	// from interaction or OAuth validation). The DB lookup for the cookie
	// subject is deferred until after interaction validation.
	var (
		cookieSubject string
		fresh         bool
		discoverable  bool
	)
	cookie, cookieErr := r.Cookie(h.passkeyCookieName())
	switch {
	case cookieErr == nil && cookie.Value != "":
		// Cookie present: parse cryptographic cookie. If tampered/invalid,
		// reject 401 immediately—never fall through to username lookup.
		cookieSubject, err = h.passkeys.SubjectFromCookie(cookie.Value)
		if err != nil {
			http.Error(w, "Invalid login request", http.StatusUnauthorized)
			return
		}
		if payload.Username != "" {
			fresh = true
		}

	case errors.Is(cookieErr, http.ErrNoCookie):
		// Absent cookie: a username selects the fresh passkey-only lookup.
		// Without one, start a discoverable (username-less) assertion.
		if payload.Username == "" {
			discoverable = true
		} else {
			fresh = true
		}

	default:
		// Present but empty or unreadable cookie: always reject.
		http.Error(w, "Invalid login request", http.StatusUnauthorized)
		return
	}

	// Validate the live init session against the original OAuth request
	// before issuing any WebAuthn challenge.
	interaction, err := h.browser.LoadAuthorizationInteractionReadOnly(r.Context(), sessionToken, payload.Purpose.Login)
	if err != nil {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	target, err := h.resolveAuthenticationRequest(r, interaction.Payload)
	request := target.policy
	if err != nil {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	if discoverable {
		rcr, code, exp, discoverErr := h.passkeys.BeginDiscoverableLogin(r.Context(), payload.Purpose.Login, session.ID)
		if discoverErr != nil {
			if errors.Is(discoverErr, passkey.ErrInvalid) {
				http.Error(w, "Invalid login request", http.StatusUnauthorized)
				return
			}
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(passkeyStartResponse{Code: code, RCR: rcr, Exp: exp.UTC()})
		return
	}

	// Resolve subject and username. The cookie user DB lookup happens here,
	// after interaction and OAuth validation, to prevent a username oracle.
	var (
		subject  string
		username string
	)
	if fresh {
		subject, username, err = h.identity.LookupPasskeyOnlySubject(r.Context(), payload.Username)
		if err != nil {
			http.Error(w, "Invalid login request", http.StatusUnauthorized)
			return
		}
	} else {
		subject = cookieSubject
		user, userErr := h.identity.UserBySubject(r.Context(), subject)
		if userErr != nil {
			if errors.Is(userErr, identity.ErrInactiveSubject) {
				http.Error(w, "Invalid login request", http.StatusUnauthorized)
				return
			}
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		username = user.Username
	}

	if !target.acceptsSubject(subject) {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	// Fresh passkey-only accounts always require user verification (UV).
	// Use BeginMFALogin for fresh OR when the authorization request forces
	// MFA, avoiding a mode race that relied on BeginLogin auto-upgrade.
	if fresh || request.ForceMFA {
		rcr, code, exp, mfaErr := h.passkeys.BeginMFALogin(r.Context(), subject, username, payload.Purpose.Login, session.ID)
		if mfaErr != nil {
			if errors.Is(mfaErr, passkey.ErrNotFound) || errors.Is(mfaErr, passkey.ErrInvalid) {
				http.Error(w, "Invalid login request", http.StatusUnauthorized)
				return
			}
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(passkeyStartResponse{Code: code, RCR: rcr, Exp: exp.UTC()})
		return
	}
	rcr, code, exp, loginErr := h.passkeys.BeginLogin(r.Context(), subject, username, payload.Purpose.Login, session.ID)
	if loginErr != nil {
		if errors.Is(loginErr, passkey.ErrNotFound) || errors.Is(loginErr, passkey.ErrInvalid) {
			http.Error(w, "Invalid login request", http.StatusUnauthorized)
			return
		}
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(passkeyStartResponse{Code: code, RCR: rcr, Exp: exp.UTC()})
}

// WebAuthnFinish validates an assertion then follows the exact same browser
// session rotation and OAuth completion transition as password login.
func (h *Handler) WebAuthnFinish(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if crossSite(r.Header.Values("Sec-Fetch-Site")) {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	payload, err := decodePasskeyFinish(w, r)
	if err != nil || payload.Code == "" || payload.Data == "" {
		http.Error(w, "Invalid login request", http.StatusBadRequest)
		return
	}
	if h.passkeys == nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	session, sessionToken, ok := h.session(r)
	if !ok || session.Authenticated() {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	peerIP, allowed := h.allowPasskeyLogin(w, r)
	if !allowed {
		return
	}
	started := h.now()
	assertionRequest := r.Clone(r.Context())
	assertionRequest.Body = io.NopCloser(bytes.NewBufferString(payload.Data))
	assertionRequest.ContentLength = int64(len(payload.Data))
	assertionRequest.Header.Set("Content-Type", "application/json")
	result, err := h.passkeys.FinishLogin(r.Context(), session.ID, payload.Code, assertionRequest)
	if err != nil || result.Subject == "" || result.InteractionToken == "" {
		h.passkeyFailure(w, r, peerIP)
		return
	}
	if _, err := h.identity.UserBySubject(r.Context(), result.Subject); err != nil {
		h.passkeyFailure(w, r, peerIP)
		return
	}
	if refreshed, err := h.passkeys.PasswordlessCookie(r.Context(), result.Subject); err == nil {
		if cookie, err := h.passwordlessCookie(refreshed); err == nil {
			http.SetCookie(w, cookie)
		}
	}
	h.completeAuthentication(w, r, sessionToken, result.InteractionToken, result.Subject, result.AuthenticationMethod, func() error {
		return h.recordSuccessfulAuthentication(r.Context(), peerIP, h.now().Sub(started), nil)
	})
}

type passkeyStartRequest struct {
	Username string `json:"username,omitempty"`
	Purpose  struct {
		Login string `json:"Login"`
	} `json:"purpose"`
}

type passkeyFinishRequest struct {
	Code string `json:"code"`
	Data string `json:"data"`
}

type passkeyStartResponse struct {
	Code string    `json:"code"`
	RCR  any       `json:"rcr"`
	Exp  time.Time `json:"exp"`
}

type otpVerifyRequest struct {
	Code string `json:"code"`
}

const otpVerifyLimit = 1 << 10

// OTPVerify implements POST /auth/v1/users/otp/verify. It verifies the OTP
// code and completes the login flow if valid.
func (h *Handler) OTPVerify(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if crossSite(r.Header.Values("Sec-Fetch-Site")) {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	if h.otp == nil || !h.otp.Enabled() {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	session, sessionToken, ok := h.session(r)
	if !ok || session.Authenticated() {
		http.Error(w, "Invalid login request", http.StatusForbidden)
		return
	}
	peerIP, allowed := h.allowPasskeyLogin(w, r)
	if !allowed {
		return
	}
	var payload otpVerifyRequest
	if err := decodeOTPVerify(w, r, &payload); err != nil || payload.Code == "" {
		http.Error(w, "Invalid OTP request", http.StatusBadRequest)
		return
	}
	subject, interactionDigest, passwordGeneration, authenticationGeneration, err := h.otp.LoadInteractionWithAuthenticationGenerations(r.Context(), session.ID)
	if err != nil || subject == "" || interactionDigest == "" {
		http.Error(w, "Invalid OTP request", http.StatusUnauthorized)
		return
	}
	if _, err := h.identity.UserBySubject(r.Context(), subject); err != nil {
		http.Error(w, "Invalid login request", http.StatusUnauthorized)
		return
	}
	// Verification consumes the code and the session binding in one replicated
	// transaction, so a verified password-plus-OTP ceremony can never outlive
	// the interaction it authorizes. The loaded digest is compared atomically
	// with the binding, so a password step that replaced the binding after this
	// read fails this stale verification without spending the code or deleting
	// the replacement binding (GA66-OTP-001).
	verified, verifyErr := h.otp.VerifyInteraction(r.Context(), session.ID, subject, interactionDigest, payload.Code)
	if verifyErr != nil || !verified {
		if h.metrics != nil {
			h.metrics.AuthFailure()
		}
		if errors.Is(verifyErr, recovery.ErrOTPInvalid) && h.policy != nil && peerIP != "" {
			_, _ = h.policy.Failure(r.Context(), peerIP, h.now().UTC())
		}
		if !verified && errors.Is(verifyErr, recovery.ErrOTPInvalid) && len(r.Header.Values("Content-Type")) == 1 {
			mediaType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if mediaErr == nil && mediaType == "application/x-www-form-urlencoded" {
				currentSubject, currentDigest, currentPasswordGeneration, currentAuthenticationGeneration, loadErr := h.otp.LoadInteractionWithAuthenticationGenerations(r.Context(), session.ID)
				if loadErr == nil && currentSubject == subject && currentDigest == interactionDigest && currentPasswordGeneration == passwordGeneration && currentAuthenticationGeneration == authenticationGeneration {
					interaction, interactionErr := h.browser.LoadAuthorizationInteractionReadOnlyByDigest(r.Context(), sessionToken, interactionDigest)
					if interactionErr == nil {
						if target, targetErr := h.resolveAuthenticationRequest(r, interaction.Payload); targetErr == nil {
							h.renderOTPStepUp(w, r, target.policy, http.StatusUnauthorized)
							return
						}
					}
				}
			}
		}
		http.Error(w, "Invalid OTP", http.StatusUnauthorized)
		return
	}
	started := h.now()
	// The verified password-plus-OTP ceremony is the same "mfa" authentication
	// method the completion path, the stored session and the amr claim accept.
	// Completion reuses the digest the verified binding proved, so no raw
	// continuation token is needed to consume the interaction.
	h.completeAuthenticationByDigestWithProof(w, r, sessionToken, interactionDigest, subject, "mfa", passwordGeneration, authenticationGeneration, func() error {
		return h.recordSuccessfulAuthentication(r.Context(), peerIP, h.now().Sub(started), nil)
	})
}

func decodePasskeyStart(w http.ResponseWriter, r *http.Request) (passkeyStartRequest, error) {
	var payload passkeyStartRequest
	return payload, decodeStrictJSON(w, r, passkeyStartLimit, &payload)
}

func decodePasskeyFinish(w http.ResponseWriter, r *http.Request) (passkeyFinishRequest, error) {
	ct := r.Header.Get("Content-Type")
	if len(r.Header.Values("Content-Type")) == 1 {
		mediaType, _, err := mime.ParseMediaType(ct)
		if err == nil && mediaType == "application/x-www-form-urlencoded" {
			return decodePasskeyFinishForm(w, r)
		}
	}
	var payload passkeyFinishRequest
	return payload, decodeStrictJSON(w, r, passkeyFinishLimit, &payload)
}

func decodePasskeyFinishForm(w http.ResponseWriter, r *http.Request) (passkeyFinishRequest, error) {
	var payload passkeyFinishRequest
	r.Body = http.MaxBytesReader(w, r.Body, passkeyFinishLimit)
	if err := r.ParseForm(); err != nil {
		return payload, err
	}
	if len(r.PostForm) != len(r.Form) {
		return payload, errors.New("query parameters not allowed")
	}
	code := r.PostForm.Get("code")
	data := r.PostForm.Get("data")
	if code == "" || data == "" {
		return payload, errors.New("missing required fields")
	}
	if len(r.PostForm["code"]) != 1 || len(r.PostForm["data"]) != 1 {
		return payload, errors.New("duplicate fields")
	}
	for key := range r.PostForm {
		if key != "code" && key != "data" {
			return payload, errors.New("unknown field")
		}
	}
	payload.Code = code
	payload.Data = data
	return payload, nil
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, limit int64, target any) error {
	if len(r.Header.Values("Content-Type")) != 1 {
		return errors.New("invalid content type")
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return errors.New("invalid content type")
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	return jsonstrict.DecodeStrict(body, target)
}

// decodeOTPVerify accepts the strict JSON body used by API callers and the
// native form submission used by the rendered OTP step-up page, mirroring the
// passkey finish contract.
func decodeOTPVerify(w http.ResponseWriter, r *http.Request, payload *otpVerifyRequest) error {
	if len(r.Header.Values("Content-Type")) == 1 {
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err == nil && mediaType == "application/x-www-form-urlencoded" {
			return decodeOTPVerifyForm(w, r, payload)
		}
	}
	return decodeStrictJSON(w, r, otpVerifyLimit, payload)
}

func decodeOTPVerifyForm(w http.ResponseWriter, r *http.Request, payload *otpVerifyRequest) error {
	r.Body = http.MaxBytesReader(w, r.Body, otpVerifyLimit)
	if err := r.ParseForm(); err != nil {
		return err
	}
	if len(r.PostForm) != len(r.Form) {
		return errors.New("query parameters not allowed")
	}
	if len(r.PostForm) != 1 || len(r.PostForm["code"]) != 1 {
		return errors.New("invalid OTP form")
	}
	code := r.PostForm.Get("code")
	if code == "" {
		return errors.New("missing code")
	}
	payload.Code = code
	return nil
}

func (h *Handler) allowPasskeyLogin(w http.ResponseWriter, r *http.Request) (string, bool) {
	if h.policy == nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return "", false
	}
	peerIP, valid := h.resolvePeerIP(r)
	if !valid {
		http.Error(w, "Invalid login request", http.StatusBadRequest)
		return "", false
	}
	status, err := h.policy.Check(r.Context(), peerIP, h.now().UTC())
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return "", false
	}
	if !status.BlockedUntil.IsZero() {
		writeBlocked(w, h.now, status.BlockedUntil)
		return "", false
	}
	allowed, err := h.policy.Allow(r.Context(), peerIP, h.now().UTC())
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return "", false
	}
	if !allowed {
		writeRetryAfter(w, h.now, h.now().Add(loginpolicy.DefaultAttemptWindow))
		return "", false
	}
	return peerIP, true
}

func (h *Handler) passkeyFailure(w http.ResponseWriter, r *http.Request, peerIP string) {
	if h.metrics != nil {
		h.metrics.AuthFailure()
	}
	status, err := h.policy.Failure(r.Context(), peerIP, h.now().UTC())
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	if !status.BlockedUntil.IsZero() {
		writeBlocked(w, h.now, status.BlockedUntil)
		return
	}
	http.Error(w, "Invalid login request", http.StatusUnauthorized)
}

func (h *Handler) passkeyCookieName() string {
	issuer, err := url.Parse(h.issuer)
	if err == nil && issuer.Scheme == "https" {
		return "__Host-goauthy-passkey"
	}
	return "goauthy-passkey"
}

func (h *Handler) passwordlessCookie(value string) (*http.Cookie, error) {
	issuer, err := url.Parse(h.issuer)
	if err != nil || issuer.Host == "" || (issuer.Scheme != "http" && issuer.Scheme != "https") {
		return nil, errors.New("invalid issuer")
	}
	return &http.Cookie{Name: h.passkeyCookieName(), Value: value, Path: "/", HttpOnly: true, Secure: issuer.Scheme == "https", SameSite: http.SameSiteLaxMode}, nil
}

// recordAuthStage observes one bounded authentication stage duration using a
// monotonic clock. The stage is a fixed enum and the value is an elapsed
// duration; it is a no-op when no metrics registry is attached. The same
// bounded stage is mirrored onto the request span when the parent context
// carries a recording span, so metrics stay optional.
func (h *Handler) recordAuthStage(ctx context.Context, stage metrics.AuthStage, start time.Time) {
	if h.metrics != nil {
		h.metrics.AuthStageDuration(stage, time.Since(start).Seconds())
		if ctx.Err() != nil {
			h.metrics.AuthStageCanceledCompletion(stage)
		}
	}
	tracing.ObserveAuthStage(ctx, string(stage), start)
}

const policySuccessFlushInterval = 10 * time.Second

func policySuccessDue(last, nowMs int64) bool {
	return last == 0 || nowMs < last || nowMs-last >= policySuccessFlushInterval.Milliseconds()
}

// recordSuccessfulAuthentication is intentionally a no-op for every
// authentication error: outages and Argon work-limit failures must neither
// erase brute-force state nor influence the durable timing floor. Durable
// timing-floor writes are debounced per Handler over policySuccessFlushInterval.
func (h *Handler) recordSuccessfulAuthentication(ctx context.Context, peerIP string, elapsed time.Duration, authErr error) error {
	if authErr != nil || h.policy == nil {
		return authErr
	}
	successStart := time.Now()
	nowMs := h.now().UTC().UnixMilli()
	last := h.lastPolicySuccessMs.Load()
	if !policySuccessDue(last, nowMs) {
		// Record the stage observation on debounced skips so auth-stage metrics stay complete.
		h.recordAuthStage(ctx, metrics.AuthStagePolicySuccess, successStart)
		return nil
	}
	if !h.lastPolicySuccessMs.CompareAndSwap(last, nowMs) {
		h.recordAuthStage(ctx, metrics.AuthStagePolicySuccess, successStart)
		return nil
	}
	successErr := h.policy.Success(ctx, peerIP, elapsed)
	if successErr != nil {
		h.lastPolicySuccessMs.CompareAndSwap(nowMs, last)
	}
	h.recordAuthStage(ctx, metrics.AuthStagePolicySuccess, successStart)
	return successErr
}

func waitContext(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func writeBlocked(w http.ResponseWriter, now func() time.Time, until time.Time) {
	writeRetryAfter(w, now, until)
}

func writeRetryAfter(w http.ResponseWriter, now func() time.Time, until time.Time) {
	setRetryAfter(w, now, until)
	http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
}

func setRetryAfter(w http.ResponseWriter, now func() time.Time, until time.Time) {
	seconds := int(until.Sub(now().UTC()).Seconds())
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
}

func (h *Handler) session(r *http.Request) (browser.Session, string, bool) {
	name, err := browser.CookieName(h.issuer)
	if err != nil {
		return browser.Session{}, "", false
	}
	cookie, err := r.Cookie(name)
	if err != nil || cookie.Value == "" {
		return browser.Session{}, "", false
	}
	peerIP, ok := h.resolvePeerIP(r)
	if !ok {
		return browser.Session{}, "", false
	}
	session, err := h.browser.LoadSessionForPeer(r.Context(), cookie.Value, peerIP)
	if err != nil {
		return browser.Session{}, "", false
	}
	return session, cookie.Value, true
}

func (h *Handler) hasSessionCookie(r *http.Request) bool {
	name, err := browser.CookieName(h.issuer)
	if err != nil {
		return false
	}
	cookie, err := r.Cookie(name)
	return err == nil && cookie.Value != ""
}

func (h *Handler) sessionReadOnly(r *http.Request) (browser.Session, string, bool) {
	name, err := browser.CookieName(h.issuer)
	if err != nil {
		return browser.Session{}, "", false
	}
	cookie, err := r.Cookie(name)
	if err != nil || cookie.Value == "" {
		return browser.Session{}, "", false
	}
	peerIP, ok := h.resolvePeerIP(r)
	if !ok {
		return browser.Session{}, "", false
	}
	session, err := h.browser.LoadSessionReadOnlyForPeer(r.Context(), cookie.Value, peerIP)
	if err != nil {
		return browser.Session{}, "", false
	}
	return session, cookie.Value, true
}

func (h *Handler) originalAuthorizeRequest(r *http.Request, payload []byte) (*http.Request, error) {
	raw := string(payload)
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.IsAbs() || u.Host != "" || u.RawPath != "" || u.Fragment != "" || !strings.HasPrefix(raw, "/") {
		return nil, errors.New("invalid saved authorize request")
	}
	issuer, err := url.Parse(h.issuer)
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(issuer.Path, "/")
	path := u.Path
	if base != "" && strings.HasPrefix(path, base+"/") {
		path = strings.TrimPrefix(path, base)
	}
	if path != authorizePath {
		return nil, errors.New("invalid saved authorize request")
	}
	issuer.Path = base + path
	issuer.RawPath = ""
	issuer.RawQuery = u.RawQuery
	return http.NewRequestWithContext(r.Context(), http.MethodGet, issuer.String(), nil)
}

type loginForm struct{ interaction, username, password string }

func parseLoginForm(w http.ResponseWriter, r *http.Request) (loginForm, error) {
	if len(r.Header.Values("Content-Type")) != 1 {
		return loginForm{}, errors.New("invalid content type")
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return loginForm{}, errors.New("invalid content type")
	}
	r.Body = http.MaxBytesReader(w, r.Body, formLimit)
	if err := r.ParseForm(); err != nil {
		return loginForm{}, err
	}
	if len(r.PostForm) != 3 {
		return loginForm{}, errors.New("unexpected form fields")
	}
	form := loginForm{}
	for key, target := range map[string]*string{"interaction": &form.interaction, "username": &form.username, "password": &form.password} {
		values, ok := r.PostForm[key]
		if !ok || len(values) != 1 || values[0] == "" {
			return loginForm{}, errors.New("invalid form field")
		}
		*target = values[0]
	}
	if !utf8.ValidString(form.password) || utf8.RuneCountInString(form.password) > 256 {
		return loginForm{}, errors.New("invalid password")
	}
	return form, nil
}

func reauthenticate(request oauth.AuthorizationRequest, session browser.Session, now time.Time) bool {
	if request.RequestsAccountSelection() || prompted(request.Prompt, "consent") {
		return true
	}
	return request.MaxAgeSeconds != nil && !session.CreatedAt.Add(time.Duration(*request.MaxAgeSeconds)*time.Second).After(now)
}

func prompted(prompt []string, value string) bool {
	for _, item := range prompt {
		if item == value {
			return true
		}
	}
	return false
}

func crossSite(values []string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), "cross-site") {
			return true
		}
	}
	return false
}

func securityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
}

func localizedHTMLHeaders(w http.ResponseWriter, language string) {
	w.Header().Set("Content-Language", language)
	w.Header().Add("Vary", "Accept-Language")
	w.Header().Add("Vary", "Cookie")
}

func methodNotAllowed(w http.ResponseWriter, allowed string) {
	w.Header().Set("Allow", allowed)
	http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
}

func parseAcceptLanguage(header string) string {
	best := ""
	bestQ := -1.0
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lang := part
		q := 1.0
		if idx := strings.Index(part, ";"); idx >= 0 {
			lang = strings.TrimSpace(part[:idx])
			params := strings.TrimSpace(part[idx+1:])
			if strings.HasPrefix(params, "q=") {
				if val, err := strconv.ParseFloat(params[2:], 64); err == nil {
					q = val
				}
			}
		}
		if q <= bestQ {
			continue
		}
		code := lang
		if idx := strings.IndexByte(lang, '-'); idx >= 0 {
			code = lang[:idx]
		}
		if idx := strings.IndexByte(lang, '_'); idx >= 0 {
			code = lang[:idx]
		}
		switch code {
		case "de", "en", "fr", "ko", "nb", "nl", "ru", "uk", "zh":
			if code == "zh" {
				best = "zh_hans"
			} else {
				best = code
			}
			bestQ = q
		}
	}
	return best
}
