package login

import (
	"bytes"
	"context"
	"errors"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/ui"
)

var consentPage = template.Must(template.Must(ui.NewTemplates("consent")).Parse(`<!doctype html><html lang="{{.Language}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">{{template "goauthy-head" .IssuerPath}}{{if .Brand.FaviconURL}}<link rel="icon" href="{{.Brand.FaviconURL}}">{{end}}<link rel="stylesheet" href="{{.IssuerPath}}/auth/v1/theme/global.css">{{if .ThemeURL}}<link rel="stylesheet" href="{{.ThemeURL}}">{{end}}<title>{{if eq .Language "ko"}}{{.Brand.ScreenText .Language "consent" "title" "접근 권한 검토"}}{{else}}{{.Brand.ScreenText .Language "consent" "title" "Review Access"}}{{end}}</title></head><body class="auth-page"><header class="auth-brand">{{template "goauthy-brand" (dict "Base" "" "LogoURL" .Brand.LogoURL "LogoDarkURL" .Brand.LogoDarkURL "Name" .Brand.Name)}}</header><main class="auth-panel"><p class="auth-eyebrow">{{if eq .Language "ko"}}{{.Brand.ScreenText .Language "consent" "eyebrow" "서비스 연결"}}{{else}}{{.Brand.ScreenText .Language "consent" "eyebrow" "SERVICE CONNECTION"}}{{end}}</p><h1>{{if eq .Language "ko"}}{{.Brand.ScreenText .Language "consent" "title" "접근 권한 검토"}}{{else}}{{.Brand.ScreenText .Language "consent" "title" "Review Access"}}{{end}}</h1>{{if .Error}}<p class="auth-error" role="alert">{{.Error}}</p>{{end}}<p class="auth-intro"><strong>{{.ClientID}}</strong> {{if eq .Language "ko"}}{{.Brand.ScreenText .Language "consent" "description" "앱이 다음 정보에 접근하려고 합니다."}}{{else}}{{.Brand.ScreenText .Language "consent" "description" "is requesting access to the following."}}{{end}}</p>{{if .Host}}<p class="auth-intro">{{if eq .Language "ko"}}응답 위치{{else}}Response address{{end}}: <code>{{.Host}}</code></p>{{end}}<section class="consent-scopes-section" aria-labelledby="consent-scopes"><h2 id="consent-scopes">{{if eq .Language "ko"}}{{.Brand.ScreenText .Language "consent" "scopes_heading" "요청 범위"}}{{else}}{{.Brand.ScreenText .Language "consent" "scopes_heading" "Requested scopes"}}{{end}}</h2><ul class="consent-scopes">{{range .Scopes}}<li>{{template "badge" (dict "Text" . "Variant" "secondary")}}</li>{{end}}</ul></section><form method="post" action=""><input type="hidden" name="interaction" value="{{.Interaction}}"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><input type="hidden" name="decision" value="approve">{{ $allowLabel := "" }}{{if eq .Language "ko"}}{{$allowLabel = .Brand.ScreenText .Language "consent" "button" "접근 허용"}}{{else}}{{$allowLabel = .Brand.ScreenText .Language "consent" "button" "Allow access"}}{{end}}{{template "button" (dict "Label" $allowLabel "Type" "submit")}}</form><form method="post" action=""><input type="hidden" name="interaction" value="{{.Interaction}}"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><input type="hidden" name="decision" value="deny">{{ $denyLabel := "" }}{{if eq .Language "ko"}}{{$denyLabel = .Brand.ScreenText .Language "consent" "secondary_button" "거부"}}{{else}}{{$denyLabel = .Brand.ScreenText .Language "consent" "secondary_button" "Deny"}}{{end}}{{template "button" (dict "Label" $denyLabel "Class" "secondary" "Variant" "secondary" "Type" "submit")}}</form><p><a id="consent-account-link" href="{{.Account}}">{{if eq .Language "ko"}}계정으로 나가기{{else}}Exit to account{{end}}</a></p></main></body></html>`))

type consentPageData struct {
	IssuerPath, Interaction, CSRFToken, ThemeURL string
	ClientID, Host, Error, Language, Account     string
	Brand                                        LoginBranding
	Scopes                                       []string
}

type consentForm struct {
	interaction, csrfToken, decision string
}

// consentNeeded reports whether the pending authorization must show the
// consent screen. prompt=consent always shows it; otherwise only clients in
// the configured consent set without a covering stored grant do.
func (h *Handler) consentNeeded(ctx context.Context, subject string, request oauth.AuthorizationRequest) (bool, error) {
	if prompted(request.Prompt, "consent") {
		return true, nil
	}
	if !h.oauth.ConsentRequired(request.ClientID) {
		return false, nil
	}
	covered, err := h.oauth.ConsentCovers(ctx, subject, request.ClientID, request.RequestedScopes)
	if err != nil {
		return false, err
	}
	return !covered, nil
}

func consentIssuerPath(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return "/auth/consent"
	}
	return strings.TrimRight(u.Path, "/") + "/auth/consent"
}

// createConsentInteraction stores the original authorize URL in a
// session-bound interaction and redirects to the consent screen.
func (h *Handler) createConsentInteraction(w http.ResponseWriter, r *http.Request, sessionToken, requestID, originalURL string) {
	interaction, err := h.browser.CreateAuthorizationInteraction(r.Context(), sessionToken, requestID, []byte(originalURL), h.now().Add(interactionLifetime))
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, consentIssuerPath(h.issuer)+"?interaction="+url.QueryEscape(interaction.Token), http.StatusFound)
}

// Consent handles GET/POST /auth/consent for the login consent continuation.
func (h *Handler) Consent(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	switch r.Method {
	case http.MethodGet:
		h.consentGET(w, r)
	case http.MethodPost:
		h.consentPOST(w, r)
	default:
		methodNotAllowed(w, http.MethodGet+", "+http.MethodPost)
	}
}

func (h *Handler) consentGET(w http.ResponseWriter, r *http.Request) {
	session, sessionToken, ok := h.sessionReadOnly(r)
	if !ok || !session.Authenticated() {
		http.Error(w, "Invalid consent request", http.StatusForbidden)
		return
	}
	values := r.URL.Query()["interaction"]
	if len(values) != 1 || values[0] == "" {
		http.Error(w, "Invalid consent request", http.StatusBadRequest)
		return
	}
	interactionToken := values[0]
	interaction, err := h.browser.LoadAuthorizationInteractionReadOnlyForSession(r.Context(), sessionToken, interactionToken)
	if err != nil {
		http.Error(w, "Invalid consent request", http.StatusForbidden)
		return
	}
	target, err := h.resolveAuthenticationRequest(r, interaction.Payload)
	if err != nil || target.original == nil || target.approval != nil {
		http.Error(w, "Invalid consent request", http.StatusForbidden)
		return
	}
	request := target.policy
	if request.ForceMFA && session.AuthenticationMethod != "mfa" {
		http.Error(w, "Invalid consent request", http.StatusForbidden)
		return
	}
	needed, err := h.consentNeeded(r.Context(), session.Subject, request)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	if !needed {
		// The grant already covers this request. Continue without a second prompt.
		consumed, err := h.browser.ConsumeAuthorizationInteraction(r.Context(), sessionToken, interactionToken)
		if err != nil {
			http.Error(w, "Invalid consent request", http.StatusForbidden)
			return
		}
		resolved := target
		if !bytes.Equal(consumed.Payload, interaction.Payload) {
			resolved, err = h.resolveAuthenticationRequest(r, consumed.Payload)
			if err != nil || resolved.original == nil || resolved.approval != nil {
				http.Error(w, "Invalid consent request", http.StatusForbidden)
				return
			}
		}
		h.oauth.CompleteAuthorizationWithSession(w, resolved.original, session.Subject, resolved.policy.RequestedScopes, session.CreatedAt, session.ID, session.AuthenticationMethod)
		return
	}
	csrf, err := browser.DeriveCSRFToken(sessionToken)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if err := h.renderConsentPage(w, r, request, interactionToken, csrf, ""); err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
	}
}

func (h *Handler) consentPOST(w http.ResponseWriter, r *http.Request) {
	if !sameIssuerOrigin(r, h.issuer) || crossSite(r.Header.Values("Sec-Fetch-Site")) {
		http.Error(w, "Invalid consent request", http.StatusForbidden)
		return
	}
	session, sessionToken, ok := h.sessionReadOnly(r)
	if !ok || !session.Authenticated() {
		http.Error(w, "Invalid consent request", http.StatusForbidden)
		return
	}
	form, err := parseConsentForm(w, r)
	if err != nil {
		http.Error(w, "Invalid consent request", http.StatusBadRequest)
		return
	}
	if err := browser.ValidateCSRFToken(sessionToken, form.csrfToken); err != nil {
		http.Error(w, "Invalid consent request", http.StatusForbidden)
		return
	}
	interaction, err := h.browser.LoadAuthorizationInteractionReadOnlyForSession(r.Context(), sessionToken, form.interaction)
	if err != nil {
		http.Error(w, "Invalid consent request", http.StatusForbidden)
		return
	}
	target, err := h.resolveAuthenticationRequest(r, interaction.Payload)
	if err != nil || target.original == nil || target.approval != nil {
		http.Error(w, "Invalid consent request", http.StatusForbidden)
		return
	}
	request := target.policy
	if request.ForceMFA && session.AuthenticationMethod != "mfa" {
		http.Error(w, "Invalid consent request", http.StatusForbidden)
		return
	}
	if form.decision == "approve" {
		if err := h.oauth.GrantConsent(r.Context(), session.Subject, request.ClientID, request.RequestedScopes); err != nil {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
	}
	consumed, err := h.browser.ConsumeAuthorizationInteraction(r.Context(), sessionToken, form.interaction)
	if err != nil {
		http.Error(w, "Invalid consent request", http.StatusForbidden)
		return
	}
	resolved := target
	if !bytes.Equal(consumed.Payload, interaction.Payload) {
		resolved, err = h.resolveAuthenticationRequest(r, consumed.Payload)
		if err != nil || resolved.original == nil || resolved.approval != nil {
			http.Error(w, "Invalid consent request", http.StatusForbidden)
			return
		}
	}
	if form.decision == "deny" {
		h.oauth.WriteAuthorizationDenied(w, resolved.original)
		return
	}
	h.oauth.CompleteAuthorizationWithSession(w, resolved.original, session.Subject, resolved.policy.RequestedScopes, session.CreatedAt, session.ID, session.AuthenticationMethod)
}

func parseConsentForm(w http.ResponseWriter, r *http.Request) (consentForm, error) {
	if len(r.Header.Values("Content-Type")) != 1 {
		return consentForm{}, errors.New("invalid content type")
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return consentForm{}, errors.New("invalid content type")
	}
	r.Body = http.MaxBytesReader(w, r.Body, formLimit)
	if err := r.ParseForm(); err != nil {
		return consentForm{}, err
	}
	if len(r.PostForm) != 3 {
		return consentForm{}, errors.New("unexpected form fields")
	}
	form := consentForm{}
	for key, target := range map[string]*string{"interaction": &form.interaction, "csrf_token": &form.csrfToken, "decision": &form.decision} {
		values, ok := r.PostForm[key]
		if !ok || len(values) != 1 || values[0] == "" {
			return consentForm{}, errors.New("invalid form field")
		}
		*target = values[0]
	}
	if form.decision != "approve" && form.decision != "deny" {
		return consentForm{}, errors.New("invalid decision")
	}
	return form, nil
}

func (h *Handler) renderConsentPage(w http.ResponseWriter, r *http.Request, request oauth.AuthorizationRequest, interactionToken, csrf, errMsg string) error {
	themeURL, err := h.resolveThemeURL(r.Context(), request.ClientID)
	if err != nil {
		return err
	}
	brand, err := h.resolveBranding(r.Context(), request.ClientID)
	if err != nil {
		return err
	}
	messages := i18n.MessagesFor(i18n.UILanguageFromRequest(r))
	localizedHTMLHeaders(w, messages.Language)
	w.Header().Set("Content-Security-Policy", authorizationFormCSP(request.RedirectURI))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	issuerBase := strings.TrimSuffix(consentIssuerPath(h.issuer), "/auth/consent")
	host := ""
	if u, err := url.Parse(request.RedirectURI); err == nil {
		host = u.Host
	}
	return consentPage.Execute(w, consentPageData{
		IssuerPath:  issuerBase,
		Interaction: interactionToken,
		CSRFToken:   csrf,
		ThemeURL:    themeURL,
		Brand:       brand,
		ClientID:    request.ClientID,
		Host:        host,
		Scopes:      request.RequestedScopes,
		Language:    messages.Language,
		Account:     issuerBase + "/account",
		Error:       errMsg,
	})
}
