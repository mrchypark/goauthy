package logincollection

import (
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"slices"

	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/ui"
)

var oidcMFAPage = template.Must(template.Must(ui.NewTemplates("table-oidc-mfa")).Parse(`<!doctype html><html lang="{{.Language}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{if eq .Language "ko"}}추가 인증{{else}}Additional authentication{{end}}</title>{{template "goauthy-head" .Base}}</head><body class="auth-page"><main class="auth-panel"><h1>{{if eq .Language "ko"}}추가 인증{{else}}Additional authentication{{end}}</h1><p>{{if eq .Language "ko"}}계속하려면 추가 인증이 필요합니다.{{else}}Additional authentication is required to continue.{{end}}</p>{{if .Passkey}}<button id="verify-passkey" type="button">{{if eq .Language "ko"}}패스키 사용{{else}}Use passkey{{end}}</button>{{end}}{{range .Providers}}<p><a data-slot="button" href="{{.URL}}">{{if eq $.Language "ko"}}{{.Name}}로 계속{{else}}Continue with {{.Name}}{{end}}</a></p>{{end}}<p><a href="{{.Account}}">{{if eq .Language "ko"}}계정 및 패스키 관리{{else}}Manage account and passkeys{{end}}</a></p><p id="mfa-result" role="status"></p></main>{{if .Passkey}}<script nonce="{{.Nonce}}">const b=document.getElementById('verify-passkey'),o=document.getElementById('mfa-result'),d=v=>Uint8Array.from(atob(v.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0)),e=v=>btoa(String.fromCharCode(...new Uint8Array(v))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');b.onclick=async()=>{b.disabled=true;o.textContent='';try{const s=await fetch({{.Start}},{method:'POST',headers:{'X-CSRF-Token':{{.CSRF}}}});if(!s.ok)throw Error({{.Error}});const x=await s.json(),p=x.publicKey;p.challenge=d(p.challenge);for(const c of p.allowCredentials||[])c.id=d(c.id);const c=await navigator.credentials.get({publicKey:p}),r=c.response,q={id:c.id,rawId:e(c.rawId),type:c.type,response:{clientDataJSON:e(r.clientDataJSON),authenticatorData:e(r.authenticatorData),signature:e(r.signature),userHandle:r.userHandle?e(r.userHandle):null},clientExtensionResults:c.getClientExtensionResults()},f=await fetch({{.Finish}},{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':{{.CSRF}},'GoAuthy-WebAuthn-Ceremony':s.headers.get('GoAuthy-WebAuthn-Ceremony')},body:JSON.stringify(q)});if(!f.ok)throw Error({{.Error}});location.assign({{.Return}})}catch(error){o.textContent=error.message||{{.Error}};b.disabled=false}};</script>{{end}}</body></html>`))

func (h *Handler) OIDCMFAPage(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	tableID, token, request, session, ok := h.oidcMFAContext(w, r)
	if !ok {
		return
	}
	definition, err := h.store.PublicDefinition(r.Context(), tableID)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	var credentials []WebAuthnCredential
	if slices.Contains(definition.AuthMethods, "passkey") && h.store.WebAuthnEnabled() {
		credentials, err = h.store.ListWebAuthnCredentials(r.Context(), tableID, session.UserID)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
	}
	trusted := definition
	trusted.ProviderIDs = append([]string(nil), definition.TrustedMFAProviderIDs...)
	providers := h.providerLinks(r.Context(), trusted, nil, "", token)
	for i := range providers {
		providers[i].URL += "&mfa=1"
	}
	nonce := newNonce()
	base := h.basePath(tableID) + "/authorize/mfa?request=" + url.QueryEscape(token)
	language := i18n.UILanguageFromRequest(r)
	errorMessage := "Authentication failed. Try again."
	if language == "ko" {
		errorMessage = "인증에 실패했습니다. 다시 시도하세요."
	}
	data := struct {
		Language, Base, Nonce, Start, Finish, Return, CSRF, Error, Account string
		Passkey                                                            bool
		Providers                                                          []ProviderLink
	}{language, h.issuerPath, nonce, base + "&action=start", base + "&action=finish", h.basePath(tableID) + "/authorize?request=" + url.QueryEscape(token), h.issueCSRF(w, tableID), errorMessage, h.basePath(tableID) + "/account", len(credentials) > 0, providers}
	_ = request
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; connect-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	_ = oidcMFAPage.Execute(w, data)
}

func (h *Handler) OIDCMFAAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !h.sameOriginRequest(r) {
		h.writeStoreError(w, ErrUnauthorized)
		return
	}
	tableID, token, request, session, ok := h.oidcMFAContext(w, r)
	if !ok {
		return
	}
	if !h.cookieCSRFValid(r, tableID) {
		h.writeStoreError(w, ErrUnauthorized)
		return
	}
	if !h.allowAttempt(w, r, false, true) {
		return
	}
	user, err := h.store.UserByID(r.Context(), tableID, session.UserID)
	if err != nil {
		h.writeStoreError(w, ErrUnauthorized)
		return
	}
	switch r.URL.Query().Get("action") {
	case "start":
		options, ceremony, _, err := h.store.BeginWebAuthnMFAStepUp(r.Context(), tableID, user, session.ID, request.ClientID, "oidc_authorize")
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		w.Header().Set(ceremonyHeader, ceremony)
		h.writeJSON(w, http.StatusOK, map[string]any{"publicKey": options.Response})
	case "finish":
		if len(r.Header.Values(ceremonyHeader)) != 1 {
			h.writeStoreError(w, ErrInvalid)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
		if _, err := h.store.FinishWebAuthnMFAStepUp(r.Context(), tableID, user.ID, session.ID, request.ClientID, "oidc_authorize", r.Header.Get(ceremonyHeader), r); err != nil {
			h.writeStoreError(w, err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"verified": true})
	default:
		h.writeStoreError(w, ErrInvalid)
	}
	_ = token
}

func (h *Handler) oidcMFAContext(w http.ResponseWriter, r *http.Request) (string, string, oauth.AuthorizationRequest, OIDCTableSession, bool) {
	tableID := r.PathValue("collection")
	token, binding, ok := h.oidcAuthorizationToken(r, tableID)
	if !ok || h.oidcRequests == nil {
		h.writeStoreError(w, ErrUnauthorized)
		return "", "", oauth.AuthorizationRequest{}, OIDCTableSession{}, false
	}
	auth, err := h.oidcRequests.LoadOIDCAuthorization(r.Context(), token, tableID, binding)
	if err != nil {
		h.writeStoreError(w, ErrUnauthorized)
		return "", "", oauth.AuthorizationRequest{}, OIDCTableSession{}, false
	}
	original, request, err := h.oidcOriginalRequest(r, auth)
	_ = original
	if err != nil || request.UserTableID != tableID {
		h.writeStoreError(w, ErrUnauthorized)
		return "", "", oauth.AuthorizationRequest{}, OIDCTableSession{}, false
	}
	session, ok := h.oidcTableSession(r, tableID)
	if !ok {
		h.writeStoreError(w, ErrUnauthorized)
		return "", "", oauth.AuthorizationRequest{}, OIDCTableSession{}, false
	}
	return tableID, token, request, session, true
}
