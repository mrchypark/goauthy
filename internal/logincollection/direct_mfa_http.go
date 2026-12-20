package logincollection

import (
	"html/template"
	"net/http"
	"slices"

	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/ui"
)

var directMFAPage = template.Must(template.Must(ui.NewTemplates("table-direct-mfa")).Parse(`<!doctype html><html lang="{{.Language}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}}</title>{{template "goauthy-head" .Base}}<link rel="stylesheet" href="{{.Base}}/auth/v1/theme/global.css"></head><body class="auth-page"><main class="auth-panel"><h1>{{.Title}}</h1><p>{{.Message}}</p>{{if .Passkey}}<button data-slot="button" data-variant="primary" id="verify-direct-passkey" type="button">{{.UsePasskey}}</button>{{end}}{{range .Providers}}<p><a data-slot="button" href="{{.URL}}">{{if eq $.Language "ko"}}{{.Name}}로 계속{{else}}Continue with {{.Name}}{{end}}</a></p>{{end}}<p id="direct-mfa-result" role="status"></p><form method="post" action="{{.Logout}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button data-slot="button" data-variant="secondary" type="submit">{{.SignOut}}</button></form></main>{{if .Passkey}}<script nonce="{{.Nonce}}">
const button=document.getElementById('verify-direct-passkey'),result=document.getElementById('direct-mfa-result');
const decode=v=>Uint8Array.from(atob(v.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0)),encode=v=>btoa(String.fromCharCode(...new Uint8Array(v))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
button.onclick=async()=>{button.disabled=true;result.textContent='';try{
 const start=await fetch({{.Start}},{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':{{.CSRF}}},body:JSON.stringify({client_id:'direct_session',purpose:'direct_session'})});if(!start.ok)throw Error({{.Error}});
 const data=await start.json(),options=data.public_key;options.challenge=decode(options.challenge);for(const credential of options.allowCredentials||[])credential.id=decode(credential.id);
 const credential=await navigator.credentials.get({publicKey:options}),response=credential.response;
 const payload={id:credential.id,rawId:encode(credential.rawId),type:credential.type,response:{clientDataJSON:encode(response.clientDataJSON),authenticatorData:encode(response.authenticatorData),signature:encode(response.signature),userHandle:response.userHandle?encode(response.userHandle):null},clientExtensionResults:credential.getClientExtensionResults()};
 const finish=await fetch({{.Finish}},{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':{{.CSRF}},'GoAuthy-WebAuthn-Ceremony':data.ceremony},body:JSON.stringify(payload)});if(!finish.ok)throw Error({{.Error}});location.assign({{.Return}});
}catch(error){result.textContent=error.message||{{.Error}};button.disabled=false;}};
</script>{{end}}</body></html>`))

// renderPendingDirectMFA exposes only enrollment, reauthentication, and step-up.
// The ordinary account and bearer endpoints keep their MFA admission checks.
func (h *Handler) renderPendingDirectMFA(w http.ResponseWriter, r *http.Request, d Definition, user User) {
	h.securityHeaders(w)
	var credentials []WebAuthnCredential
	if h.store.WebAuthnEnabled() && slices.Contains(d.AuthMethods, "passkey") {
		var err error
		credentials, err = h.store.ListWebAuthnCredentials(r.Context(), d.ID, user.ID)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
	}
	language := i18n.UILanguageFromRequest(r)
	title, message, usePasskey, signOut, errorMessage := "Additional authentication", "Verify your identity to continue.", "Use passkey", "Sign out", "Authentication failed. Try again."
	setup := "Confirm your identity, then add a passkey to finish signing in."
	if language == "ko" {
		title = "추가 인증"
		message = "계속하려면 추가 인증이 필요합니다."
		usePasskey = "패스키 사용"
		signOut = "로그아웃"
		errorMessage = "인증에 실패했습니다. 다시 시도하세요."
		setup = "본인 확인 후 패스키를 등록하면 로그인을 완료할 수 있습니다."
	}
	nonce, csrf := newNonce(), h.issueCSRF(w, d.ID)
	if len(credentials) == 0 && slices.Contains(d.AuthMethods, "passkey") && h.store.WebAuthnEnabled() {
		linked := map[string]bool{}
		links, err := h.store.ListExternalLinks(r.Context(), d.ID, user.ID)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		for _, link := range links {
			linked[link.ProviderID] = true
		}
		h.renderPage(w, http.StatusOK, pageData{Brand: h.resolveBrand(r), Collection: d, User: &user, Mode: "account", PendingMFA: true, PendingMFATitle: title, Notice: setup, Action: h.basePath(d.ID) + "/logout", CSRF: csrf, IssuerPath: h.issuerPath, HomeURL: h.issuerPath + "/", Methods: d.AuthMethods, Providers: h.providerLinks(r.Context(), d, linked, "link"), Nonce: nonce, AccountPasskeys: true, EmailOTP: h.store.EmailOTPEnabled() && slices.Contains(d.AuthMethods, "email_otp")})
		return
	}
	trusted := d
	trusted.ProviderIDs = append([]string(nil), d.TrustedMFAProviderIDs...)
	providers := h.providerLinks(r.Context(), trusted, nil, "")
	for i := range providers {
		providers[i].URL += "?mfa=1"
	}
	base := h.basePath(d.ID)
	data := struct {
		Language, Title, Message, UsePasskey, SignOut, Error, Base, Nonce, CSRF, Start, Finish, Return, Logout string
		Passkey                                                                                                bool
		Providers                                                                                              []ProviderLink
	}{language, title, message, usePasskey, signOut, errorMessage, h.issuerPath, nonce, csrf, base + "/webauthn/mfa/start", base + "/webauthn/mfa/finish?client_id=direct_session&purpose=direct_session", base + "/account", base + "/logout", len(credentials) > 0 && h.store.WebAuthnEnabled() && slices.Contains(d.AuthMethods, "passkey"), providers}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Language", language)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; connect-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	_ = directMFAPage.Execute(w, data)
}
