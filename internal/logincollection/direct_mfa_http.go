package logincollection

import (
	"html/template"
	"log/slog"
	"net/http"
	"slices"

	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/totp"
	"github.com/mrchypark/goauthy/internal/ui"
)

var directMFAPage = template.Must(template.Must(ui.NewTemplates("table-direct-mfa")).Parse(`<!doctype html><html lang="{{.Language}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}}</title>{{template "goauthy-head" .Base}}<link rel="stylesheet" href="{{.Base}}/auth/v1/theme/global.css"></head><body class="auth-page"><main class="auth-panel"><h1>{{.Title}}</h1><p>{{.Message}}</p>{{if .Notice}}<p role="alert">{{.Notice}}</p>{{end}}{{if .TOTPEnrolled}}<form method="post" action="{{.TOTPAction}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="direct-totp-code">{{if eq .Language "ko"}}인증 앱(TOTP) 6자리 코드{{else}}Authenticator app (TOTP) 6-digit code{{end}}<input data-slot="input" id="direct-totp-code" name="code" type="text" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required></label><button data-slot="button" data-variant="primary" type="submit">{{if eq .Language "ko"}}코드 확인{{else}}Verify code{{end}}</button></form>{{else if .TOTPSetupURL}}<p><a data-slot="button" data-variant="primary" href="{{.TOTPSetupURL}}">{{if eq .Language "ko"}}인증 앱(TOTP) 등록{{else}}Set up authenticator app (TOTP){{end}}</a></p>{{end}}{{if .Passkey}}<button data-slot="button" data-variant="primary" id="verify-direct-passkey" type="button">{{.UsePasskey}}</button>{{end}}{{range .Providers}}<p><a data-slot="button" href="{{.URL}}">{{if eq $.Language "ko"}}{{.Name}}로 계속{{else}}Continue with {{.Name}}{{end}}</a></p>{{end}}<p id="direct-mfa-result" role="status"></p><form method="post" action="{{.Logout}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button data-slot="button" data-variant="secondary" type="submit">{{.SignOut}}</button></form></main>{{if .Passkey}}<script nonce="{{.Nonce}}">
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
	h.renderPendingDirectMFAWithNotice(w, r, d, user, "", http.StatusOK)
}

func (h *Handler) renderPendingDirectMFAWithNotice(w http.ResponseWriter, r *http.Request, d Definition, user User, notice string, status int) {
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
	totpEnabled := slices.Contains(d.AuthMethods, "totp") && h.totp != nil
	var totpEnrolled bool
	if totpEnabled {
		st, stErr := h.totp.Status(r.Context(), totp.TableScope(d.ID), user.ID)
		if stErr != nil {
			slog.Warn("failed to load user-table totp status", "collection_id", d.ID, "error", stErr)
		} else {
			totpEnrolled = st.Enrolled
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
	if len(credentials) == 0 && !totpEnrolled && slices.Contains(d.AuthMethods, "passkey") && h.store.WebAuthnEnabled() {
		linked := map[string]bool{}
		links, err := h.store.ListExternalLinks(r.Context(), d.ID, user.ID)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		for _, link := range links {
			linked[link.ProviderID] = true
		}
		totpURL := ""
		if totpEnabled {
			totpURL = h.basePath(d.ID) + "/totp"
		}
		h.renderPage(w, http.StatusOK, pageData{Brand: h.resolveBrand(r), Collection: d, User: &user, Mode: "account", PendingMFA: true, PendingMFATitle: title, Notice: setup, Action: h.basePath(d.ID) + "/logout", CSRF: csrf, IssuerPath: h.issuerPath, HomeURL: h.issuerPath + "/", Methods: d.AuthMethods, Providers: h.providerLinks(r.Context(), d, linked, "link"), Nonce: nonce, AccountPasskeys: true, TOTPEnabled: totpEnabled, TOTPURL: totpURL, EmailOTP: h.store.EmailOTPEnabled() && slices.Contains(d.AuthMethods, "email_otp")})
		return
	}
	trusted := d
	trusted.ProviderIDs = append([]string(nil), d.TrustedMFAProviderIDs...)
	providers := h.providerLinks(r.Context(), trusted, nil, "")
	for i := range providers {
		providers[i].URL += "?mfa=1"
	}
	base := h.basePath(d.ID)
	totpSetupURL := ""
	if totpEnabled && !totpEnrolled {
		totpSetupURL = base + "/totp"
	}
	data := struct {
		Language, Title, Message, UsePasskey, SignOut, Error, Notice, Base, Nonce, CSRF, Start, Finish, TOTPAction, TOTPSetupURL, Return, Logout string
		Passkey, TOTPEnrolled                                                                                                                     bool
		Providers                                                                                                                                 []ProviderLink
	}{language, title, message, usePasskey, signOut, errorMessage, notice, h.issuerPath, nonce, csrf, base + "/webauthn/mfa/start", base + "/webauthn/mfa/finish?client_id=direct_session&purpose=direct_session", base + "/totp/mfa", totpSetupURL, base + "/account", base + "/logout", len(credentials) > 0 && h.store.WebAuthnEnabled() && slices.Contains(d.AuthMethods, "passkey"), totpEnrolled, providers}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Language", language)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; connect-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	w.WriteHeader(status)
	_ = directMFAPage.Execute(w, data)
}

// DirectTOTPMFA verifies a 6-digit TOTP code to promote a pending direct user-table session.
func (h *Handler) DirectTOTPMFA(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	if r.Method != http.MethodPost || !h.sameOriginRequest(r) {
		h.writeStoreError(w, ErrUnauthorized)
		return
	}
	tableID := r.PathValue("collection")
	if !h.cookieCSRFValid(r, tableID) {
		h.writeStoreError(w, ErrUnauthorized)
		return
	}
	if !h.allowAttempt(w, r, false, false) {
		return
	}
	d, err := h.store.PublicDefinition(r.Context(), tableID)
	if err != nil || !slices.Contains(d.AuthMethods, "totp") || h.totp == nil {
		h.writeStoreError(w, ErrUnauthorized)
		return
	}
	user, sessionToken, ok := h.tableSessionUser(r, tableID)
	if !ok {
		h.writeStoreError(w, ErrUnauthorized)
		return
	}
	digest, err := tokenDigest(sessionToken)
	if err != nil {
		h.writeStoreError(w, ErrUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.writeStoreError(w, ErrInvalid)
		return
	}
	if _, err := h.totp.VerifyCode(r.Context(), totp.TableScope(tableID), user.ID, r.PostFormValue("code")); err != nil {
		msg := "Invalid or already used authenticator code."
		if i18n.UILanguageFromRequest(r) == "ko" {
			msg = "인증 코드가 올바르지 않거나 이미 사용되었습니다."
		}
		h.renderPendingDirectMFAWithNotice(w, r, d, user, msg, http.StatusUnauthorized)
		return
	}
	if _, err := h.store.RecordTOTPMFAEvidence(r.Context(), tableID, user.ID, digest, directSessionMFAClientID, directSessionMFAPurpose, d.Revision); err != nil {
		h.writeStoreError(w, err)
		return
	}
	if err := h.store.ActivateDirectSessionMFAFromBinding(r.Context(), tableID, user.ID, digest, directSessionMFAClientID, directSessionMFAPurpose, d.Revision); err != nil {
		h.writeStoreError(w, err)
		return
	}
	http.Redirect(w, r, h.basePath(tableID)+"/account", http.StatusSeeOther)
}
