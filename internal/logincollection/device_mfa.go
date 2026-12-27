package logincollection

import (
	"encoding/json"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/mrchypark/goauthy/internal/device"
	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/totp"
	"github.com/mrchypark/goauthy/internal/ui"
)

var tableDeviceMFAPage = template.Must(template.Must(ui.NewTemplates("table-device-mfa")).Parse(`<!doctype html><html lang="{{.Language}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{if eq .Language "ko"}}추가 인증{{else}}Additional authentication{{end}}</title>{{template "goauthy-head" .Base}}<link rel="stylesheet" href="{{.Base}}/auth/v1/theme/global.css"></head><body class="auth-page"><main class="auth-panel"><h1>{{if eq .Language "ko"}}추가 인증{{else}}Additional authentication{{end}}</h1><p>{{if eq .Language "ko"}}기기 요청을 검토하려면 추가 인증이 필요합니다.{{else}}Additional authentication is required to review this device request.{{end}}</p>{{if .Notice}}<p role="alert">{{.Notice}}</p>{{end}}{{if .TOTPEnrolled}}<form method="post" action="{{.TOTPAction}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="device-totp-code">{{if eq .Language "ko"}}인증 앱(TOTP) 6자리 코드{{else}}Authenticator app (TOTP) 6-digit code{{end}}<input data-slot="input" id="device-totp-code" name="code" type="text" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required></label><button data-slot="button" data-variant="primary" type="submit">{{if eq .Language "ko"}}코드 확인{{else}}Verify code{{end}}</button></form>{{else if .TOTPSetupURL}}<p><a data-slot="button" data-variant="primary" href="{{.TOTPSetupURL}}">{{if eq .Language "ko"}}인증 앱(TOTP) 등록{{else}}Set up authenticator app (TOTP){{end}}</a></p>{{end}}{{if .Passkey}}<button data-slot="button" data-variant="primary" id="verify-passkey" type="button">{{if eq .Language "ko"}}패스키 사용{{else}}Use passkey{{end}}</button>{{end}}{{range .Providers}}<p><a data-slot="button" href="{{.URL}}">{{if eq $.Language "ko"}}{{.Name}}로 계속{{else}}Continue with {{.Name}}{{end}}</a></p>{{end}}<p id="mfa-result" role="status"></p><p><a href="{{.Account}}">{{if eq .Language "ko"}}계정으로 돌아가기{{else}}Return to account{{end}}</a></p></main>{{if .Passkey}}<script nonce="{{.Nonce}}">
const button=document.getElementById('verify-passkey'),result=document.getElementById('mfa-result');
const decode=value=>Uint8Array.from(atob(value.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const encode=value=>btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
button.onclick=async()=>{button.disabled=true;result.textContent='';try{
 const start=await fetch({{.Start}},{method:'POST',headers:{'X-CSRF-Token':{{.CSRF}}}});if(!start.ok)throw Error({{.Error}});
 const data=await start.json(),options=data.publicKey;options.challenge=decode(options.challenge);for(const credential of options.allowCredentials||[])credential.id=decode(credential.id);
 const credential=await navigator.credentials.get({publicKey:options});if(!credential)throw Error({{.Error}});
 const response=credential.response,payload={id:credential.id,rawId:encode(credential.rawId),type:credential.type,response:{clientDataJSON:encode(response.clientDataJSON),authenticatorData:encode(response.authenticatorData),signature:encode(response.signature),userHandle:response.userHandle?encode(response.userHandle):null},clientExtensionResults:credential.getClientExtensionResults()};
 const finish=await fetch({{.Finish}},{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':{{.CSRF}},'GoAuthy-WebAuthn-Ceremony':start.headers.get('GoAuthy-WebAuthn-Ceremony')},body:JSON.stringify(payload)});if(!finish.ok)throw Error({{.Error}});location.assign({{.Return}});
}catch(error){result.textContent=error.message||{{.Error}};button.disabled=false;}};
</script>{{end}}</body></html>`))

func (h *Handler) deviceMFARequired(w http.ResponseWriter, r *http.Request, d Definition, review device.Review, session OIDCTableSession, code string) {
	if r.Method != http.MethodGet {
		http.Error(w, "Additional authentication required", http.StatusForbidden)
		return
	}
	h.renderDeviceMFAPage(w, r, d, review, session, code, "", http.StatusOK)
}

func (h *Handler) renderDeviceMFAPage(w http.ResponseWriter, r *http.Request, d Definition, review device.Review, session OIDCTableSession, code, notice string, status int) {
	_ = review
	language := i18n.UILanguageFromRequest(r)
	message := "Passkey verification failed. Try again or check your account passkeys."
	if language == "ko" {
		message = "패스키 인증에 실패했습니다. 다시 시도하거나 계정의 패스키를 확인하세요."
	}
	nonce := newNonce()
	base := h.basePath(d.ID) + "/device/"
	selected := d
	selected.ProviderIDs = append([]string(nil), d.TrustedMFAProviderIDs...)
	providers := h.providerLinks(r.Context(), selected, nil, "")
	for i := range providers {
		providers[i].URL = base + "provider/" + url.PathEscape(providers[i].ID) + "/start?user_code=" + url.QueryEscape(device.FormatUserCode(code))
	}
	var credentials []WebAuthnCredential
	if slices.Contains(d.AuthMethods, "passkey") && h.store.WebAuthnEnabled() {
		var err error
		credentials, err = h.store.ListWebAuthnCredentials(r.Context(), d.ID, session.UserID)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
	}
	totpEnabled := slices.Contains(d.AuthMethods, "totp") && h.totp != nil
	var totpEnrolled bool
	if totpEnabled {
		st, stErr := h.totp.Status(r.Context(), totp.TableScope(d.ID), session.UserID)
		if stErr != nil {
			slog.Warn("failed to load user-table totp status", "collection_id", d.ID, "error", stErr)
		} else {
			totpEnrolled = st.Enrolled
		}
	}
	totpSetupURL := ""
	if totpEnabled && !totpEnrolled {
		totpSetupURL = h.basePath(d.ID) + "/totp"
	}
	data := struct {
		Language, Base, Account, Nonce, Start, Finish, TOTPAction, TOTPSetupURL, Return, CSRF, Error, Notice string
		Passkey, TOTPEnrolled                                                                                bool
		Providers                                                                                            []ProviderLink
	}{language, h.issuerPath, h.basePath(d.ID) + "/account?device_return=cancel", nonce, base + "mfa/start?user_code=" + url.QueryEscape(device.FormatUserCode(code)), base + "mfa/finish?user_code=" + url.QueryEscape(device.FormatUserCode(code)), base + "mfa/totp?user_code=" + url.QueryEscape(device.FormatUserCode(code)), totpSetupURL, base + "verify?user_code=" + url.QueryEscape(device.FormatUserCode(code)), h.issueCSRF(w, d.ID), message, notice, slices.Contains(d.AuthMethods, "passkey") && h.store.WebAuthnEnabled() && len(credentials) > 0, totpEnrolled, providers}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Language", language)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; connect-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	w.WriteHeader(status)
	_ = tableDeviceMFAPage.Execute(w, data)
}

func (h *Handler) DeviceMFAHandler(store *device.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.securityHeaders(w)
		if r.Method != http.MethodPost || !h.sameOriginRequest(r) {
			http.Error(w, "Invalid authentication request", http.StatusForbidden)
			return
		}
		tableID := r.PathValue("collection")
		if !h.cookieCSRFValid(r, tableID) {
			http.Error(w, "Invalid authentication request", http.StatusForbidden)
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(query) != 1 || len(query["user_code"]) != 1 {
			http.Error(w, "Invalid authentication request", http.StatusBadRequest)
			return
		}
		code := device.NormalizeUserCode(query.Get("user_code"))
		review, err := store.Review(r.Context(), code, time.Now().UTC())
		if err != nil || review.UserTableID != tableID {
			http.Error(w, "This code is unavailable", http.StatusBadRequest)
			return
		}
		session, ok := h.deviceTableSession(r, tableID)
		if !ok {
			http.Error(w, "Authentication required", http.StatusUnauthorized)
			return
		}
		if !h.allowAttempt(w, r, false, r.PathValue("action") != "totp") {
			return
		}
		switch r.PathValue("action") {
		case "start":
			user, err := h.store.UserByID(r.Context(), tableID, session.UserID)
			if err != nil {
				h.writeStoreError(w, err)
				return
			}
			options, ceremony, _, err := h.store.BeginWebAuthnMFAStepUp(r.Context(), tableID, user, session.ID, review.ClientID, "device_approve")
			if err != nil {
				h.writeStoreError(w, err)
				return
			}
			w.Header().Set(ceremonyHeader, ceremony)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(options)
		case "finish":
			if len(r.Header.Values(ceremonyHeader)) != 1 {
				http.Error(w, "Invalid authentication request", http.StatusBadRequest)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
			if _, err := h.store.FinishWebAuthnMFAStepUp(r.Context(), tableID, session.UserID, session.ID, review.ClientID, "device_approve", r.Header.Get(ceremonyHeader), r); err != nil {
				h.writeStoreError(w, err)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "totp":
			d, defErr := h.store.PublicDefinition(r.Context(), tableID)
			if defErr != nil || !slices.Contains(d.AuthMethods, "totp") || h.totp == nil {
				http.Error(w, "Authentication required", http.StatusUnauthorized)
				return
			}
			if err := r.ParseForm(); err != nil {
				http.Error(w, "Invalid authentication request", http.StatusBadRequest)
				return
			}
			if _, err := h.totp.VerifyCode(r.Context(), totp.TableScope(tableID), session.UserID, r.PostFormValue("code")); err != nil {
				msg := "Invalid or already used authenticator code."
				if i18n.UILanguageFromRequest(r) == "ko" {
					msg = "인증 코드가 올바르지 않거나 이미 사용되었습니다."
				}
				h.renderDeviceMFAPage(w, r, d, review, session, code, msg, http.StatusUnauthorized)
				return
			}
			if _, err := h.store.RecordTOTPMFAEvidence(r.Context(), tableID, session.UserID, session.ID, review.ClientID, "device_approve", d.Revision); err != nil {
				h.writeStoreError(w, err)
				return
			}
			http.Redirect(w, r, h.basePath(tableID)+"/device/verify?user_code="+url.QueryEscape(device.FormatUserCode(code)), http.StatusSeeOther)
		default:
			http.NotFound(w, r)
		}
	}
}

// DeviceMFAAction mounts one documented WebAuthn action at a concrete route.
func (h *Handler) DeviceMFAAction(store *device.Store, action string) http.HandlerFunc {
	handler := h.DeviceMFAHandler(store)
	return func(w http.ResponseWriter, r *http.Request) { r.SetPathValue("action", action); handler(w, r) }
}
