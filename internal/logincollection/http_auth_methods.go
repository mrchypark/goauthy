package logincollection

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"
)

const webauthnFlowCookiePrefix = "goauthy_lc_webauthn_flow_"

const ceremonyHeader = "GoAuthy-WebAuthn-Ceremony"

func (h *Handler) MountWebAuthnRoutes(mux *http.ServeMux) {
	for _, prefix := range []string{"/auth/v1/user-tables/{collection}/webauthn", "/auth/user-tables/{collection}/webauthn"} {
		mux.HandleFunc("POST "+prefix+"/login/start", h.WebAuthnLoginStart)
		mux.HandleFunc("POST "+prefix+"/login/finish", h.WebAuthnLoginFinish)
		mux.HandleFunc("POST "+prefix+"/reauth/start", h.WebAuthnReauthStart)
		mux.HandleFunc("POST "+prefix+"/reauth/finish", h.WebAuthnReauthFinish)
		mux.HandleFunc("POST "+prefix+"/mfa/start", h.WebAuthnMFAStepUpStart)
		mux.HandleFunc("POST "+prefix+"/mfa/finish", h.WebAuthnMFAStepUpFinish)
		mux.HandleFunc("POST "+prefix+"/register/start", h.WebAuthnRegisterStart)
		mux.HandleFunc("POST "+prefix+"/register/finish", h.WebAuthnRegisterFinish)
		mux.HandleFunc("GET "+prefix+"/credentials", h.WebAuthnCredentials)
		mux.HandleFunc("DELETE "+prefix+"/credentials", h.WebAuthnCredentials)
	}
}

func (h *Handler) webauthnFlowDigest(r *http.Request, collectionID string) string {
	if cookie, err := r.Cookie(webauthnFlowCookiePrefix + collectionID); err == nil {
		digest, _ := tokenDigest(cookie.Value)
		return digest
	}
	return ""
}

func (h *Handler) issueWebAuthnFlow(w http.ResponseWriter, r *http.Request, collectionID string) (string, error) {
	if digest := h.webauthnFlowDigest(r, collectionID); digest != "" {
		return digest, nil
	}
	token, digest, err := newToken()
	if err != nil {
		return "", err
	}
	prefix := "/auth/user-tables/"
	if strings.HasPrefix(r.URL.Path, "/auth/v1/user-tables/") || strings.HasPrefix(r.URL.Path, h.issuerPath+"/auth/v1/user-tables/") {
		prefix = "/auth/v1/user-tables/"
	}
	http.SetCookie(w, &http.Cookie{Name: webauthnFlowCookiePrefix + collectionID, Value: token, Path: h.issuerPath + prefix + collectionID + "/webauthn/login", MaxAge: 600, Secure: h.secureCookies, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return digest, nil
}

func newNonce() string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func (h *Handler) tableSessionUser(r *http.Request, collectionID string) (User, string, bool) {
	token := bearerToken(r)
	if token == "" {
		if cookie, err := r.Cookie(h.sessionCookieName(collectionID)); err == nil {
			token = cookie.Value
		}
	}
	if token == "" {
		return User{}, "", false
	}
	user, err := h.store.UserForToken(r.Context(), collectionID, token)
	if err != nil {
		return User{}, "", false
	}
	return user, token, true
}

func (h *Handler) sameOriginRequest(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
		origins := r.Header.Values("Origin")
		if len(origins) > 1 {
			return false
		}
		origin := r.Header.Get("Origin")
		if origin == "null" {
			// Native forms on no-referrer pages can send a null Origin.
			// Accept only browser-confirmed same-origin requests; authenticated
			// form and JSON handlers still require their bound CSRF proof.
			var protection http.CrossOriginProtection
			return len(r.Header.Values("Sec-Fetch-Site")) == 1 && r.Header.Get("Sec-Fetch-Site") == "same-origin" && protection.Check(r) == nil
		}
		return origin == "" || origin == h.issuer.Scheme+"://"+h.issuer.Host
	default:
		return false
	}
}

func (h *Handler) cookieCSRFValid(r *http.Request, collectionID string) bool {
	cookie, err := r.Cookie(h.csrfCookieName(collectionID))
	header := r.Header.Get("X-CSRF-Token")
	if err != nil || len(cookie.Value) != 43 || len(header) != 43 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(header)) == 1
}

func (h *Handler) authenticatedWebAuthnUser(w http.ResponseWriter, r *http.Request, collectionID string) (User, string, bool) {
	token := bearerToken(r)
	if token == "" {
		if cookie, err := r.Cookie(h.sessionCookieName(collectionID)); err == nil {
			token = cookie.Value
		}
	}
	user, digest, err := h.store.PendingDirectSessionUser(r.Context(), collectionID, token)
	if err != nil {
		h.writeStoreError(w, ErrUnauthorized)
		return User{}, "", false
	}
	if bearerToken(r) == "" && (!h.sameOriginRequest(r) || !h.cookieCSRFValid(r, collectionID)) {
		h.writeStoreError(w, ErrUnauthorized)
		return User{}, "", false
	}
	return user, digest, true
}

type webAuthnStartResponse struct {
	PublicKey any       `json:"public_key"`
	Ceremony  string    `json:"ceremony"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (h *Handler) WebAuthnLoginStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	h.securityHeaders(w)
	if !h.sameOriginRequest(r) {
		h.writeStoreError(w, ErrUnauthorized)
		return
	}
	if !h.allowAttempt(w, r, false, true) {
		return
	}
	collectionID := r.PathValue("collection")
	flowDigest, err := h.issueWebAuthnFlow(w, r, collectionID)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	options, ceremony, expires, err := h.store.BeginWebAuthnLogin(r.Context(), collectionID, flowDigest)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, webAuthnStartResponse{PublicKey: options.Response, Ceremony: ceremony, ExpiresAt: expires})
}

func (h *Handler) WebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	h.securityHeaders(w)
	if !h.sameOriginRequest(r) {
		h.writeStoreError(w, ErrUnauthorized)
		return
	}
	collectionID := r.PathValue("collection")
	flowDigest := h.webauthnFlowDigest(r, collectionID)
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	session, err := h.store.FinishWebAuthnLogin(r.Context(), collectionID, flowDigest, r.Header.Get(ceremonyHeader), r)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	if token := r.URL.Query().Get("request"); token != "" {
		_, binding, ok := h.oidcAuthorizationToken(r, collectionID)
		if !ok || h.oidcRequests == nil {
			h.writeStoreError(w, ErrUnauthorized)
			return
		}
		if _, err := h.oidcRequests.LoadOIDCAuthorization(r.Context(), token, collectionID, binding); err != nil || h.oidcRequests.MarkOIDCAuthorizationAuthenticated(r.Context(), token, collectionID, binding, session.Token) != nil {
			h.writeStoreError(w, ErrUnauthorized)
			return
		}
	}
	h.setSessionCookie(w, collectionID, session.Token, session.ExpiresAt)
	h.writeJSON(w, http.StatusOK, session)
}

func (h *Handler) WebAuthnReauthStart(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	collectionID := r.PathValue("collection")
	_, digest, ok := h.authenticatedWebAuthnUser(w, r, collectionID)
	if !ok || !h.allowAttempt(w, r, false, true) {
		return
	}
	options, ceremony, expires, err := h.store.BeginWebAuthnLogin(r.Context(), collectionID, reauthFlowDigest(digest))
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, webAuthnStartResponse{PublicKey: options.Response, Ceremony: ceremony, ExpiresAt: expires})
}

func (h *Handler) WebAuthnReauthFinish(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	collectionID := r.PathValue("collection")
	user, digest, ok := h.authenticatedWebAuthnUser(w, r, collectionID)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	if _, err := h.store.finishWebAuthnAssertion(r.Context(), collectionID, reauthFlowDigest(digest), r.Header.Get(ceremonyHeader), user.ID, digest, r); err != nil {
		h.writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type webAuthnMFABinding struct {
	ClientID string `json:"client_id"`
	Purpose  string `json:"purpose"`
}

func (h *Handler) WebAuthnMFAStepUpStart(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	collectionID := r.PathValue("collection")
	user, digest, ok := h.authenticatedWebAuthnUser(w, r, collectionID)
	if !ok || !h.allowAttempt(w, r, false, true) {
		return
	}
	var binding webAuthnMFABinding
	if err := decodeJSON(w, r, &binding); err != nil {
		h.writeStoreError(w, ErrInvalid)
		return
	}
	options, ceremony, expires, err := h.store.BeginWebAuthnMFAStepUp(r.Context(), collectionID, user, digest, binding.ClientID, binding.Purpose)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, webAuthnStartResponse{PublicKey: options.Response, Ceremony: ceremony, ExpiresAt: expires})
}

func (h *Handler) WebAuthnMFAStepUpFinish(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	collectionID := r.PathValue("collection")
	user, digest, ok := h.authenticatedWebAuthnUser(w, r, collectionID)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	evidence, err := h.store.FinishWebAuthnMFAStepUp(r.Context(), collectionID, user.ID, digest, r.URL.Query().Get("client_id"), r.URL.Query().Get("purpose"), r.Header.Get(ceremonyHeader), r)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	if r.URL.Query().Get("client_id") == directSessionMFAClientID && r.URL.Query().Get("purpose") == directSessionMFAPurpose {
		d, definitionErr := h.store.PublicDefinition(r.Context(), collectionID)
		if definitionErr != nil || h.store.ActivateDirectSessionMFA(r.Context(), collectionID, user.ID, digest, evidence.Proof, d.Revision) != nil {
			h.writeStoreError(w, ErrUnauthorized)
			return
		}
	}
	h.writeJSON(w, http.StatusOK, evidence)
}

func reauthFlowDigest(sessionDigest string) string {
	return tokenDigestValue([]byte("user-table-webauthn-reauth:" + sessionDigest))
}

func (h *Handler) WebAuthnRegisterStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	h.securityHeaders(w)
	collectionID := r.PathValue("collection")
	user, sessionDigest, ok := h.authenticatedWebAuthnUser(w, r, collectionID)
	if !ok {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		h.writeStoreError(w, ErrInvalid)
		return
	}
	options, ceremony, expires, err := h.store.BeginWebAuthnRegistration(r.Context(), collectionID, user, in.Name, sessionDigest)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, webAuthnStartResponse{PublicKey: options.Response, Ceremony: ceremony, ExpiresAt: expires})
}

func (h *Handler) WebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	h.securityHeaders(w)
	collectionID := r.PathValue("collection")
	user, sessionDigest, ok := h.authenticatedWebAuthnUser(w, r, collectionID)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	if err := h.store.FinishWebAuthnRegistration(r.Context(), collectionID, user.ID, sessionDigest, r.Header.Get(ceremonyHeader), r); err != nil {
		h.writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) WebAuthnCredentials(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	collectionID := r.PathValue("collection")
	user, token, ok := h.tableSessionUser(r, collectionID)
	if !ok {
		h.writeStoreError(w, ErrUnauthorized)
		return
	}
	switch r.Method {
	case http.MethodGet:
		credentials, err := h.store.ListWebAuthnCredentials(r.Context(), collectionID, user.ID)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		h.writeJSON(w, http.StatusOK, credentials)
	case http.MethodDelete:
		if bearerToken(r) == "" && (!h.sameOriginRequest(r) || !h.cookieCSRFValid(r, collectionID)) {
			h.writeStoreError(w, ErrUnauthorized)
			return
		}
		digest, _ := tokenDigest(token)
		if err := h.store.DeleteWebAuthnCredential(r.Context(), collectionID, user.ID, r.URL.Query().Get("name"), digest); err != nil {
			h.writeStoreError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		methodNotAllowed(w, http.MethodGet+", "+http.MethodDelete)
	}
}

func (h *Handler) RequestEmailOTPAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	h.securityHeaders(w)
	if !h.sameOriginRequest(r) {
		h.writeStoreError(w, ErrUnauthorized)
		return
	}
	if !h.allowAttempt(w, r, false, true) {
		return
	}
	var in struct {
		Identifier string `json:"identifier"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		h.writeStoreError(w, ErrInvalid)
		return
	}
	if err := h.store.RequestEmailOTP(r.Context(), r.PathValue("collection"), in.Identifier, preferredLanguage(r)); err != nil && !errors.Is(err, ErrUnauthorized) {
		h.writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func preferredLanguage(r *http.Request) string {
	for _, part := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		tag := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
		if index := strings.IndexAny(tag, "-_"); index > 0 {
			tag = tag[:index]
		}
		switch strings.ToLower(tag) {
		case "de", "en", "fr", "ko", "nb", "nl", "ru", "uk", "zh":
			return strings.ToLower(tag)
		}
	}
	return "en"
}
