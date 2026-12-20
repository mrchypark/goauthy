package logincollection

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/loginpolicy"
	"github.com/mrchypark/goauthy/internal/totp"
	"github.com/mrchypark/goauthy/internal/ui"
)

const (
	maxJSONBody    = 64 << 10
	maxFormBody    = 128 << 10
	formCSRFCookie = "goauthy_login_collection_csrf"
)

type BrandResolver func(*http.Request) branding.Brand

type Handler struct {
	store             *Store
	issuer            *url.URL
	issuerPath        string
	secureCookies     bool
	brand             BrandResolver
	policy            *loginpolicy.Store
	page              *template.Template
	oidc              *OIDCService
	oidcAuthorization ConfigureOIDCAuthorization
	oidcRequests      OIDCAuthorizationStore
	totp              *totp.Store
}

// SetTOTPStore enables RFC 6238 TOTP enrollment and MFA verification for user tables.
func (h *Handler) SetTOTPStore(store *totp.Store) {
	if h != nil {
		h.totp = store
	}
}

func (h *Handler) SetPolicy(store *loginpolicy.Store) { h.policy = store }

// ConfigureOIDCAuthorization connects the user-table browser flow to the
// OAuth server. The request store is deliberately separate from browser.Store:
// a user-table authorization never creates or reads a global browser session.
func (h *Handler) ConfigureOIDCAuthorization(server ConfigureOIDCAuthorization, requests OIDCAuthorizationStore) error {
	if h == nil || server == nil || requests == nil {
		return errors.New("OIDC authorization dependencies required")
	}
	h.oidcAuthorization = server
	h.oidcRequests = requests
	return nil
}

func NewHandler(store *Store, issuer string, brand BrandResolver) (*Handler, error) {
	if store == nil {
		return nil, errors.New("user table store required")
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, errors.New("invalid issuer")
	}
	tpl, err := ui.NewTemplates("login-collection")
	if err != nil {
		return nil, err
	}
	tpl, err = tpl.Funcs(template.FuncMap{
		"loginCollectionValue": func(values map[string]any, key string) string {
			value, ok := values[key]
			if !ok {
				return ""
			}
			return fmt.Sprint(value)
		},
	}).Parse(loginCollectionPage)
	if err != nil {
		return nil, err
	}
	h := &Handler{store: store, issuer: u, issuerPath: strings.TrimRight(u.Path, "/"), secureCookies: u.Scheme == "https", brand: brand, page: tpl}
	h.oidc = &OIDCService{store: store, handler: h, issuer: u, secureCookies: h.secureCookies, now: time.Now}
	return h, nil
}

func (h *Handler) Config(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	h.securityHeaders(w)
	d, err := h.store.PublicDefinition(r.Context(), r.PathValue("collection"))
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, publicDefinition(d))
}

func (h *Handler) RegisterAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	h.securityHeaders(w)
	if !h.allowAttempt(w, r, true, true) {
		return
	}
	var in RegistrationInput
	if err := decodeJSON(w, r, &in); err != nil {
		h.writeStoreError(w, ErrInvalid)
		return
	}
	user, err := h.store.Register(r.Context(), r.PathValue("collection"), in)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	h.writeJSON(w, http.StatusCreated, user)
}

func (h *Handler) SignupEmailOTPAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	h.securityHeaders(w)
	if !h.sameOriginRequest(r) {
		h.writeStoreError(w, ErrUnauthorized)
		return
	}
	if !h.allowAttempt(w, r, true, true) {
		return
	}
	var in struct {
		Identifier string `json:"identifier"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		h.writeStoreError(w, ErrInvalid)
		return
	}
	if err := h.store.RequestSignupEmailOTP(r.Context(), r.PathValue("collection"), in.Identifier, preferredLanguage(r)); err != nil && !errors.Is(err, ErrUnauthorized) {
		h.writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) RequestEmailVerificationAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	h.securityHeaders(w)
	collectionID := r.PathValue("collection")
	user, sessionDigest, ok := h.authenticatedWebAuthnUser(w, r, collectionID)
	if !ok || !h.allowAttempt(w, r, false, true) {
		return
	}
	var in struct{}
	if err := decodeJSON(w, r, &in); err != nil {
		h.writeStoreError(w, ErrInvalid)
		return
	}
	if err := h.store.RequestEmailVerificationOTP(r.Context(), collectionID, user, sessionDigest, preferredLanguage(r)); err != nil {
		h.writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) VerifyEmailAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	h.securityHeaders(w)
	collectionID := r.PathValue("collection")
	user, sessionDigest, ok := h.authenticatedWebAuthnUser(w, r, collectionID)
	if !ok || !h.allowAttempt(w, r, false, true) {
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		h.writeStoreError(w, ErrInvalid)
		return
	}
	verified, err := h.store.VerifyEmailOwnership(r.Context(), collectionID, user, sessionDigest, in.Code)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, verified)
}

func (h *Handler) LoginAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	h.securityHeaders(w)
	if !h.allowAttempt(w, r, false, true) {
		return
	}
	var in struct {
		Identifier string `json:"identifier"`
		Password   string `json:"password"`
		APIKey     string `json:"api_key"`
		Code       string `json:"code"`
		Method     string `json:"method"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		h.writeStoreError(w, ErrInvalid)
		return
	}
	method := in.Method
	if method == "" {
		method = "password"
	}
	var session LoginSession
	var err error
	switch method {
	case "password":
		session, err = h.store.Authenticate(r.Context(), r.PathValue("collection"), in.Identifier, in.Password)
	case "api_key":
		session, err = h.store.AuthenticateAPIKey(r.Context(), r.PathValue("collection"), in.Identifier, in.APIKey)
	case "email_otp":
		session, err = h.store.AuthenticateEmailOTP(r.Context(), r.PathValue("collection"), in.Identifier, in.Code)
	default:
		err = ErrInvalid
	}
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, session)
}

func (h *Handler) MeAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	h.securityHeaders(w)
	user, err := h.store.UserForToken(r.Context(), r.PathValue("collection"), bearerToken(r))
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, user)
}

func (h *Handler) LogoutAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	h.securityHeaders(w)
	if err := h.store.RevokeToken(r.Context(), r.PathValue("collection"), bearerToken(r)); err != nil {
		h.writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) SignupPage(w http.ResponseWriter, r *http.Request) {
	h.formPage(w, r, "signup")
}

func (h *Handler) LoginPage(w http.ResponseWriter, r *http.Request) {
	h.formPage(w, r, "login")
}

func (h *Handler) AccountPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	collectionID := r.PathValue("collection")
	d, err := h.store.PublicDefinition(r.Context(), collectionID)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "User table not found", nil)
		return
	}
	cookie, err := r.Cookie(h.sessionCookieName(collectionID))
	if err != nil {
		h.redirect(w, r, h.basePath(collectionID)+"/login")
		return
	}
	user, err := h.store.UserForToken(r.Context(), collectionID, cookie.Value)
	if err != nil {
		if pending, _, pendingErr := h.store.PendingDirectSessionUser(r.Context(), collectionID, cookie.Value); d.ForceMFA && pendingErr == nil {
			h.renderPendingDirectMFA(w, r, d, pending)
			return
		}
		h.clearSessionCookie(w, collectionID)
		h.redirect(w, r, h.basePath(collectionID)+"/login")
		return
	}
	linked := map[string]bool{}
	if stored, err := h.store.ListExternalLinks(r.Context(), collectionID, user.ID); err == nil {
		for _, link := range stored {
			linked[link.ProviderID] = true
		}
	}
	data := pageData{Brand: h.resolveBrand(r), Collection: d, User: &user, Mode: "account", Action: h.basePath(collectionID) + "/logout", CSRF: h.issueCSRF(w, collectionID), IssuerPath: h.issuerPath, SignupURL: h.basePath(collectionID) + "/signup", LoginURL: h.basePath(collectionID) + "/login", HomeURL: h.issuerPath + "/", Providers: h.providerLinks(r.Context(), d, linked, "link")}
	data.EmailOTP = h.store.EmailOTPEnabled() && slices.Contains(d.AuthMethods, "email_otp")
	if d.Identifier == "email" && data.EmailOTP {
		_, err := h.store.VerifiedEmailUser(r.Context(), collectionID, user.ID)
		data.EmailVerification = err != nil
	}
	data.Methods = d.AuthMethods
	data.Nonce = newNonce()
	data.AccountPasskeys = h.store.WebAuthnEnabled() && slices.Contains(d.AuthMethods, "passkey")
	data.TOTPEnabled = h.totp != nil && slices.Contains(d.AuthMethods, "totp")
	if data.TOTPEnabled {
		data.TOTPURL = h.basePath(collectionID) + "/totp"
	}
	data.PasswordEnabled = slices.Contains(d.AuthMethods, "password")
	switch r.URL.Query().Get("notice") {
	case "password":
		data.Notice = "Password updated. Other sessions were signed out."
	case "sessions":
		data.Notice = "Session signed out."
	}
	switch r.URL.Query().Get("error") {
	case "password":
		data.Error = "Password change failed. Check the current password and the password policy."
	case "sessions":
		data.Error = "The session could not be signed out."
	}
	if digest, digestErr := tokenDigest(cookie.Value); digestErr == nil {
		if sessions, sessionsErr := h.store.ListUserSessions(r.Context(), collectionID, user.ID, nil); sessionsErr == nil {
			for i := range sessions {
				sessions[i].Current = sessions[i].ID == digest
			}
			data.Sessions = sessions
		}
	}
	if data.AccountPasskeys {
		data.Passkeys, _ = h.store.ListWebAuthnCredentials(r.Context(), collectionID, user.ID)
	}
	h.renderPage(w, http.StatusOK, data)
}

func (h *Handler) SubmitForm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	collectionID := r.PathValue("collection")
	mode := r.PathValue("mode")
	if mode != "signup" && mode != "login" && mode != "logout" && mode != "password" {
		h.renderError(w, r, http.StatusNotFound, "Not found", nil)
		return
	}
	d, err := h.store.PublicDefinition(r.Context(), collectionID)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "User table not found", nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil || !h.validCSRF(r, collectionID) {
		h.renderError(w, r, http.StatusForbidden, "Invalid request", &d)
		return
	}
	oidcRequest := ""
	if mode == "signup" {
		var ok bool
		oidcRequest, ok = h.oidcSignupContinuation(r, collectionID)
		if !ok {
			h.renderError(w, r, http.StatusForbidden, "Invalid authorization request", &d)
			return
		}
	}
	switch mode {
	case "signup":
		if !h.allowAttempt(w, r, true, false) {
			return
		}
		identifier := r.FormValue("identifier")
		if r.FormValue("send_code") == "1" {
			_ = h.store.RequestSignupEmailOTP(r.Context(), collectionID, identifier, preferredLanguage(r))
			h.renderSignupForm(w, r, http.StatusOK, d, "", map[string]string{"identifier": identifier, "notice": "If registration is available, a code was sent."}, oidcRequest)
			return
		}
		values := map[string]any{}
		for _, field := range d.Fields {
			raw := r.FormValue(field.Name)
			parsed, fieldErr := parseFormField(field, raw)
			if fieldErr != nil {
				h.renderSignupForm(w, r, http.StatusBadRequest, d, "Check the highlighted fields", map[string]string{"identifier": identifier}, oidcRequest)
				return
			}
			if parsed != nil {
				values[field.Name] = parsed
			}
		}
		created, err := h.store.Register(r.Context(), collectionID, RegistrationInput{Identifier: identifier, Password: r.FormValue("password"), PasswordConfirmation: r.FormValue("password_confirmation"), EmailCode: r.FormValue("email_code"), Fields: values})
		if err != nil {
			message := "Unable to create the account"
			if errors.Is(err, ErrConflict) {
				message = "That identifier is already in use"
			} else if errors.Is(err, ErrUnauthorized) && slices.Contains(d.AuthMethods, "email_otp") {
				message = "The verification code is invalid or expired"
			} else if errors.Is(err, ErrInvalid) {
				message = "Check the identifier, password, and required fields"
			}
			h.renderSignupForm(w, r, http.StatusBadRequest, d, message, map[string]string{"identifier": identifier}, oidcRequest)
			return
		}
		if created.APIKey != "" {
			loginURL := h.basePath(collectionID) + "/login"
			if oidcRequest != "" {
				loginURL = h.oidcAuthorizationAction(collectionID, oidcRequest)
			}
			h.renderPage(w, http.StatusCreated, pageData{Brand: h.resolveBrand(r), Collection: d, User: &created, Mode: "created", APIKey: created.APIKey, IssuerPath: h.issuerPath, SignupURL: h.basePath(collectionID) + "/signup", LoginURL: loginURL, HomeURL: h.issuerPath + "/"})
			return
		}
		if oidcRequest != "" {
			h.redirect(w, r, h.oidcAuthorizationAction(collectionID, oidcRequest))
			return
		}
		h.redirect(w, r, h.basePath(collectionID)+"/login")
	case "login":
		if !h.allowAttempt(w, r, false, false) {
			return
		}
		method := r.FormValue("method")
		if method == "" {
			method = "password"
		}
		var session LoginSession
		var err error
		switch method {
		case "password":
			session, err = h.store.Authenticate(r.Context(), collectionID, r.FormValue("identifier"), r.FormValue("password"))
		case "api_key":
			session, err = h.store.AuthenticateAPIKey(r.Context(), collectionID, r.FormValue("identifier"), r.FormValue("api_key"))
		case "email_otp":
			identifier := r.FormValue("identifier")
			code := r.FormValue("code")
			if r.FormValue("send_code") == "1" {
				_ = h.store.RequestEmailOTP(r.Context(), collectionID, identifier, preferredLanguage(r))
				h.renderForm(w, r, http.StatusOK, d, mode, "", map[string]string{"identifier": identifier, "notice": "If the account exists, a code was sent."})
				return
			}
			session, err = h.store.AuthenticateEmailOTP(r.Context(), collectionID, identifier, code)
			if err != nil {
				h.renderForm(w, r, http.StatusUnauthorized, d, mode, "Email or code is incorrect or expired", map[string]string{"identifier": identifier})
				return
			}
		default:
			err = ErrUnauthorized
		}
		if err != nil {
			h.renderForm(w, r, http.StatusUnauthorized, d, mode, "Identifier or credential is incorrect", nil)
			return
		}
		h.setSessionCookie(w, collectionID, session.Token, session.ExpiresAt)
		h.redirect(w, r, h.basePath(collectionID)+"/account")
	case "logout":
		if cookie, err := r.Cookie(h.sessionCookieName(collectionID)); err == nil {
			if err := h.store.RevokeToken(r.Context(), collectionID, cookie.Value); err != nil && err != ErrUnauthorized {
				h.renderError(w, r, http.StatusServiceUnavailable, "Sign out failed", &d)
				return
			}
		}
		h.clearSessionCookie(w, collectionID)
		h.redirect(w, r, h.basePath(collectionID)+"/login")
	case "password":
		if !h.allowAttempt(w, r, false, true) {
			return
		}
		cookie, err := r.Cookie(h.sessionCookieName(collectionID))
		if err != nil {
			h.redirect(w, r, h.basePath(collectionID)+"/login")
			return
		}
		user, err := h.store.UserForToken(r.Context(), collectionID, cookie.Value)
		if err != nil {
			h.redirect(w, r, h.basePath(collectionID)+"/login")
			return
		}
		digest, err := tokenDigest(cookie.Value)
		if err != nil {
			h.redirect(w, r, h.basePath(collectionID)+"/login")
			return
		}
		if r.FormValue("new_password") != r.FormValue("new_password_confirmation") {
			h.redirect(w, r, h.basePath(collectionID)+"/account?error=password")
			return
		}
		if err := h.store.ChangePassword(r.Context(), collectionID, user.ID, digest, r.FormValue("current_password"), r.FormValue("new_password")); err != nil {
			h.redirect(w, r, h.basePath(collectionID)+"/account?error=password")
			return
		}
		h.redirect(w, r, h.basePath(collectionID)+"/account?notice=password")
	}
}

func (h *Handler) formPage(w http.ResponseWriter, r *http.Request, mode string) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	collectionID := r.PathValue("collection")
	d, err := h.store.PublicDefinition(r.Context(), collectionID)
	if err != nil || mode == "signup" && !d.RegistrationEnabled {
		h.renderError(w, r, http.StatusNotFound, "User table not found", nil)
		return
	}
	if mode == "signup" {
		oidcRequest, ok := h.oidcSignupContinuation(r, collectionID)
		if !ok {
			h.renderError(w, r, http.StatusForbidden, "Invalid authorization request", &d)
			return
		}
		h.renderSignupForm(w, r, http.StatusOK, d, "", nil, oidcRequest)
		return
	}
	h.renderForm(w, r, http.StatusOK, d, mode, "", nil)
}

type pageData struct {
	PendingMFA        bool
	PendingMFATitle   string
	Brand             branding.Brand
	Collection        Definition
	User              *User
	Mode              string
	Action            string
	CSRF              string
	Error             string
	Notice            string
	Values            map[string]string
	Submit            string
	IdentifierLabel   string
	IssuerPath        string
	SignupURL         string
	LoginURL          string
	HomeURL           string
	Methods           []string
	PasswordSignup    bool
	APIKeySignup      bool
	LocalSignup       bool
	APIKey            string
	Providers         []ProviderLink
	Nonce             string
	Passkeys          []WebAuthnCredential
	EmailOTP          bool
	SignupEmailOTP    bool
	EmailVerification bool
	AccountPasskeys   bool
	TOTPEnabled       bool
	TOTPURL           string
	OIDCRequest       string
	OIDCConsent       bool
	OIDCScopes        []string
	Sessions          []SessionInfo
	PasswordEnabled   bool
}

func (h *Handler) renderForm(w http.ResponseWriter, r *http.Request, status int, d Definition, mode, message string, values map[string]string) {
	h.renderFormWithOIDCSignup(w, r, status, d, mode, message, values, "")
}

func (h *Handler) renderSignupForm(w http.ResponseWriter, r *http.Request, status int, d Definition, message string, values map[string]string, oidcRequest string) {
	h.renderFormWithOIDCSignup(w, r, status, d, "signup", message, values, oidcRequest)
}

func (h *Handler) renderFormWithOIDCSignup(w http.ResponseWriter, r *http.Request, status int, d Definition, mode, message string, values map[string]string, oidcRequest string) {
	label := "Email"
	if d.Identifier == "username" {
		label = "Username"
	}
	action := h.basePath(d.ID) + "/" + mode
	signupURL := h.basePath(d.ID) + "/signup"
	loginURL := h.basePath(d.ID) + "/login"
	if mode == "signup" && oidcRequest != "" {
		signupURL = h.oidcSignupURL(d.ID, oidcRequest)
		action = signupURL
		loginURL = h.oidcAuthorizationAction(d.ID, oidcRequest)
	}
	data := pageData{Brand: h.resolveBrand(r), Collection: d, Mode: mode, Action: action, CSRF: h.issueCSRF(w, d.ID), Error: message, Values: values, IdentifierLabel: label, IssuerPath: h.issuerPath, SignupURL: signupURL, LoginURL: loginURL, HomeURL: h.issuerPath + "/"}
	data.Notice = values["notice"]
	if mode == "login" {
		data.Methods = d.AuthMethods
		data.EmailOTP = slices.Contains(d.AuthMethods, "email_otp") && h.store.EmailOTPEnabled()
		if slices.Contains(d.AuthMethods, "passkey") && h.store.WebAuthnEnabled() {
			data.Nonce = newNonce()
		}
	}
	data.Providers = h.providerLinks(r.Context(), d, nil, "", oidcRequest)
	if mode == "signup" {
		data.Submit = "Create account"
		data.PasswordSignup = slices.Contains(d.AuthMethods, "password")
		data.APIKeySignup = slices.Contains(d.AuthMethods, "api_key")
		data.SignupEmailOTP = h.store.EmailOTPEnabled() && d.Identifier == "email" && slices.Contains(d.AuthMethods, "email_otp")
		data.LocalSignup = data.PasswordSignup || data.APIKeySignup || data.SignupEmailOTP
	} else {
		data.Submit = "Sign in"
	}
	h.renderPage(w, status, data)
}

func (h *Handler) renderError(w http.ResponseWriter, r *http.Request, status int, message string, d *Definition) {
	data := pageData{Brand: h.resolveBrand(r), Error: message, IssuerPath: h.issuerPath, HomeURL: h.issuerPath + "/"}
	if d != nil {
		data.Collection = *d
	}
	h.renderPage(w, status, data)
}

func (h *Handler) renderPage(w http.ResponseWriter, status int, data pageData) {
	h.securityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	csp := "default-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
	if data.Nonce != "" {
		csp += "; script-src 'nonce-" + data.Nonce + "'; connect-src 'self'"
	}
	w.Header().Set("Content-Security-Policy", csp)
	w.WriteHeader(status)
	_ = h.page.ExecuteTemplate(w, "login-collection", data)
}

func (h *Handler) resolveBrand(r *http.Request) branding.Brand {
	if h.brand == nil {
		return branding.Brand{Name: "GoAuthy"}
	}
	brand := h.brand(r)
	if strings.TrimSpace(brand.Name) == "" {
		brand.Name = "GoAuthy"
	}
	return brand
}

func (h *Handler) basePath(collectionID string) string {
	return h.issuerPath + "/auth/user-tables/" + collectionID
}

func (h *Handler) cookiePath(collectionID string) string {
	return h.basePath(collectionID)
}

func (h *Handler) sessionCookieName(collectionID string) string {
	return "goauthy_lc_session_" + collectionID
}

func (h *Handler) csrfCookieName(collectionID string) string {
	return formCSRFCookie + "_" + collectionID
}

func (h *Handler) setSessionCookie(w http.ResponseWriter, collectionID, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{Name: h.sessionCookieName(collectionID), Value: token, Path: h.cookiePath(collectionID), Expires: expires, MaxAge: int(time.Until(expires).Seconds()), Secure: h.secureCookies, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (h *Handler) clearSessionCookie(w http.ResponseWriter, collectionID string) {
	http.SetCookie(w, &http.Cookie{Name: h.sessionCookieName(collectionID), Value: "", Path: h.cookiePath(collectionID), MaxAge: -1, Secure: h.secureCookies, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (h *Handler) issueCSRF(w http.ResponseWriter, collectionID string) string {
	var raw [32]byte
	_, _ = rand.Read(raw[:])
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	http.SetCookie(w, &http.Cookie{Name: h.csrfCookieName(collectionID), Value: token, Path: h.cookiePath(collectionID), MaxAge: 600, Secure: h.secureCookies, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return token
}

func (h *Handler) validCSRF(r *http.Request, collectionID string) bool {
	cookie, err := r.Cookie(h.csrfCookieName(collectionID))
	form := r.FormValue("csrf_token")
	if err != nil || len(cookie.Value) != 43 || len(form) != 43 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(form)) == 1
}

func (h *Handler) redirect(w http.ResponseWriter, r *http.Request, target string) {
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (h *Handler) writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (h *Handler) writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUnauthorized):
		h.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
	case errors.Is(err, ErrNotFound):
		h.writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	case errors.Is(err, ErrConflict):
		h.writeJSON(w, http.StatusConflict, map[string]string{"error": "conflict"})
	case errors.Is(err, ErrInvalid):
		h.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
	default:
		h.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
	}
}

func (h *Handler) securityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func (h *Handler) allowAttempt(w http.ResponseWriter, r *http.Request, registration, jsonResponse bool) bool {
	if h.policy == nil {
		return true
	}
	peer := browser.PeerIPFromContext(r.Context())
	if peer == "" {
		var ok bool
		peer, ok = loginpolicy.PeerIP(r.RemoteAddr)
		if !ok {
			h.limitedResponse(w, r, http.StatusServiceUnavailable, jsonResponse)
			return false
		}
	}
	var allowed bool
	var err error
	if registration {
		allowed, err = h.policy.AllowOpenRegistration(r.Context(), peer, time.Now().UTC())
	} else {
		allowed, err = h.policy.Allow(r.Context(), peer, time.Now().UTC())
	}
	if err != nil {
		h.limitedResponse(w, r, http.StatusServiceUnavailable, jsonResponse)
		return false
	}
	if !allowed {
		h.limitedResponse(w, r, http.StatusTooManyRequests, jsonResponse)
		return false
	}
	return true
}

func (h *Handler) limitedResponse(w http.ResponseWriter, r *http.Request, status int, jsonResponse bool) {
	if jsonResponse {
		err := "too_many_requests"
		if status == http.StatusServiceUnavailable {
			err = "unavailable"
		}
		h.writeJSON(w, status, map[string]string{"error": err})
		return
	}
	message := "Too many attempts. Try again later."
	if status == http.StatusServiceUnavailable {
		message = "Login is temporarily unavailable."
	}
	h.renderError(w, r, status, message, nil)
}

func publicDefinition(d Definition) map[string]any {
	return map[string]any{"id": d.ID, "name": d.Name, "identifier": d.Identifier, "registration_enabled": d.RegistrationEnabled, "auth_methods": d.AuthMethods, "provider_ids": d.ProviderIDs, "trusted_mfa_provider_ids": d.TrustedMFAProviderIDs, "fields": d.Fields, "force_mfa": d.ForceMFA}
}

func bearerToken(r *http.Request) string {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		return parts[1]
	}
	return ""
}

func decodeJSON(w http.ResponseWriter, r *http.Request, value any) error {
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		return ErrInvalid
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return ErrInvalid
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

func parseFormField(field Field, raw string) (any, error) {
	raw = strings.TrimSpace(raw)
	if field.Type == "boolean" {
		if raw == "" {
			if field.Required {
				return nil, ErrInvalid
			}
			return nil, nil
		}
		if raw != "true" && raw != "false" && raw != "on" {
			return nil, ErrInvalid
		}
		return raw != "false", nil
	}
	if raw == "" {
		if field.Required {
			return nil, ErrInvalid
		}
		return nil, nil
	}
	if field.Type == "number" {
		n, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return nil, ErrInvalid
		}
		return n, nil
	}
	return validateFieldValue(field, raw)
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
}

//go:embed login_collection.html
var loginCollectionPage string
