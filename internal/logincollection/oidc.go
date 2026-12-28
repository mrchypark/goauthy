package logincollection

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/upstreamprovider"
)

const (
	oidcStateCookie               = "goauthy_lc_oidc_state"
	oidcBindingCookie             = "goauthy_lc_oidc_binding"
	oidcLinkSessionCookie         = "goauthy_lc_oidc_link_session"
	oidcAuthorizationCookiePrefix = "goauthy_lc_oidc_authorization_"
)

// ConfigureOIDCAuthorization is the narrow OAuth contract used by browser
// user-table authorization. The main login handler owns validation and selects
// the user table before it calls StartOIDCAuthorization.
type ConfigureOIDCAuthorization interface {
	ValidateAuthorizationRequest(r *http.Request) (oauth.AuthorizationRequest, error)
	WriteLoginRequired(w http.ResponseWriter, r *http.Request)
	WriteConsentRequired(w http.ResponseWriter, r *http.Request)
	WriteAuthorizationDenied(w http.ResponseWriter, r *http.Request)
	ConsentRequired(clientID string) bool
	ConsentCovers(ctx context.Context, subject, clientID string, scopes []string) (bool, error)
	GrantConsent(ctx context.Context, subject, clientID string, scopes []string) error
	CompleteUserTableAuthorization(w http.ResponseWriter, r *http.Request, tableID, userID string, scopes []string, authTime time.Time, sessionID, method string)
}

// OIDCAuthorizationStore is implemented by Store. It keeps one-use requests
// durable while this package owns only the browser boundary.
type OIDCAuthorizationStore interface {
	CreateOIDCAuthorization(ctx context.Context, authorization OIDCAuthorization) (string, error)
	LoadOIDCAuthorization(ctx context.Context, token, tableID, binding string) (OIDCAuthorization, error)
	ConsumeOIDCAuthorization(ctx context.Context, token, tableID, binding string) (OIDCAuthorization, error)
	MarkOIDCAuthorizationAuthenticated(ctx context.Context, token, tableID, browserBinding, sessionToken string) error
	OIDCTableSession(ctx context.Context, tableID, token string) (OIDCTableSession, error)
}

type OIDCAuthorization struct {
	TableID                    string
	OriginalURL                string
	BrowserBinding             string
	ExpiresAt                  time.Time
	AuthenticatedSessionDigest string
}

type OIDCTableSession struct {
	UserID    string
	CreatedAt time.Time
	ID        string
	Method    string
}

const oidcAuthorizationLifetime = 10 * time.Minute

// StartOIDCAuthorization persists a validated authorize URL and redirects to
// the selected table. The binding cookie is namespaced by table and request and also
// reaches the upstream provider callback.
func (h *Handler) StartOIDCAuthorization(w http.ResponseWriter, r *http.Request, request oauth.AuthorizationRequest) {
	if r.Method != http.MethodGet || h.oidcAuthorization == nil || h.oidcRequests == nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	tableID := request.UserTableID
	d, err := h.store.PublicDefinition(r.Context(), tableID)
	if err != nil || !d.OIDCEnabled {
		http.Error(w, "User table not found", http.StatusNotFound)
		return
	}
	binding, bindingDigest, err := newToken()
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	token, err := h.oidcRequests.CreateOIDCAuthorization(r.Context(), OIDCAuthorization{
		TableID: tableID, OriginalURL: r.URL.RequestURI(), BrowserBinding: bindingDigest, ExpiresAt: time.Now().UTC().Add(oidcAuthorizationLifetime),
	})
	if err != nil || token == "" {
		log.Printf("user table authorization start failed: %v", err)
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	h.setOIDCAuthorizationCookie(w, tableID, token, binding)
	h.redirect(w, r, h.basePath(tableID)+"/authorize?request="+url.QueryEscape(token))
}

// AuthorizeOIDC continues an authorization only for the table selected at
// start. It never looks for a session in another user table.
func (h *Handler) AuthorizeOIDC(w http.ResponseWriter, r *http.Request) {
	if h.oidcAuthorization == nil || h.oidcRequests == nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodGet+", "+http.MethodPost)
		return
	}
	tableID := r.PathValue("collection")
	d, err := h.store.PublicDefinition(r.Context(), tableID)
	if err != nil || !d.OIDCEnabled {
		h.renderError(w, r, http.StatusNotFound, "User table not found", nil)
		return
	}
	token, binding, ok := h.oidcAuthorizationToken(r, tableID)
	if !ok {
		h.renderError(w, r, http.StatusForbidden, "Invalid authorization request", &d)
		return
	}
	if r.Method == http.MethodPost {
		h.authorizeOIDCPost(w, r, d, token, binding)
		return
	}
	auth, err := h.oidcRequests.LoadOIDCAuthorization(r.Context(), token, tableID, binding)
	if err != nil {
		h.renderError(w, r, http.StatusForbidden, "Invalid authorization request", &d)
		return
	}
	h.authorizeOIDCGet(w, r, d, token, auth)
}

func (h *Handler) authorizeOIDCGet(w http.ResponseWriter, r *http.Request, d Definition, token string, auth OIDCAuthorization) {
	original, request, err := h.oidcOriginalRequest(r, auth)
	if err != nil {
		h.renderError(w, r, http.StatusBadRequest, "Invalid authorization request", &d)
		return
	}
	if session, ok := h.oidcTableSession(r, d.ID); ok && !oidcReauthenticate(request, auth, session, time.Now()) {
		needsConsent, err := h.oidcConsentNeeded(r.Context(), request, d.ID, session.UserID)
		if err != nil {
			h.renderError(w, r, http.StatusServiceUnavailable, "Unable to complete authorization", &d)
			return
		}
		if needsConsent && promptedOIDC(request.Prompt, "none") {
			h.oidcAuthorization.WriteConsentRequired(w, original)
			return
		}
		if needsConsent {
			h.renderOIDCConsent(w, r, d, token, request)
			return
		}
		if !h.completeOIDCAuthorization(w, original, d.ID, token, auth.BrowserBinding, session) {
			h.renderError(w, r, http.StatusForbidden, "Invalid authorization request", &d)
		}
		return
	}
	if promptedOIDC(request.Prompt, "none") {
		h.oidcAuthorization.WriteLoginRequired(w, original)
		return
	}
	h.renderOIDCLogin(w, r, d, token, "")
}

func (h *Handler) authorizeOIDCPost(w http.ResponseWriter, r *http.Request, d Definition, token, binding string) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil || r.FormValue("request") != token || !h.validCSRF(r, d.ID) {
		h.renderError(w, r, http.StatusForbidden, "Invalid request", &d)
		return
	}
	auth, err := h.oidcRequests.LoadOIDCAuthorization(r.Context(), token, d.ID, binding)
	if err != nil {
		h.renderError(w, r, http.StatusForbidden, "Invalid authorization request", &d)
		return
	}
	original, request, err := h.oidcOriginalRequest(r, auth)
	if err != nil {
		h.renderError(w, r, http.StatusBadRequest, "Invalid authorization request", &d)
		return
	}
	if decision := r.FormValue("decision"); decision != "" {
		if decision != "allow" {
			if _, err := h.oidcRequests.ConsumeOIDCAuthorization(r.Context(), token, d.ID, binding); err == nil {
				h.clearOIDCAuthorizationCookie(w, d.ID, token)
				h.oidcAuthorization.WriteAuthorizationDenied(w, original)
				return
			}
			h.renderError(w, r, http.StatusForbidden, "Invalid authorization request", &d)
			return
		}
		if session, ok := h.oidcTableSession(r, d.ID); ok && !oidcReauthenticate(request, auth, session, time.Now()) {
			if err := h.oidcAuthorization.GrantConsent(r.Context(), oauth.UserTableSubject(d.ID, session.UserID), request.ClientID, request.RequestedScopes); err != nil {
				h.renderError(w, r, http.StatusServiceUnavailable, "Unable to complete authorization", &d)
				return
			}
			if !h.completeOIDCAuthorization(w, original, d.ID, token, binding, session) {
				h.renderError(w, r, http.StatusForbidden, "Invalid authorization request", &d)
			}
			return
		}
		h.renderOIDCLogin(w, r, d, token, r.FormValue("identifier"))
		return
	}
	if promptedOIDC(request.Prompt, "none") {
		h.oidcAuthorization.WriteLoginRequired(w, original)
		return
	}
	if !h.allowAttempt(w, r, false, false) {
		return
	}
	var session LoginSession
	switch r.FormValue("method") {
	case "password", "":
		session, err = h.store.Authenticate(r.Context(), d.ID, r.FormValue("identifier"), r.FormValue("password"))
	case "api_key":
		session, err = h.store.AuthenticateAPIKey(r.Context(), d.ID, r.FormValue("identifier"), r.FormValue("api_key"))
	case "email_otp":
		identifier := r.FormValue("identifier")
		if r.FormValue("send_code") == "1" {
			_ = h.store.RequestEmailOTP(r.Context(), d.ID, identifier, preferredLanguage(r))
			h.renderOIDCLogin(w, r, d, token, identifier)
			return
		}
		session, err = h.store.AuthenticateEmailOTP(r.Context(), d.ID, identifier, r.FormValue("code"))
	default:
		err = ErrUnauthorized
	}
	if err != nil {
		h.renderOIDCLogin(w, r, d, token, r.FormValue("identifier"))
		return
	}
	h.setSessionCookie(w, d.ID, session.Token, session.ExpiresAt)
	// The new table session deliberately does not need to match the binding that
	// started this flow. The binding protects the persisted authorization.
	current, err := h.oidcRequests.OIDCTableSession(r.Context(), d.ID, session.Token)
	if err != nil {
		h.renderError(w, r, http.StatusServiceUnavailable, "Unable to complete authorization", &d)
		return
	}
	if err := h.oidcRequests.MarkOIDCAuthorizationAuthenticated(r.Context(), token, d.ID, binding, session.Token); err != nil {
		h.renderError(w, r, http.StatusForbidden, "Invalid authorization request", &d)
		return
	}
	needsConsent, err := h.oidcConsentNeeded(r.Context(), request, d.ID, current.UserID)
	if err != nil {
		h.renderError(w, r, http.StatusServiceUnavailable, "Unable to complete authorization", &d)
		return
	}
	if needsConsent {
		h.renderOIDCConsent(w, r, d, token, request)
		return
	}
	if !h.completeOIDCAuthorization(w, original, d.ID, token, binding, current) {
		h.renderError(w, r, http.StatusForbidden, "Invalid authorization request", &d)
	}
}

func (h *Handler) oidcOriginalRequest(r *http.Request, auth OIDCAuthorization) (*http.Request, oauth.AuthorizationRequest, error) {
	target, err := url.ParseRequestURI(auth.OriginalURL)
	if err != nil || !target.IsAbs() && target.Path == "" {
		return nil, oauth.AuthorizationRequest{}, errors.New("invalid original URL")
	}
	original := r.Clone(r.Context())
	original.Method, original.URL, original.RequestURI = http.MethodGet, target, target.RequestURI()
	original.Body = http.NoBody
	original.GetBody = nil
	original.Form = nil
	original.PostForm = nil
	request, err := h.oidcAuthorization.ValidateAuthorizationRequest(original)
	if err != nil {
		return nil, oauth.AuthorizationRequest{}, err
	}
	if request.UserTableID != auth.TableID {
		return nil, oauth.AuthorizationRequest{}, errors.New("authorization user table changed")
	}
	return original, request, nil
}

func (h *Handler) oidcTableSession(r *http.Request, tableID string) (OIDCTableSession, bool) {
	cookie, err := r.Cookie(h.sessionCookieName(tableID))
	if err != nil {
		return OIDCTableSession{}, false
	}
	session, err := h.oidcRequests.OIDCTableSession(r.Context(), tableID, cookie.Value)
	return session, err == nil && session.UserID != "" && session.ID != "" && session.Method != ""
}

func (h *Handler) oidcConsentNeeded(ctx context.Context, request oauth.AuthorizationRequest, tableID, userID string) (bool, error) {
	if request.UntrustedClient || promptedOIDC(request.Prompt, "consent") {
		return true, nil
	}
	if !h.oidcAuthorization.ConsentRequired(request.ClientID) {
		return false, nil
	}
	covered, err := h.oidcAuthorization.ConsentCovers(ctx, oauth.UserTableSubject(tableID, userID), request.ClientID, request.RequestedScopes)
	return !covered, err
}

func (h *Handler) completeOIDCAuthorization(w http.ResponseWriter, original *http.Request, tableID, token, binding string, session OIDCTableSession) bool {
	auth, err := h.oidcRequests.LoadOIDCAuthorization(original.Context(), token, tableID, binding)
	if err != nil || auth.TableID != tableID {
		return false
	}
	request, err := h.oidcAuthorization.ValidateAuthorizationRequest(original)
	if err != nil || oidcReauthenticate(request, auth, session, time.Now()) {
		return false
	}
	d, err := h.store.PublicDefinition(original.Context(), tableID)
	if err != nil {
		return false
	}
	authTime, authMethod := session.CreatedAt, session.Method
	if d.ForceMFA || request.ForceMFA {
		evidence, evidenceErr := h.store.CurrentMFAAuthentication(original.Context(), tableID, session.UserID, session.ID, request.ClientID, "oidc_authorize", d.Revision)
		if evidenceErr != nil {
			h.redirect(w, original, h.basePath(tableID)+"/authorize/mfa?request="+url.QueryEscape(token))
			return true
		}
		authTime, authMethod = evidence.VerifiedAt, "mfa"
	}
	if _, err := h.oidcRequests.ConsumeOIDCAuthorization(original.Context(), token, tableID, binding); err != nil {
		return false
	}
	h.clearOIDCAuthorizationCookie(w, tableID, token)
	h.oidcAuthorization.CompleteUserTableAuthorization(w, original, tableID, session.UserID, request.RequestedScopes, authTime, session.ID, authMethod)
	return true
}

func (h *Handler) renderOIDCLogin(w http.ResponseWriter, r *http.Request, d Definition, token, identifier string) {
	label := "Email"
	if d.Identifier == "username" {
		label = "Username"
	}
	passkeys := slices.Contains(d.AuthMethods, "passkey") && h.store.WebAuthnEnabled()
	nonce := ""
	if passkeys {
		nonce = newNonce()
	}
	h.renderPage(w, http.StatusOK, pageData{Brand: h.resolveBrand(r), Collection: d, Mode: "login", Action: h.oidcAuthorizationAction(d.ID, token), CSRF: h.issueCSRF(w, d.ID), IdentifierLabel: label, IssuerPath: h.issuerPath, HomeURL: h.issuerPath + "/", SignupURL: h.oidcSignupURL(d.ID, token), Methods: d.AuthMethods, Values: map[string]string{"identifier": identifier}, OIDCRequest: token, EmailOTP: slices.Contains(d.AuthMethods, "email_otp") && h.store.EmailOTPEnabled(), Nonce: nonce, Providers: h.providerLinks(r.Context(), d, nil, "", token)})
}

func (h *Handler) renderOIDCConsent(w http.ResponseWriter, r *http.Request, d Definition, token string, request oauth.AuthorizationRequest) {
	h.renderPage(w, http.StatusOK, pageData{Brand: h.resolveBrand(r), Collection: d, Mode: "login", Action: h.oidcAuthorizationAction(d.ID, token), CSRF: h.issueCSRF(w, d.ID), IssuerPath: h.issuerPath, HomeURL: h.issuerPath + "/", OIDCRequest: token, OIDCConsent: true, OIDCScopes: request.RequestedScopes})
}

func (h *Handler) oidcAuthorizationAction(tableID, token string) string {
	return h.basePath(tableID) + "/authorize?request=" + url.QueryEscape(token)
}

func (h *Handler) oidcAuthorizationToken(r *http.Request, tableID string) (string, string, bool) {
	values := r.URL.Query()["request"]
	if len(values) != 1 || values[0] == "" {
		return "", "", false
	}
	digest, ok := h.oidcAuthorizationBinding(r, tableID, values[0])
	if !ok {
		return "", "", false
	}
	return values[0], digest, true
}

func (h *Handler) oidcAuthorizationBinding(r *http.Request, tableID, token string) (string, bool) {
	cookie, err := r.Cookie(h.oidcAuthorizationCookieName(tableID, token))
	if err != nil || cookie.Value == "" {
		return "", false
	}
	digest, err := tokenDigest(cookie.Value)
	return digest, err == nil
}

func (h *Handler) oidcAuthorizationCookieName(tableID, token string) string {
	return oidcAuthorizationCookiePrefix + tableID + "_" + upstreamprovider.DigestSHA256(token)
}

func (h *Handler) setOIDCAuthorizationCookie(w http.ResponseWriter, tableID, token, binding string) {
	http.SetCookie(w, &http.Cookie{Name: h.oidcAuthorizationCookieName(tableID, token), Value: binding, Path: h.issuerPath + "/", MaxAge: int(oidcAuthorizationLifetime.Seconds()), Secure: h.secureCookies, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (h *Handler) clearOIDCAuthorizationCookie(w http.ResponseWriter, tableID, token string) {
	http.SetCookie(w, &http.Cookie{Name: h.oidcAuthorizationCookieName(tableID, token), Value: "", Path: h.issuerPath + "/", MaxAge: -1, Secure: h.secureCookies, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func promptedOIDC(prompt []string, value string) bool { return slices.Contains(prompt, value) }

func oidcReauthenticate(request oauth.AuthorizationRequest, authorization OIDCAuthorization, session OIDCTableSession, now time.Time) bool {
	if oidcForceReauthentication(request) && (authorization.AuthenticatedSessionDigest == "" || authorization.AuthenticatedSessionDigest != session.ID) {
		return true
	}
	// max_age=0 requires proof of login for this interaction. A positive
	// max_age also limits that proof's age when consent is completed.
	return request.MaxAgeSeconds != nil && *request.MaxAgeSeconds > 0 && !session.CreatedAt.Add(time.Duration(*request.MaxAgeSeconds)*time.Second).After(now)
}

func oidcForceReauthentication(request oauth.AuthorizationRequest) bool {
	return promptedOIDC(request.Prompt, "login") || request.MaxAgeSeconds != nil && *request.MaxAgeSeconds == 0
}

func oidcProviderFreshnessRequired(request oauth.AuthorizationRequest) bool {
	return promptedOIDC(request.Prompt, "login") || request.MaxAgeSeconds != nil
}

type ProviderInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	LogoURL string `json:"logo_url,omitempty"`
}

type OIDCProviderConfig struct {
	Info   ProviderInfo
	Config upstreamprovider.Config
	Secret string
}

type OIDCProviderSource interface {
	ListProviders(context.Context) ([]ProviderInfo, error)
	ResolveProvider(context.Context, string) (OIDCProviderConfig, error)
}

type ProviderLink struct {
	ProviderInfo
	Linked    bool
	URL       string
	ReauthURL string
}

type OIDCService struct {
	store         *Store
	handler       *Handler
	issuer        *url.URL
	secureCookies bool
	source        OIDCProviderSource
	transactions  upstreamprovider.Store
	client        *http.Client
	now           func() time.Time
	exchange      func(upstreamprovider.Config, string) (upstreamprovider.TokenExchanger, error)
	verify        func(upstreamprovider.Config) (upstreamprovider.TokenVerifier, error)
}

func (h *Handler) ConfigureOIDC(source OIDCProviderSource, transactions upstreamprovider.Store, client *http.Client) error {
	if h == nil || h.oidc == nil || source == nil || transactions == nil {
		return errors.New("user table OIDC dependencies required")
	}
	h.oidc.source = source
	h.oidc.transactions = transactions
	h.oidc.client = client
	return nil
}

func (s *OIDCService) ListProviders(ctx context.Context, selected []string) ([]ProviderInfo, error) {
	if s == nil || s.source == nil || len(selected) == 0 {
		return nil, nil
	}
	all, err := s.source.ListProviders(ctx)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]ProviderInfo, len(all))
	for _, provider := range all {
		byID[provider.ID] = provider
	}
	out := make([]ProviderInfo, 0, len(selected))
	for _, id := range selected {
		if provider, ok := byID[id]; ok {
			out = append(out, provider)
		}
	}
	return out, nil
}

func (h *Handler) providerLinks(ctx context.Context, d Definition, linked map[string]bool, mode string, oidcRequest ...string) []ProviderLink {
	providers, err := h.oidc.ListProviders(ctx, d.ProviderIDs)
	if err != nil {
		return nil
	}
	out := make([]ProviderLink, 0, len(providers))
	for _, provider := range providers {
		target := h.basePath(d.ID) + "/oidc/" + url.PathEscape(provider.ID) + "/start"
		reauthTarget := target + "?mode=reauth"
		if mode == "link" {
			target += "?mode=link"
		}
		if len(oidcRequest) == 1 && oidcRequest[0] != "" {
			target += "?request=" + url.QueryEscape(oidcRequest[0])
		}
		link := ProviderLink{ProviderInfo: provider, Linked: linked[provider.ID], URL: target}
		if mode == "link" && link.Linked {
			resolved, err := h.oidc.source.ResolveProvider(ctx, provider.ID)
			if err == nil && resolved.Info.ID == provider.ID && resolved.Config.NormalizedKind() == upstreamprovider.ProviderKindOIDC {
				link.ReauthURL = reauthTarget
			}
		}
		out = append(out, link)
	}
	return out
}

func (s *OIDCService) callbackURI(providerID string) string {
	return strings.TrimRight(s.issuer.String(), "/") + "/upstream/" + url.PathEscape(providerID) + "/callback"
}

func (s *OIDCService) Start(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	collectionID, providerID := r.PathValue("collection"), r.PathValue("provider")
	d, err := s.store.PublicDefinition(r.Context(), collectionID)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, "User table not found", nil)
		return
	}
	if !slices.Contains(d.ProviderIDs, providerID) {
		s.fail(w, r, http.StatusNotFound, "Provider not found", &d)
		return
	}
	if s.source == nil || s.transactions == nil {
		s.fail(w, r, http.StatusServiceUnavailable, "Provider sign-in is unavailable", &d)
		return
	}
	mode := r.URL.Query().Get("mode")
	if mode != "" && mode != "link" && mode != "reauth" {
		s.fail(w, r, http.StatusBadRequest, "Invalid provider sign-in request", &d)
		return
	}
	var linkUserID, linkSessionDigest string
	if mode == "link" || mode == "reauth" {
		cookie, err := r.Cookie(s.storeSessionCookieName(collectionID))
		if err != nil {
			s.fail(w, r, http.StatusUnauthorized, "Sign in before connecting a provider", &d)
			return
		}
		user, err := s.store.UserForToken(r.Context(), collectionID, cookie.Value)
		if err != nil {
			s.fail(w, r, http.StatusUnauthorized, "Sign in before connecting a provider", &d)
			return
		}
		linkUserID = user.ID
		linkSessionDigest, err = tokenDigest(cookie.Value)
		if err != nil {
			s.fail(w, r, http.StatusUnauthorized, "Sign in before connecting a provider", &d)
			return
		}
		if mode == "link" && !s.store.hasReauth(r.Context(), d.ID, user.ID, linkSessionDigest) {
			s.fail(w, r, http.StatusUnauthorized, "Reauthenticate before connecting a provider", &d)
			return
		}
	}
	provider, err := s.source.ResolveProvider(r.Context(), providerID)
	if err != nil || provider.Info.ID != providerID {
		s.fail(w, r, http.StatusNotFound, "Provider not found", &d)
		return
	}
	if mode == "reauth" {
		if provider.Config.NormalizedKind() != upstreamprovider.ProviderKindOIDC {
			s.fail(w, r, http.StatusBadRequest, "Use another configured reauthentication method", &d)
			return
		}
		links, linkErr := s.store.ListExternalLinks(r.Context(), d.ID, linkUserID)
		if linkErr != nil || !slices.ContainsFunc(links, func(link ExternalLink) bool { return link.ProviderID == providerID }) {
			s.fail(w, r, http.StatusUnauthorized, "Connect this provider before using it to reauthenticate", &d)
			return
		}
	}
	oidcRequest := r.URL.Query().Get("request")
	forceProviderAuthentication := mode == "reauth" || r.URL.Query().Get("mfa") == "1"
	if oidcRequest != "" {
		if mode != "" {
			s.fail(w, r, http.StatusBadRequest, "Invalid provider sign-in request", &d)
			return
		}
		token, binding, ok := s.handler.oidcAuthorizationToken(r, collectionID)
		if !ok || token != oidcRequest {
			s.fail(w, r, http.StatusBadRequest, "Invalid provider sign-in request", &d)
			return
		}
		auth, err := s.store.LoadOIDCAuthorization(r.Context(), token, collectionID, binding)
		if err != nil {
			s.fail(w, r, http.StatusBadRequest, "Invalid provider sign-in request", &d)
			return
		}
		_, request, err := s.handler.oidcOriginalRequest(r, auth)
		if err != nil {
			s.fail(w, r, http.StatusBadRequest, "Invalid provider sign-in request", &d)
			return
		}
		forceProviderAuthentication = forceProviderAuthentication || oidcProviderFreshnessRequired(request)
		if forceProviderAuthentication && provider.Config.NormalizedKind() != upstreamprovider.ProviderKindOIDC {
			s.fail(w, r, http.StatusBadRequest, "Provider cannot prove fresh authentication", &d)
			return
		}
	}
	binding, err := randomOIDCToken()
	if err != nil {
		s.fail(w, r, http.StatusServiceUnavailable, "Provider sign-in is unavailable", &d)
		return
	}
	callbackURI := s.callbackURI(providerID)
	result, err := upstreamprovider.GenerateAuthorizationURL(r.Context(), upstreamprovider.DefaultCryptoProvider(), provider.Config, s.transactions, upstreamprovider.AuthorizationParams{
		CallbackURI: callbackURI, Scopes: provider.Config.Scopes, ProviderSource: provider.Config.ProviderSource, RuntimeVersion: provider.Config.RuntimeVersion,
		UserTableID: collectionID, UserTableLinkUserID: linkUserID, UserTableLinkSessionDigest: linkSessionDigest, UserTableReauth: mode == "reauth",
		UserTableOIDCRequest: oidcRequest,
	}, upstreamprovider.DigestSHA256(binding), providerID, s.now().UTC())
	if err != nil {
		s.fail(w, r, http.StatusServiceUnavailable, "Provider sign-in is unavailable", &d)
		return
	}
	authURL, err := url.Parse(result.URL)
	if err != nil {
		s.fail(w, r, http.StatusServiceUnavailable, "Provider sign-in is unavailable", &d)
		return
	}
	if forceProviderAuthentication {
		query := authURL.Query()
		query.Set("prompt", "login")
		query.Set("max_age", "0")
		authURL.RawQuery = query.Encode()
		result.URL = authURL.String()
	}
	state := authURL.Query().Get("state")
	if state == "" {
		s.fail(w, r, http.StatusServiceUnavailable, "Provider sign-in is unavailable", &d)
		return
	}
	s.setFlowCookies(w, binding, state, linkSessionDigest, 600)
	s.handler.securityHeaders(w)
	w.Header().Set("Location", result.URL)
	w.WriteHeader(http.StatusFound)
}

func (s *OIDCService) Handles(r *http.Request) bool {
	if s == nil || r == nil {
		return false
	}
	state, stateErr := r.Cookie(oidcStateCookie)
	binding, bindingErr := r.Cookie(oidcBindingCookie)
	return stateErr == nil && bindingErr == nil && state.Value != "" && binding.Value != ""
}

func (s *OIDCService) CallbackOr(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Handles(r) {
			if r.Method == http.MethodPost {
				s.bridgeAppleCallback(w, r)
				return
			}
			s.Callback(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *OIDCService) bridgeAppleCallback(w http.ResponseWriter, r *http.Request) {
	if s.source == nil {
		http.Error(w, "Provider sign-in is unavailable", http.StatusServiceUnavailable)
		return
	}
	providerID := r.PathValue("providerID")
	provider, err := s.source.ResolveProvider(r.Context(), providerID)
	if err != nil || provider.Config.NormalizedKind() != upstreamprovider.ProviderKindOIDC || provider.Config.Issuer != "https://appleid.apple.com" {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || len(r.Header.Values("Content-Type")) != 1 || media != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		http.Error(w, "Invalid provider callback", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil || len(r.PostForm["state"]) != 1 || len(r.PostForm["code"]) != 1 || len(r.PostForm["error"]) != 0 {
		http.Error(w, "Invalid provider callback", http.StatusBadRequest)
		return
	}
	state, code := r.PostForm.Get("state"), r.PostForm.Get("code")
	if state == "" || code == "" {
		http.Error(w, "Invalid provider callback", http.StatusBadRequest)
		return
	}
	target, err := url.Parse(s.callbackURI(providerID))
	if err != nil {
		http.Error(w, "Invalid provider callback", http.StatusBadRequest)
		return
	}
	query := target.Query()
	query.Set("state", state)
	query.Set("code", code)
	target.RawQuery = query.Encode()
	s.handler.securityHeaders(w)
	http.Redirect(w, r, target.String(), http.StatusSeeOther)
}

func (h *Handler) OIDCCallbackOr(next http.Handler) http.Handler {
	return h.oidc.CallbackOr(next)
}

func (h *Handler) OIDCStart(w http.ResponseWriter, r *http.Request) {
	h.oidc.Start(w, r)
}

func (s *OIDCService) Callback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if s.source == nil || s.transactions == nil {
		s.fail(w, r, http.StatusServiceUnavailable, "Provider sign-in is unavailable", nil)
		return
	}
	defer s.clearFlowCookies(w)
	state, stateErr := r.Cookie(oidcStateCookie)
	binding, bindingErr := r.Cookie(oidcBindingCookie)
	queryState, code := r.URL.Query().Get("state"), r.URL.Query().Get("code")
	if stateErr != nil || bindingErr != nil || state.Value == "" || binding.Value == "" || code == "" || subtle.ConstantTimeCompare([]byte(state.Value), []byte(queryState)) != 1 {
		s.fail(w, r, http.StatusBadRequest, "Provider sign-in failed", nil)
		return
	}
	providerID := r.PathValue("providerID")
	consumed, err := upstreamprovider.ValidateCallback(r.Context(), s.transactions, upstreamprovider.CallbackParams{State: queryState, Code: code}, upstreamprovider.DigestSHA256(binding.Value), providerID, s.now().UTC())
	if err != nil || consumed.Transaction.UserTableID == "" {
		s.fail(w, r, http.StatusBadRequest, "Provider sign-in failed", nil)
		return
	}
	tx := consumed.Transaction
	d, err := s.store.PublicDefinition(r.Context(), tx.UserTableID)
	if err != nil || !slices.Contains(d.ProviderIDs, providerID) {
		s.fail(w, r, http.StatusBadRequest, "Provider sign-in failed", nil)
		return
	}
	provider, err := s.source.ResolveProvider(r.Context(), providerID)
	if err != nil || provider.Info.ID != providerID || provider.Config.ProviderSource != tx.ProviderSource || provider.Config.RuntimeVersion != tx.RuntimeVersion || provider.Config.Issuer != tx.Issuer || provider.Config.ClientID != tx.ClientID {
		s.fail(w, r, http.StatusBadRequest, "Provider sign-in failed", &d)
		return
	}
	exchange, err := s.exchangeProvider(provider)
	if err != nil {
		s.fail(w, r, http.StatusServiceUnavailable, "Provider sign-in is unavailable", &d)
		return
	}
	exchangeCtx, err := upstreamprovider.CallbackExchangeContext(r.Context(), queryState, r.URL.RawQuery, provider.Config)
	if err != nil {
		s.fail(w, r, http.StatusUnauthorized, "Provider sign-in failed", &d)
		return
	}
	result, err := exchange.ExchangeCode(exchangeCtx, providerID, s.callbackURI(providerID), consumed.Code, tx.PKCEVerifier)
	if err != nil || result == nil {
		s.fail(w, r, http.StatusUnauthorized, "Provider sign-in failed", &d)
		return
	}
	identity, verifiedEmail, claims, err := s.resolveIdentity(r.Context(), provider, tx, result)
	if err != nil || identity.Validate() != nil {
		s.fail(w, r, http.StatusUnauthorized, "Provider sign-in failed", &d)
		return
	}
	externalKey := identity.ExternalKey()
	if tx.UserTableReauth {
		s.completeReauth(w, r, d, tx, provider, providerID, externalKey, claims)
		return
	}
	if tx.UserTableLinkUserID != "" {
		s.completeLink(w, r, d, tx, providerID, externalKey)
		return
	}
	var authorization OIDCAuthorization
	var authorizationClientID string
	var forcedProviderAuthentication bool
	if tx.UserTableOIDCRequest != "" {
		binding, ok := s.handler.oidcAuthorizationBinding(r, d.ID, tx.UserTableOIDCRequest)
		if !ok {
			s.fail(w, r, http.StatusUnauthorized, "Provider sign-in failed", &d)
			return
		}
		authorization, err = s.store.LoadOIDCAuthorization(r.Context(), tx.UserTableOIDCRequest, d.ID, binding)
		if err != nil {
			s.fail(w, r, http.StatusUnauthorized, "Provider sign-in failed", &d)
			return
		}
		_, request, err := s.handler.oidcOriginalRequest(r, authorization)
		if err != nil {
			s.fail(w, r, http.StatusUnauthorized, "Provider sign-in failed", &d)
			return
		}
		authorizationClientID = request.ClientID
		forcedProviderAuthentication = oidcProviderFreshnessRequired(request)
		if forcedProviderAuthentication && (provider.Config.NormalizedKind() != upstreamprovider.ProviderKindOIDC || claims == nil || claims.AuthenticationTime == 0 || time.Unix(claims.AuthenticationTime, 0).Before(tx.CreatedAt.Truncate(time.Second))) {
			s.fail(w, r, http.StatusUnauthorized, "Provider sign-in failed", &d)
			return
		}
	}
	user, found, err := s.store.FindExternalUser(r.Context(), d.ID, providerID, externalKey)
	if err != nil {
		s.fail(w, r, http.StatusUnauthorized, "Linked account is unavailable", &d)
		return
	}
	if !found {
		if !d.RegistrationEnabled {
			s.fail(w, r, http.StatusForbidden, "No linked account. Sign in with your existing account and connect this provider first.", &d)
			return
		}
		if d.Identifier != "email" || verifiedEmail == "" {
			s.fail(w, r, http.StatusForbidden, "This user table requires an existing linked account or a provider-verified email address.", &d)
			return
		}
		fields := providerOnboardingFields(d.Fields, verifiedEmail, claims)
		user, err = s.store.RegisterExternal(r.Context(), d.ID, providerID, externalKey, RegistrationInput{Identifier: verifiedEmail, Fields: fields})
		if err != nil {
			s.fail(w, r, http.StatusConflict, "An account with this provider identity or email already exists.", &d)
			return
		}
	}
	session, err := s.store.newSession(r.Context(), d.ID, user, "provider")
	if err != nil {
		s.fail(w, r, http.StatusServiceUnavailable, "Unable to create a session", &d)
		return
	}
	snapshot, mfaPassed, snapshotErr := TrustedProviderMFASnapshot(d, provider, claims)
	if snapshotErr != nil {
		s.fail(w, r, http.StatusUnauthorized, "Provider sign-in failed", &d)
		return
	}
	sessionDigest := ""
	if mfaPassed {
		// Resolve once more at the proof commit boundary. The ID token was
		// verified under provider above; a managed-provider edit between that
		// verification and evidence creation must fail rather than mint proof
		// under a different MFA-claim policy.
		currentProvider, currentErr := s.source.ResolveProvider(r.Context(), providerID)
		if currentErr != nil || !sameProviderMFAConfiguration(provider, currentProvider) {
			s.fail(w, r, http.StatusUnauthorized, "Provider sign-in failed", &d)
			return
		}
		var digestErr error
		sessionDigest, digestErr = tokenDigest(session.Token)
		if digestErr != nil {
			s.fail(w, r, http.StatusUnauthorized, "Provider sign-in failed", &d)
			return
		}
		verifiedAt, validAuthenticationTime := trustedProviderMFAVerifiedAt(claims, s.now().UTC())
		if !validAuthenticationTime {
			mfaPassed = false
		} else {
			if _, evidenceErr := s.store.RecordTrustedProviderMFASourceEvent(r.Context(), d.ID, user.ID, sessionDigest, providerID, snapshot, verifiedAt, d.Revision); evidenceErr != nil {
				s.fail(w, r, http.StatusUnauthorized, "Provider sign-in failed", &d)
				return
			}
			if tx.UserTableOIDCRequest == "" && d.ForceMFA {
				if _, evidenceErr := s.store.BindTrustedProviderMFAEvidence(r.Context(), d.ID, user.ID, sessionDigest, directSessionMFAClientID, directSessionMFAPurpose, d.Revision); evidenceErr != nil || s.store.ActivateDirectSessionMFAFromBinding(r.Context(), d.ID, user.ID, sessionDigest, directSessionMFAClientID, directSessionMFAPurpose, d.Revision) != nil {
					s.fail(w, r, http.StatusUnauthorized, "Provider sign-in failed", &d)
					return
				}
			}
		}
	}
	if tx.UserTableOIDCRequest != "" {
		if mfaPassed {
			if _, evidenceErr := s.store.BindTrustedProviderMFAEvidence(r.Context(), d.ID, user.ID, sessionDigest, authorizationClientID, "oidc_authorize", d.Revision); evidenceErr != nil {
				s.fail(w, r, http.StatusUnauthorized, "Provider sign-in failed", &d)
				return
			}
		}
		if err := s.store.MarkOIDCAuthorizationAuthenticated(r.Context(), tx.UserTableOIDCRequest, d.ID, authorization.BrowserBinding, session.Token); err != nil {
			s.fail(w, r, http.StatusUnauthorized, "Provider sign-in failed", &d)
			return
		}
		s.handler.setSessionCookie(w, d.ID, session.Token, session.ExpiresAt)
		s.handler.redirect(w, r, s.handler.basePath(d.ID)+"/authorize?request="+url.QueryEscape(tx.UserTableOIDCRequest))
		return
	}
	s.handler.setSessionCookie(w, d.ID, session.Token, session.ExpiresAt)
	s.handler.redirect(w, r, s.handler.basePath(d.ID)+"/account")
}

func sameProviderMFAConfiguration(before, after OIDCProviderConfig) bool {
	return before.Info.ID == after.Info.ID &&
		before.Config.NormalizedKind() == after.Config.NormalizedKind() &&
		before.Config.ProviderSource == after.Config.ProviderSource &&
		before.Config.RuntimeVersion == after.Config.RuntimeVersion &&
		before.Config.Issuer == after.Config.Issuer &&
		before.Config.ClientID == after.Config.ClientID &&
		optionalString(before.Config.MFAClaimPath) == optionalString(after.Config.MFAClaimPath) &&
		optionalString(before.Config.MFAClaimValue) == optionalString(after.Config.MFAClaimValue)
}

func trustedProviderMFAVerifiedAt(claims *upstreamprovider.IDTokenClaims, now time.Time) (time.Time, bool) {
	if claims == nil || claims.AuthenticationTime <= 0 {
		return time.Time{}, false
	}
	verified := time.Unix(claims.AuthenticationTime, 0).UTC()
	return verified, !verified.After(now) && verified.Add(tableMFAEvidenceTTL).After(now)
}

func (s *OIDCService) completeLink(w http.ResponseWriter, r *http.Request, d Definition, tx upstreamprovider.Transaction, providerID, externalKey string) {
	cookie, err := r.Cookie(oidcLinkSessionCookie)
	if err != nil || cookie.Value == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(tx.UserTableLinkSessionDigest)) != 1 {
		s.fail(w, r, http.StatusUnauthorized, "Sign in before connecting a provider", &d)
		return
	}
	user, err := s.store.UserByID(r.Context(), d.ID, tx.UserTableLinkUserID)
	if err != nil || user.Disabled {
		s.fail(w, r, http.StatusUnauthorized, "Sign in before connecting a provider", &d)
		return
	}
	if err := s.store.LinkExternal(r.Context(), d.ID, user.ID, tx.UserTableLinkSessionDigest, providerID, externalKey); err != nil {
		s.fail(w, r, http.StatusConflict, "This provider identity is already connected to another account.", &d)
		return
	}
	s.handler.redirect(w, r, s.handler.basePath(d.ID)+"/account")
}

func (s *OIDCService) completeReauth(w http.ResponseWriter, r *http.Request, d Definition, tx upstreamprovider.Transaction, provider OIDCProviderConfig, providerID, externalKey string, claims *upstreamprovider.IDTokenClaims) {
	cookie, err := r.Cookie(oidcLinkSessionCookie)
	if err != nil || cookie.Value == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(tx.UserTableLinkSessionDigest)) != 1 {
		s.fail(w, r, http.StatusUnauthorized, "Sign in before reauthenticating", &d)
		return
	}
	if claims == nil || claims.AuthenticationTime == 0 || time.Unix(claims.AuthenticationTime, 0).Before(tx.CreatedAt.Truncate(time.Second)) {
		s.fail(w, r, http.StatusUnauthorized, "Provider reauthentication failed", &d)
		return
	}
	user, found, err := s.store.FindExternalUser(r.Context(), d.ID, providerID, externalKey)
	if err != nil || !found || user.ID != tx.UserTableLinkUserID {
		s.fail(w, r, http.StatusUnauthorized, "Provider reauthentication failed", &d)
		return
	}
	if snapshot, passed, snapshotErr := TrustedProviderMFASnapshot(d, provider, claims); snapshotErr != nil {
		s.fail(w, r, http.StatusUnauthorized, "Provider reauthentication failed", &d)
		return
	} else if passed {
		verifiedAt, validAuthenticationTime := trustedProviderMFAVerifiedAt(claims, s.now().UTC())
		if !validAuthenticationTime {
			s.fail(w, r, http.StatusUnauthorized, "Provider reauthentication failed", &d)
			return
		}
		if _, err := s.store.RecordTrustedProviderMFASourceEvent(r.Context(), d.ID, user.ID, tx.UserTableLinkSessionDigest, providerID, snapshot, verifiedAt, d.Revision); err != nil {
			s.fail(w, r, http.StatusUnauthorized, "Provider reauthentication failed", &d)
			return
		}
		if _, err := s.store.BindTrustedProviderMFAEvidence(r.Context(), d.ID, user.ID, tx.UserTableLinkSessionDigest, accountManagementMFAClientID, accountManagementMFAPurpose, d.Revision); err != nil {
			s.fail(w, r, http.StatusUnauthorized, "Provider reauthentication failed", &d)
			return
		}
	}
	if err := s.store.grantReauth(r.Context(), d.ID, user.ID, tx.UserTableLinkSessionDigest); err != nil {
		s.fail(w, r, http.StatusUnauthorized, "Provider reauthentication failed", &d)
		return
	}
	s.handler.redirect(w, r, s.handler.basePath(d.ID)+"/account")
}

func (s *OIDCService) resolveIdentity(ctx context.Context, provider OIDCProviderConfig, tx upstreamprovider.Transaction, result *upstreamprovider.TokenExchangeResult) (upstreamprovider.SubjectResult, string, *upstreamprovider.IDTokenClaims, error) {
	namespace := ""
	if provider.Config.ProviderSource == "registry" {
		namespace = upstreamprovider.ComputeNamespace(provider.Config.Issuer, provider.Config.ClientID)
	}
	switch provider.Config.NormalizedKind() {
	case upstreamprovider.ProviderKindOIDC:
		if result.IDToken == "" || result.Subject != nil {
			return upstreamprovider.SubjectResult{}, "", nil, errors.New("invalid OIDC response")
		}
		verifier, err := s.verifyProvider(provider)
		if err != nil {
			return upstreamprovider.SubjectResult{}, "", nil, err
		}
		claims, err := upstreamprovider.ValidateIDToken(ctx, verifier, result.IDToken, tx, s.now().UTC())
		if err != nil {
			return upstreamprovider.SubjectResult{}, "", nil, err
		}
		email := ""
		if claims.EmailVerified != nil && *claims.EmailVerified && claims.Email != nil {
			email = strings.TrimSpace(*claims.Email)
		}
		return upstreamprovider.SubjectResult{ProviderID: provider.Info.ID, Subject: claims.Subject, IdentityNamespace: namespace}, email, claims, nil
	case upstreamprovider.ProviderKindGitHub, upstreamprovider.ProviderKindOAuthUserInfo:
		if result.IDToken != "" || result.Subject == nil || result.Subject.ProviderID != provider.Info.ID {
			return upstreamprovider.SubjectResult{}, "", nil, errors.New("invalid provider response")
		}
		subject := *result.Subject
		subject.IdentityNamespace = namespace
		return subject, "", nil, nil
	default:
		return upstreamprovider.SubjectResult{}, "", nil, errors.New("unsupported provider kind")
	}
}

func (s *OIDCService) exchangeProvider(provider OIDCProviderConfig) (upstreamprovider.TokenExchanger, error) {
	if s.exchange != nil {
		return s.exchange(provider.Config, provider.Secret)
	}
	secrets := map[string]string{}
	if provider.Secret != "" {
		secrets[provider.Info.ID] = provider.Secret
	}
	return upstreamprovider.NewOAuth2TokenExchanger(map[string]upstreamprovider.Config{provider.Info.ID: provider.Config}, secrets, s.client)
}

func (s *OIDCService) verifyProvider(provider OIDCProviderConfig) (upstreamprovider.TokenVerifier, error) {
	if s.verify != nil {
		return s.verify(provider.Config)
	}
	return upstreamprovider.NewJWKSVerifier(map[string]upstreamprovider.Config{provider.Info.ID: provider.Config}, s.client)
}

func providerOnboardingFields(fields []Field, email string, claims *upstreamprovider.IDTokenClaims) map[string]any {
	values := map[string]any{}
	given, family := "", ""
	if claims != nil {
		if claims.GivenName != nil {
			given = strings.TrimSpace(*claims.GivenName)
		}
		if claims.FamilyName != nil {
			family = strings.TrimSpace(*claims.FamilyName)
		}
	}
	for _, field := range fields {
		switch field.Name {
		case "email":
			if email != "" {
				values[field.Name] = email
			}
		case "given_name", "first_name":
			if given != "" {
				values[field.Name] = given
			}
		case "family_name", "last_name":
			if family != "" {
				values[field.Name] = family
			}
		case "name", "display_name":
			if name := strings.TrimSpace(strings.TrimSpace(given + " " + family)); name != "" {
				values[field.Name] = name
			}
		}
	}
	return values
}

func (s *OIDCService) fail(w http.ResponseWriter, r *http.Request, status int, message string, d *Definition) {
	s.handler.renderError(w, r, status, message, d)
}

func (s *OIDCService) setFlowCookies(w http.ResponseWriter, binding, state, linkSession string, maxAge int) {
	for name, value := range map[string]string{oidcBindingCookie: binding, oidcStateCookie: state} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/upstream/", MaxAge: maxAge, Secure: s.secureCookies, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	}
	if linkSession != "" || maxAge < 0 {
		http.SetCookie(w, &http.Cookie{Name: oidcLinkSessionCookie, Value: linkSession, Path: "/upstream/", MaxAge: maxAge, Secure: s.secureCookies, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	}
}

func (s *OIDCService) clearFlowCookies(w http.ResponseWriter) {
	s.setFlowCookies(w, "", "", "", -1)
}

func (s *OIDCService) storeSessionCookieName(collectionID string) string {
	return s.handler.sessionCookieName(collectionID)
}

func randomOIDCToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}
