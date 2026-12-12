package logincollection

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/upstreamprovider"
)

const (
	oidcStateCookie       = "goauthy_lc_oidc_state"
	oidcBindingCookie     = "goauthy_lc_oidc_binding"
	oidcLinkSessionCookie = "goauthy_lc_oidc_link_session"
)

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

func (h *Handler) providerLinks(ctx context.Context, d Definition, linked map[string]bool, mode string) []ProviderLink {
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
	binding, err := randomOIDCToken()
	if err != nil {
		s.fail(w, r, http.StatusServiceUnavailable, "Provider sign-in is unavailable", &d)
		return
	}
	callbackURI := s.callbackURI(providerID)
	result, err := upstreamprovider.GenerateAuthorizationURL(r.Context(), upstreamprovider.DefaultCryptoProvider(), provider.Config, s.transactions, upstreamprovider.AuthorizationParams{
		CallbackURI: callbackURI, Scopes: provider.Config.Scopes, ProviderSource: provider.Config.ProviderSource, RuntimeVersion: provider.Config.RuntimeVersion,
		UserTableID: collectionID, UserTableLinkUserID: linkUserID, UserTableLinkSessionDigest: linkSessionDigest, UserTableReauth: mode == "reauth",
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
		s.completeReauth(w, r, d, tx, providerID, externalKey, claims)
		return
	}
	if tx.UserTableLinkUserID != "" {
		s.completeLink(w, r, d, tx, providerID, externalKey)
		return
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
	s.handler.setSessionCookie(w, d.ID, session.Token, session.ExpiresAt)
	s.handler.redirect(w, r, s.handler.basePath(d.ID)+"/account")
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

func (s *OIDCService) completeReauth(w http.ResponseWriter, r *http.Request, d Definition, tx upstreamprovider.Transaction, providerID, externalKey string, claims *upstreamprovider.IDTokenClaims) {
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
