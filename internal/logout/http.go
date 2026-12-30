package logout

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/goauthy/internal/ui"
)

const (
	logoutFormLimit       = 12 << 10
	confirmationLifetime  = 5 * time.Minute
	logoutConfirmationKey = "confirmation"
	logoutRequestPrefix   = "logout-"
)

var confirmationPage = template.Must(template.Must(ui.NewTemplates("logout-confirmation")).Parse(`<!doctype html><html lang="{{.Language}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="theme-color" content="#faf9f5">{{template "goauthy-head" .BasePath}}{{if .Brand.FaviconURL}}<link rel="icon" href="{{.BasePath}}{{.Brand.FaviconURL}}">{{end}}<link rel="stylesheet" href="{{.BasePath}}/auth/v1/theme/global.css">{{if .Brand.ThemeURL}}<link rel="stylesheet" href="{{.BasePath}}{{.Brand.ThemeURL}}">{{end}}<title data-i18n="Sign out">{{.SignOut}}</title></head><body class="auth-page" data-locale-mode="in-place"><header class="auth-topbar"><a class="auth-brand" href="{{.BasePath}}/">{{template "goauthy-brand" (dict "Base" .BasePath "LogoURL" .Brand.LogoURL "LogoDarkURL" .Brand.LogoDarkURL "Name" .Brand.Name)}}</a><div class="auth-topbar-controls">{{template "button" (dict "Type" "button" "Variant" "outline" "Size" "icon" "AriaLabel" "Switch theme" "Class" "theme-toggle-btn" "Attrs" (dict "data-theme-cycle" ""))}} {{template "select" (dict "Class" "language-select" "AriaLabel" "Language" "Value" .Language "Options" (list (dict "Value" "en" "Label" "English") (dict "Value" "ko" "Label" "한국어")) "Attrs" (dict "data-language-select" ""))}}</div></header><main class="auth-panel"><h1 data-i18n="Sign out">{{.SignOut}}</h1><p data-i18n="Confirm that you want to sign out.">{{.ConfirmSignOut}}</p><form method="post" action="logout"><input type="hidden" name="confirmation" value="{{.Interaction}}">{{template "button" (dict "Type" "submit" "Label" .SignOut "Attrs" (dict "data-i18n" "Sign out"))}}</form><p class="auth-return"><a href="{{.BasePath}}/account" data-i18n="Cancel and return to my account">{{if eq .Language "ko"}}취소하고 내 계정으로{{else}}Cancel and return to my account{{end}}</a></p></main><script src="{{.BasePath}}/auth/v1/ui/theme.js" data-mode-only defer></script><script src="{{.BasePath}}/auth/v1/branding/locale.js" defer></script></body></html>`))

var errLogoutUnavailable = errors.New("logout state unavailable")

// Handler is the browser and backend boundary for RP-initiated logout. It
// reloads public keys from Rhiza for every request so key rotation does not
// leave a stale verifier in process memory.
type Handler struct {
	issuer        string
	db            storage.Database
	browser       *browser.Store
	oauth         *oauth.Server
	clients       []Client
	resolveClient ClientResolver
	fedcmEnabled  bool
	brand         func(context.Context) (branding.Brand, error)
	clientBrand   func(context.Context, string) (branding.Brand, error)
}

// SetBrandResolver configures common branding for the logout confirmation page.
func (h *Handler) SetBrandResolver(resolve func(context.Context) (branding.Brand, error)) {
	h.brand = resolve
}

// SetClientBrandResolver configures per-client branding when a valid client_id is present.
func (h *Handler) SetClientBrandResolver(resolve func(context.Context, string) (branding.Brand, error)) {
	h.clientBrand = resolve
}

func (h *Handler) resolveClientBrand(ctx context.Context, clientID string) branding.Brand {
	if h.clientBrand != nil && clientID != "" {
		if resolved, err := h.clientBrand(ctx, clientID); err == nil {
			if strings.TrimSpace(resolved.Name) == "" {
				resolved.Name = "GoAuthy"
			}
			return resolved
		}
	}
	return branding.ResolveOptional(ctx, h.brand)
}

// ClientResolver returns the current registry view for a client ID. The
// handler calls it for each logout request so disabled or deleted clients do
// not remain authorized by a startup snapshot.
type ClientResolver func(context.Context, string) (Client, bool, error)

func NewHandler(issuer string, db storage.Database, browserStore *browser.Store, oauthServer *oauth.Server, clients []Client, resolvers ...ClientResolver) (*Handler, error) {
	normalized, err := oidc.NormalizeIssuer(issuer)
	if err != nil {
		return nil, err
	}
	issuer = normalized
	if _, err := browser.CookieName(issuer); err != nil {
		return nil, err
	}
	if storage.IsNilDatabase(db) || browserStore == nil || oauthServer == nil {
		return nil, errors.New("logout handler requires database, browser store, and OAuth server")
	}
	if _, err := validateClients(clients); err != nil {
		return nil, err
	}
	if len(resolvers) > 1 {
		return nil, errors.New("logout handler accepts at most one client resolver")
	}
	var resolveClient ClientResolver
	if len(resolvers) == 1 {
		resolveClient = resolvers[0]
	}
	return &Handler{issuer: issuer, db: db, browser: browserStore, oauth: oauthServer, clients: append([]Client(nil), clients...), resolveClient: resolveClient}, nil
}

// EnableFedCM opts this handler into deleting the separate cross-site session
// cookie. The cookie is HTTPS-only by browser policy.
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

// ServeHTTP accepts GET for browser navigation and form POST for confirmation
// or a backend ID-token-hint logout request.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	logoutSecurityHeaders(w)
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	form, err := parseLogoutForm(w, r)
	if err != nil {
		http.Error(w, "Invalid logout request", http.StatusBadRequest)
		return
	}
	current, cookieToken, hasCurrent, err := h.currentSession(r)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	if form.confirmation != "" {
		h.confirm(w, r, form.confirmation, current, cookieToken, hasCurrent)
		return
	}
	if form.idTokenHint == "" && !hasCurrent && (form.clientID != "" || form.redirectURI != "" || form.state != "") {
		http.Error(w, "Invalid logout request", http.StatusBadRequest)
		return
	}
	decision, err := h.plan(r.Context(), Request{IDTokenHint: form.idTokenHint, ClientID: form.clientID, PostLogoutRedirectURI: form.redirectURI, State: form.state, CurrentSubject: current.Subject, CurrentSessionID: current.ID})
	if err != nil {
		if errors.Is(err, errLogoutUnavailable) {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "Invalid logout request", http.StatusBadRequest)
		return
	}
	switch decision.Action {
	case ActionRootRedirect:
		http.Redirect(w, r, decision.RedirectURI, http.StatusSeeOther)
	case ActionConfirm:
		if !hasCurrent {
			http.Error(w, "Invalid logout request", http.StatusBadRequest)
			return
		}
		h.renderConfirmation(w, r, cookieToken, confirmationPayload{ClientID: decision.ClientID, RedirectURI: form.redirectURI, State: form.state})
	case ActionLogout:
		if err := h.revoke(r.Context(), decision.SessionID); err != nil {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		currentLogout := hasCurrent && current.ID == decision.SessionID && current.Subject == decision.Subject
		if currentLogout {
			if err := h.deleteSessionCookies(w); err != nil {
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		}
		if r.Method == http.MethodPost && !hasCurrent && len(r.Header.Values("Sec-Fetch-Site")) == 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h.redirect(w, r, decision.RedirectURI)
	default:
		http.Error(w, "Invalid logout request", http.StatusBadRequest)
	}
}

type logoutForm struct {
	idTokenHint, clientID, redirectURI, state, confirmation string
}

func parseLogoutForm(w http.ResponseWriter, r *http.Request) (logoutForm, error) {
	var values url.Values
	var err error
	if r.Method == http.MethodGet {
		if len(r.URL.RawQuery) > logoutFormLimit {
			return logoutForm{}, ErrInvalidRequest
		}
		values, err = url.ParseQuery(r.URL.RawQuery)
	} else {
		if r.URL.RawQuery != "" || len(r.Header.Values("Content-Type")) != 1 {
			return logoutForm{}, ErrInvalidRequest
		}
		mediaType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if mediaErr != nil || mediaType != "application/x-www-form-urlencoded" {
			return logoutForm{}, ErrInvalidRequest
		}
		r.Body = http.MaxBytesReader(w, r.Body, logoutFormLimit)
		if err = r.ParseForm(); err == nil {
			values = r.PostForm
		}
	}
	if err != nil {
		return logoutForm{}, ErrInvalidRequest
	}
	allowed := map[string]bool{"id_token_hint": true, "client_id": true, "post_logout_redirect_uri": true, "state": true, logoutConfirmationKey: r.Method == http.MethodPost}
	for key, value := range values {
		if !allowed[key] || len(value) != 1 {
			return logoutForm{}, ErrInvalidRequest
		}
	}
	form := logoutForm{idTokenHint: values.Get("id_token_hint"), clientID: values.Get("client_id"), redirectURI: values.Get("post_logout_redirect_uri"), state: values.Get("state"), confirmation: values.Get(logoutConfirmationKey)}
	if form.confirmation != "" && (len(values) != 1 || len(form.confirmation) > 512) {
		return logoutForm{}, ErrInvalidRequest
	}
	if len(form.idTokenHint) > maxHintLength || len(form.state) > maxStateLength {
		return logoutForm{}, ErrInvalidRequest
	}
	return form, nil
}

func (h *Handler) plan(ctx context.Context, request Request) (Decision, error) {
	keys, err := oidc.LoadJWKSKeys(ctx, h.db, time.Now().UTC())
	if err != nil {
		return Decision{}, fmt.Errorf("%w: load signing keys", errLogoutUnavailable)
	}
	configured := append([]Client(nil), h.clients...)
	if h.resolveClient != nil {
		known := make(map[string]struct{}, len(configured))
		for _, client := range configured {
			known[client.ID] = struct{}{}
		}
		clientIDs := []string{request.ClientID}
		if request.IDTokenHint != "" && request.ClientID == "" {
			clientIDs = append(clientIDs, hintedAudienceCandidates(request.IDTokenHint)...)
		}
		for _, clientID := range clientIDs {
			if clientID == "" {
				continue
			}
			if _, exists := known[clientID]; exists {
				continue
			}
			client, exists, err := h.resolveClient(ctx, clientID)
			if err != nil {
				return Decision{}, fmt.Errorf("%w: resolve logout client", errLogoutUnavailable)
			}
			if exists {
				configured = append(configured, client)
				known[client.ID] = struct{}{}
			}
		}
	}
	engine, err := New(Config{Issuer: h.issuer, Keys: jose.JSONWebKeySet{Keys: keys}, Clients: configured})
	if err != nil {
		return Decision{}, err
	}
	return engine.plan(request, func(decision Decision) (bool, error) {
		tableSession, found, err := h.oauth.MatchUserTableLogout(ctx, decision.Subject, decision.SessionID, decision.ClientID)
		if err != nil {
			return false, fmt.Errorf("%w: load table session", errLogoutUnavailable)
		}
		if tableSession && !found {
			return false, ErrInvalidHint
		}
		return tableSession, nil
	})
}

// hintedAudienceCandidates reads only the untrusted audience claim to find
// current registry candidates. Engine.Plan still verifies the token signature,
// issuer, audience, authorized party, and session claims before acting.
func hintedAudienceCandidates(hint string) []string {
	parts := strings.Split(hint, ".")
	if len(parts) != 3 || len(parts[1]) > maxHintLength {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims struct {
		Audience json.RawMessage `json:"aud"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return nil
	}
	var candidates []string
	var single string
	if json.Unmarshal(claims.Audience, &single) == nil {
		candidates = append(candidates, single)
	} else {
		_ = json.Unmarshal(claims.Audience, &candidates)
	}
	if len(candidates) > 32 {
		candidates = candidates[:32]
	}
	return candidates
}

func (h *Handler) currentSession(r *http.Request) (browser.Session, string, bool, error) {
	name, err := browser.CookieName(h.issuer)
	if err != nil {
		return browser.Session{}, "", false, err
	}
	cookie, err := r.Cookie(name)
	if err != nil || cookie.Value == "" {
		return browser.Session{}, "", false, nil
	}
	session, err := h.browser.LoadSessionReadOnlyForPeer(r.Context(), cookie.Value, browser.PeerIPFromContext(r.Context()))
	if err != nil {
		if errors.Is(err, browser.ErrNotFound) || errors.Is(err, browser.ErrExpired) || errors.Is(err, browser.ErrRevoked) || errors.Is(err, browser.ErrPeerIPMismatch) {
			return browser.Session{}, "", false, nil
		}
		return browser.Session{}, "", false, fmt.Errorf("%w: load browser session", errLogoutUnavailable)
	}
	if !session.Authenticated() {
		return browser.Session{}, "", false, nil
	}
	return session, cookie.Value, true, nil
}

type confirmationPayload struct {
	ClientID    string `json:"client_id"`
	RedirectURI string `json:"post_logout_redirect_uri"`
	State       string `json:"state"`
}

func (h *Handler) renderConfirmation(w http.ResponseWriter, r *http.Request, cookieToken string, payload confirmationPayload) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	requestID, err := newConfirmationID()
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	interaction, err := h.browser.CreateAuthorizationInteraction(r.Context(), cookieToken, requestID, encoded, time.Now().Add(confirmationLifetime))
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", logoutConfirmationCSP(payload.RedirectURI))
	messages := i18n.MessagesFor(i18n.UILanguageFromRequest(r))
	localizedLogoutHTMLHeaders(w, messages.Language)
	issuerURL, _ := url.Parse(h.issuer)
	_ = confirmationPage.Execute(w, confirmationPageData{BasePath: strings.TrimRight(issuerURL.Path, "/"), Interaction: interaction.Token, Brand: h.resolveClientBrand(r.Context(), payload.ClientID), Messages: messages})
}

type confirmationPageData struct {
	BasePath    string
	Interaction string
	Brand       branding.Brand
	i18n.Messages
}

func (h *Handler) confirm(w http.ResponseWriter, r *http.Request, token string, current browser.Session, cookieToken string, hasCurrent bool) {
	if r.Method != http.MethodPost || !hasCurrent || !sameOrigin(r.Header.Values("Sec-Fetch-Site")) {
		http.Error(w, "Invalid logout request", http.StatusForbidden)
		return
	}
	interaction, err := h.browser.ConsumeAuthorizationInteraction(r.Context(), cookieToken, token)
	if err != nil {
		if !errors.Is(err, browser.ErrNotFound) && !errors.Is(err, browser.ErrExpired) && !errors.Is(err, browser.ErrRevoked) && !errors.Is(err, browser.ErrConsumed) {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "Invalid logout request", http.StatusForbidden)
		return
	}
	if !strings.HasPrefix(interaction.RequestID, logoutRequestPrefix) || interaction.Subject != current.Subject {
		http.Error(w, "Invalid logout request", http.StatusForbidden)
		return
	}
	var payload confirmationPayload
	if json.Unmarshal(interaction.Payload, &payload) != nil || payload.ClientID == "" && (payload.RedirectURI != "" || payload.State != "") {
		http.Error(w, "Invalid logout request", http.StatusBadRequest)
		return
	}
	decision, err := h.plan(r.Context(), Request{ClientID: payload.ClientID, PostLogoutRedirectURI: payload.RedirectURI, State: payload.State, CurrentSubject: current.Subject, CurrentSessionID: current.ID})
	if errors.Is(err, errLogoutUnavailable) {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	if err != nil || decision.Action != ActionConfirm {
		http.Error(w, "Invalid logout request", http.StatusBadRequest)
		return
	}
	if err := h.revoke(r.Context(), current.ID); err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	if err := h.deleteSessionCookies(w); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	h.redirect(w, r, decision.RedirectURI)
}

func (h *Handler) deleteSessionCookies(w http.ResponseWriter) error {
	cookie, err := browser.DeleteSessionCookie(h.issuer)
	if err != nil {
		return err
	}
	http.SetCookie(w, cookie)
	passkeyCookie, err := browser.DeletePasskeyCookie(h.issuer)
	if err != nil {
		return err
	}
	http.SetCookie(w, passkeyCookie)
	if h.fedcmEnabled {
		fedcmCookie, err := browser.DeleteFedCMSessionCookie(h.issuer)
		if err != nil {
			return err
		}
		http.SetCookie(w, fedcmCookie)
	}
	return nil
}

func (h *Handler) revoke(ctx context.Context, sessionID string) error {
	return h.oauth.RevokeOIDCSession(ctx, sessionID)
}

func (h *Handler) redirect(w http.ResponseWriter, r *http.Request, location string) {
	if location == "" {
		location = strings.TrimRight(h.issuer, "/") + "/"
	}
	http.Redirect(w, r, location, http.StatusSeeOther)
}

func newConfirmationID() (string, error) {
	bytes := make([]byte, 24)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return logoutRequestPrefix + base64.RawURLEncoding.EncodeToString(bytes), nil
}

func sameOrigin(values []string) bool {
	return len(values) == 1 && strings.EqualFold(strings.TrimSpace(values[0]), "same-origin")
}

func logoutSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", logoutConfirmationCSP(""))
	w.Header().Set("X-Frame-Options", "DENY")
}

func logoutConfirmationCSP(redirectURI string) string {
	formAction := "'self'"
	if u, err := url.Parse(redirectURI); err == nil && (strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "http")) && u.Host != "" {
		formAction += " " + strings.ToLower(u.Scheme) + "://" + u.Host
	}
	return "default-src 'none'; style-src 'self'; script-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; form-action " + formAction + "; frame-ancestors 'none'"
}

func localizedLogoutHTMLHeaders(w http.ResponseWriter, language string) {
	w.Header().Set("Content-Language", language)
	w.Header().Add("Vary", "Accept-Language")
	w.Header().Add("Vary", "Cookie")
}
