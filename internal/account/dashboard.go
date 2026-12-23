package account

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/ui"
)

//go:embed dashboard.html dashboard.js dashboard.css locale.js connections.js connection_grants.js devices.js consent.js
var dashboardFS embed.FS

var dashboardTemplate = template.Must(template.Must(ui.NewTemplates("dashboard.html")).ParseFS(dashboardFS, "dashboard.html"))

func (h *Handler) SetBrandResolver(resolve func(context.Context) (branding.Brand, error)) {
	h.brand = resolve
}

// Dashboard serves the current browser account, never bearer/API-key authority.
// Existing mutation handlers remain the only password/profile policy authority.
func (h *Handler) Dashboard(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	if r == nil || r.URL == nil || r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if r.Header.Values("Authorization") != nil {
		unauthorized(w)
		return
	}
	// An OIDC return keeps cross-site fetch metadata across redirects. Allow
	// the read-only account document to be opened as a top-level navigation;
	// account data, embedded documents, assets and mutations stay protected.
	topLevelAccount := r.URL.Path == "/account" && r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
	if crossSite(r) && !topLevelAccount {
		forbidden(w)
		return
	}
	if r.URL.RawQuery != "" || r.URL.RawPath != "" {
		http.NotFound(w, r)
		return
	}
	switch r.URL.Path {
	case "/account", "/account/data", "/account/app.js", "/account/locale.js", "/account/connections.js", "/account/connection-grants.js", "/account/devices.js", "/account/consent.js", "/account/account.css":
	default:
		http.NotFound(w, r)
		return
	}
	var (
		session browser.Session
		token   string
		ok      bool
	)
	if r.URL.Path == "/account" || r.URL.Path == "/account/data" {
		session, token, ok = h.session(r)
	} else {
		session, token, ok = h.sessionReadOnly(r)
	}
	if !ok {
		if r.URL.Path == "/account" && strings.Contains(r.Header.Get("Accept"), "text/html") {
			issuer, _ := url.Parse(h.issuer)
			http.Redirect(w, r, strings.TrimRight(issuer.Path, "/")+"/account/login", http.StatusSeeOther)
			return
		}
		unauthorized(w)
		return
	}
	issuer, _ := url.Parse(h.issuer)
	base := strings.TrimRight(issuer.Path, "/")
	if r.URL.Path == "/account/data" {
		profile, passkeyOnly, err := h.identity.AccountDataBySubject(r.Context(), session.Subject)
		if err != nil {
			if errors.Is(err, identity.ErrInactiveSubject) && !errors.Is(err, identity.ErrAccountDataMode) {
				unauthorized(w)
			} else {
				http.Error(w, "Account unavailable", http.StatusServiceUnavailable)
			}
			return
		}
		csrf, err := browser.DeriveCSRFToken(token)
		if err != nil {
			unauthorized(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"subject": profile.Subject, "email": profile.Email, "email_verified": profile.EmailVerified,
			"preferred_username": profile.PreferredUsername, "given_name": profile.GivenName, "family_name": profile.FamilyName,
			"csrf_token": csrf, "base_path": base, "password_policy": policyResponse(h.rules),
			"features": map[string]bool{
				"password": !passkeyOnly, "passkeys": h.passkeys != nil,
				"passkey_conversion": !passkeyOnly && h.passkeys != nil && session.AuthenticationMethod == "mfa" && session.PeerIP != "",
			},
		})
		return
	}
	switch r.URL.Path {
	case "/account/app.js", "/account/locale.js", "/account/connections.js", "/account/connection-grants.js", "/account/devices.js", "/account/consent.js", "/account/account.css":
		name, media := "dashboard.js", "text/javascript; charset=utf-8"
		if strings.HasSuffix(r.URL.Path, "locale.js") {
			name = "locale.js"
		}
		if strings.HasSuffix(r.URL.Path, "connections.js") {
			name = "connections.js"
		}
		if strings.HasSuffix(r.URL.Path, "connection-grants.js") {
			name = "connection_grants.js"
		}
		if strings.HasSuffix(r.URL.Path, "devices.js") {
			name = "devices.js"
		}
		if strings.HasSuffix(r.URL.Path, "consent.js") {
			name = "consent.js"
		}
		if strings.HasSuffix(r.URL.Path, ".css") {
			name, media = "dashboard.css", "text/css; charset=utf-8"
		}
		w.Header().Set("Content-Type", media)
		data, _ := dashboardFS.ReadFile(name)
		_, _ = w.Write(data)
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		language := i18n.UILanguageFromRequest(r)
		w.Header().Set("Content-Language", language)
		w.Header().Add("Vary", "Accept-Language")
		w.Header().Add("Vary", "Cookie")
		var (
			admin    bool
			adminErr error
			brand    = branding.Brand{Name: "GoAuthy"}
			brandErr error
			wg       sync.WaitGroup
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			admin, adminErr = h.isAdminResult(r.Context(), session.Subject)
		}()
		if h.brand != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				brand, brandErr = h.brand(r.Context())
			}()
		}
		wg.Wait()
		if brandErr != nil {
			http.Error(w, "Brand unavailable", http.StatusServiceUnavailable)
			return
		}
		isAdmin := adminErr == nil && admin
		_ = dashboardTemplate.Execute(w, struct {
			BasePath, Language string
			IsAdmin            bool
			Brand              branding.Brand
		}{base, language, isAdmin, brand})
	}
}
