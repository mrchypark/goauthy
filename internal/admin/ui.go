package admin

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/ui"
	"html/template"
	"net/http"
	"net/url"
	"strings"
)

//go:embed admin.html theme_page.html theme_colors.js admin.css locale.js module_locale.js elysdui.js admin.js dashboard.js catalog.js sessions.js collections.js login_collections.js clients.js themes.js providers.js login_providers.js blacklist.js events.js templates.js
var uiFS embed.FS

var adminShellMessages = map[string]string{
	"Skip to administration":          "관리 화면으로 건너뛰기",
	"Menu":                            "메뉴",
	"Dashboard":                       "대시보드",
	"Operators":                       "운영자",
	"Service users":                   "서비스 사용자",
	"Brand":                           "브랜드",
	"Clients":                         "클라이언트",
	"Roles":                           "역할",
	"Groups":                          "그룹",
	"API keys":                        "API 키",
	"Scopes":                          "범위",
	"Attributes":                      "속성",
	"Collections":                     "컬렉션",
	"User tables":                     "사용자 테이블",
	"Providers":                       "공급자",
	"Login providers":                 "로그인 제공자",
	"Sessions":                        "세션",
	"Events":                          "이벤트",
	"Blacklist":                       "차단 목록",
	"Templates":                       "템플릿",
	"Home":                            "홈",
	"My account ↗":                    "내 계정 ↗",
	"Log out":                         "로그아웃",
	"Loading administration console…": "관리 콘솔을 불러오는 중…",
}

func adminShellText(lang, key string) string {
	if lang == "ko" {
		if text, ok := adminShellMessages[key]; ok {
			return text
		}
	}
	return key
}

var adminTemplate = template.Must(template.Must(ui.NewTemplates("admin.html")).Funcs(template.FuncMap{
	"t": adminShellText,
}).ParseFS(uiFS, "admin.html"))

type CSRFTokenProvider func(http.ResponseWriter, *http.Request) bool

type EmailTemplateInfo struct {
	Subject   string
	Header    string
	Text      string
	ClickLink string
	Validity  string
	Expires   string
	Button    string
	Footer    string
}

type EmailTemplateProvider interface {
	Render(typ, lang string) (EmailTemplateInfo, error)
	Types() []string
	Languages(typ string) []string
}

type UI struct {
	browserAdmin BrowserAdministrator
	basePath     string
	csrf         CSRFTokenProvider
	templates    EmailTemplateProvider
	brand        func(context.Context) (branding.Brand, error)
	themes       *branding.ThemeStore
	logos        *branding.ClientLogoStore
	apiKeys      *apikey.Store
	csrfToken    func(*http.Request) string
}

func NewUI(browserAdmin BrowserAdministrator) (*UI, error) {
	if browserAdmin == nil {
		return nil, errors.New("admin UI requires browser administrator")
	}
	return &UI{browserAdmin: browserAdmin}, nil
}

// SetIssuer configures links from the same validated issuer used by the router.
func (u *UI) SetIssuer(issuer string) {
	parsed, err := url.Parse(issuer)
	if err == nil {
		u.basePath = strings.TrimRight(parsed.EscapedPath(), "/")
	}
}

func (u *UI) localPaths(data []byte) []byte {
	if u.basePath == "" {
		return data
	}
	text := string(data)
	for _, quote := range []string{`"`, "'", "`"} {
		for _, path := range []string{"/auth/v1/", "/account", "/oidc/"} {
			text = strings.ReplaceAll(text, quote+path, quote+u.basePath+path)
		}
	}
	text = strings.ReplaceAll(text, `href="/"`, `href="`+u.basePath+`/"`)
	return []byte(text)
}

func (u *UI) SetCSRFTokenProvider(provider CSRFTokenProvider) { u.csrf = provider }
func (u *UI) SetTemplateProvider(p EmailTemplateProvider)     { u.templates = p }
func (u *UI) SetBrandResolver(resolve func(context.Context) (branding.Brand, error)) {
	u.brand = resolve
}

func (u *UI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; frame-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	if r == nil || r.URL == nil {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	clientID, isGlobal, isThemeRoute := parseThemeEditorRoute(r.URL.Path)
	isThemePreview := r.URL.Path == "/auth/v1/admin/theme-preview"
	if r.Method != http.MethodGet && !(u.themes != nil && isThemeRoute && r.Method == http.MethodPost) {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Values("Authorization") != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	// UI query strings select previews and filters, not authentication authority.
	authRequest := r.Clone(r.Context())
	authRequest.URL.RawQuery = ""
	authRequest.URL.ForceQuery = false
	htmlPage := wantsHTML(r) && !strings.HasSuffix(r.URL.Path, ".js") && !strings.HasSuffix(r.URL.Path, ".css") && r.URL.Path != "/auth/v1/admin/csrf" && !strings.HasPrefix(r.URL.Path, "/auth/v1/admin/email-templates")
	if htmlPage {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	if !u.browserAdmin(w, authRequest, r.Method == http.MethodPost) {
		if htmlPage && r.Method == http.MethodGet {
			renderAccessPage(w, r, u.basePath, branding.ResolveOptional(r.Context(), u.brand))
		}
		return
	}
	if u.themes != nil && isThemePreview && r.Method == http.MethodGet {
		u.handleThemePreview(w, r)
		return
	}
	if u.themes != nil && r.URL.Path == "/auth/v1/admin/theme-preview.css" && r.Method == http.MethodGet {
		u.handleThemePreviewCSS(w, r)
		return
	}
	if u.themes != nil && isThemeRoute {
		if r.Method == http.MethodPost {
			u.handleThemeEditor(w, authRequest, clientID, isGlobal)
		} else {
			u.handleThemeEditor(w, r, clientID, isGlobal)
		}
		return
	}
	if u.themes != nil && r.Method == http.MethodGet && (r.URL.Path == "/auth/v1/admin/dashboard" || r.URL.Path == "/auth/v1/admin/") {
		u.handleDashboardPage(w, r)
		return
	}
	if u.themes != nil && r.Method == http.MethodGet && r.URL.Path == "/auth/v1/admin/templates" {
		u.handleTemplatesPage(w, r)
		return
	}
	if r.URL.Path == "/auth/v1/admin/csrf" {
		if u.csrf == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		u.csrf(w, r)
		return
	}
	if r.URL.Path == "/auth/v1/admin/email-templates" {
		u.handleEmailTemplateList(w, r)
		return
	}
	if r.URL.Path == "/auth/v1/admin/email-templates/preview" {
		u.handleEmailTemplatePreview(w, r)
		return
	}
	if r.URL.Path == "/auth/v1/admin/app.js" {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		for _, name := range []string{"locale.js", "module_locale.js", "elysdui.js", "dashboard.js", "catalog.js", "sessions.js", "collections.js", "login_collections.js", "clients.js", "themes.js", "providers.js", "login_providers.js", "blacklist.js", "events.js", "templates.js", "admin.js"} {
			data, _ := uiFS.ReadFile(name)
			_, _ = w.Write(u.localPaths(data))
			_, _ = w.Write([]byte("\n;\n"))
		}
		return
	}
	if r.URL.Path == "/auth/v1/admin/admin.css" {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		data, _ := uiFS.ReadFile("admin.css")
		_, _ = w.Write(data)
		return
	}
	if r.URL.Path == "/auth/v1/admin/theme-colors.js" {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		data, _ := uiFS.ReadFile("theme_colors.js")
		_, _ = w.Write(data)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	brand, err := u.resolveAdminBrand(r, "")
	if err != nil {
		http.Error(w, "Brand unavailable", http.StatusServiceUnavailable)
		return
	}
	language := i18n.UILanguageFromRequest(r)
	w.Header().Set("Content-Language", language)
	w.Header().Add("Vary", "Accept-Language")
	w.Header().Add("Vary", "Cookie")
	sidebarHTML := u.buildAdminSidebar(language, r.URL.Path, brand)
	crumbs := []map[string]any{
		{"Label": adminShellText(language, "Admin"), "Href": u.basePath + "/auth/v1/admin"},
	}
	toolbarHTML := execAdminTpl("app-toolbar", map[string]any{
		"Leading":  execAdminTpl("breadcrumb", map[string]any{"Items": crumbs}),
		"Trailing": execAdminTpl("button", map[string]any{"Type": "button", "Variant": "outline", "Size": "icon", "AriaLabel": "Switch theme", "Class": "theme-toggle-btn", "Attrs": map[string]string{"data-theme-cycle": ""}}),
	})
	mainHTML := template.HTML(fmt.Sprintf(`<div id="app"><p class="state" data-i18n="Loading administration console…">%s</p></div>`, template.HTMLEscapeString(adminShellText(language, "Loading administration console…"))))
	var data bytes.Buffer
	if err := adminTemplate.Execute(&data, struct {
		Language, BasePath, SidebarLabel      string
		Brand                                 branding.Brand
		SidebarHTML, ToolbarHTML, MainHTML    template.HTML
	}{language, u.basePath, adminShellText(language, "Administration"), brand, sidebarHTML, toolbarHTML, mainHTML}); err != nil {
		http.Error(w, "Brand unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write(u.localPaths(data.Bytes()))
}

func (u *UI) handleEmailTemplateList(w http.ResponseWriter, r *http.Request) {
	if u.templates == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"types":[],"languages":{}}`))
		return
	}
	types := u.templates.Types()
	langs := make(map[string][]string, len(types))
	for _, t := range types {
		langs[t] = u.templates.Languages(t)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"types": types, "languages": langs})
}

func (u *UI) handleEmailTemplatePreview(w http.ResponseWriter, r *http.Request) {
	// Only the authenticated preview may be framed by this same-origin console.
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; base-uri 'none'; frame-ancestors 'self'; form-action 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	typ := r.URL.Query().Get("type")
	lang := r.URL.Query().Get("lang")
	if typ == "" || lang == "" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("<p class=\"ui-alert error\" data-tone=\"error\" role=\"alert\">type and lang query parameters required</p>"))
		return
	}
	if u.templates == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("<p class=\"ui-alert error\" data-tone=\"error\" role=\"alert\">email template provider unavailable</p>"))
		return
	}
	info, err := u.templates.Render(typ, lang)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, "<p class=\"ui-alert error\" data-tone=\"error\" role=\"alert\">%s</p>", template.HTMLEscapeString(err.Error()))
		return
	}
	sampleURL := "https://auth.example.com/reset?token=sample-token-abc123"
	sampleNewEmail := "newuser@example.com"
	sampleOTP := "123456"
	switch typ {
	case "password_reset", "password_new":
		info.ClickLink = strings.ReplaceAll(info.ClickLink, "{{.ResetURL}}", sampleURL)
	case "registered_already":
	case "email_change_confirm":
		info.Text = strings.ReplaceAll(info.Text, "{{.NewEmail}}", sampleNewEmail)
	}
	var head bytes.Buffer
	if err := adminTemplate.ExecuteTemplate(&head, "goauthy-head", u.basePath); err != nil {
		http.Error(w, "Preview unavailable", http.StatusServiceUnavailable)
		return
	}
	brand := branding.ResolveOptional(r.Context(), u.brand)
	themeLink := ""
	if strings.HasPrefix(brand.ThemeURL, "/") && !strings.HasPrefix(brand.ThemeURL, "//") {
		themeLink = fmt.Sprintf(`<link rel="stylesheet" href="%s%s">`, template.HTMLEscapeString(u.basePath), template.HTMLEscapeString(brand.ThemeURL))
	}
	mode := r.URL.Query().Get("mode")
	htmlThemeAttr := ""
	bodyClass := "email-preview"
	if mode == "light" || mode == "dark" {
		htmlThemeAttr = fmt.Sprintf(` data-theme="%s"`, mode)
		bodyClass = "email-preview theme-" + mode
	}
	sampleExpires := "Dec 4, 2026, 6:00 PM UTC"
	if lang == "ko" {
		sampleExpires = "2026년 12월 4일 오후 6:00"
	}
	expiresLine := ""
	if info.Expires != "" {
		expiresLine = fmt.Sprintf("<p>%s <strong>%s</strong></p>", template.HTMLEscapeString(info.Expires), template.HTMLEscapeString(sampleExpires))
	}
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html%s><head><meta charset="utf-8"><title>%s · Email Preview</title>
%s
<link rel="stylesheet" href="%s/auth/v1/branding/brand.css">%s
</head><body class="%s">
<p class="eyebrow">%s</p>
<h1>%s</h1>
<p>%s</p>
%s
<p>%s</p>
%s
%s
<footer><p>%s</p></footer>
</body></html>`,
		htmlThemeAttr,
		template.HTMLEscapeString(brand.Name),
		head.String(),
		template.HTMLEscapeString(u.basePath),
		themeLink,
		bodyClass,
		template.HTMLEscapeString(brand.Name),
		template.HTMLEscapeString(info.Header),
		strings.ReplaceAll(template.HTMLEscapeString(info.Text), "\n\n", "</p><p>"),
		func() string {
			if info.ClickLink != "" {
				return fmt.Sprintf("<p><a href=\"%s\" data-slot=\"button\" data-variant=\"primary\" data-size=\"default\">%s</a></p>", sampleURL, template.HTMLEscapeString(info.Button))
			}
			return ""
		}(),
		template.HTMLEscapeString(info.Validity),
		expiresLine,
		func() string {
			if typ == "otp" {
				return fmt.Sprintf("<p class=\"email-code\">%s</p>", template.HTMLEscapeString(sampleOTP))
			}
			return ""
		}(),
		template.HTMLEscapeString(info.Footer),
	)
}
