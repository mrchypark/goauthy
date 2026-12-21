package admin

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"
	"strings"

	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/ui"
)

var adminPageTemplate = template.Must(template.Must(ui.NewTemplates("theme_page.html")).Funcs(template.FuncMap{
	"t": adminShellText,
}).ParseFS(uiFS, "theme_page.html"))

func execAdminTpl(name string, data any) template.HTML {
	var buf bytes.Buffer
	if err := adminPageTemplate.ExecuteTemplate(&buf, name, data); err != nil {
		return ""
	}
	return template.HTML(buf.String())
}

func (u *UI) resolveAdminBrand(r *http.Request, clientID string) (branding.Brand, error) {
	if u.themes != nil && u.logos != nil {
		brand, err := u.themes.Brand(r.Context(), u.logos, clientID)
		if err != nil {
			return branding.Brand{}, err
		}
		if strings.TrimSpace(brand.Name) == "" {
			brand.Name = "GoAuthy"
		}
		return brand, nil
	}
	brand := branding.Brand{Name: "GoAuthy"}
	if u.brand != nil {
		var err error
		brand, err = u.brand(r.Context())
		if err != nil {
			return branding.Brand{}, err
		}
		if strings.TrimSpace(brand.Name) == "" {
			brand.Name = "GoAuthy"
		}
	}
	return brand, nil
}

func (u *UI) buildAdminSidebar(lang, activeHref string, brand branding.Brand) template.HTML {
	text := func(en, ko string) string {
		if lang == "ko" {
			return ko
		}
		return en
	}
	type navItem struct{ Href, Key string }
	navGroups := []struct {
		LabelEN, LabelKO string
		Items            []navItem
	}{
		{"Overview", "개요", []navItem{
			{"/auth/v1/admin/dashboard", "Dashboard"},
		}},
		{"Identity & access", "사용자 · 권한", []navItem{
			{"/auth/v1/admin/operators", "Operators"},
			{"/auth/v1/admin/users", "Service users"},
			{"/auth/v1/admin/roles", "Roles"},
			{"/auth/v1/admin/groups", "Groups"},
			{"/auth/v1/admin/api-keys", "API keys"},
		}},
		{"Clients & directory", "연동 · 디렉터리", []navItem{
			{"/auth/v1/admin/clients", "Clients"},
			{"/auth/v1/admin/scopes", "Scopes"},
			{"/auth/v1/admin/attributes", "Attributes"},
			{"/auth/v1/admin/collections", "Collections"},
			{"/auth/v1/admin/login-providers", "Login providers"},
			{"/auth/v1/admin/providers", "Providers"},
		}},
		{"Security & branding", "보안 · 브랜딩", []navItem{
			{"/auth/v1/admin/sessions", "Sessions"},
			{"/auth/v1/admin/events", "Events"},
			{"/auth/v1/admin/blacklist", "Blacklist"},
			{"/auth/v1/admin/branding", "Brand"},
			{"/auth/v1/admin/templates", "Templates"},
		}},
	}
	var navBuf bytes.Buffer
	navBuf.WriteString(`<nav class="theme-nav" aria-label="Primary">`)
	for _, group := range navGroups {
		fmt.Fprintf(&navBuf, `<div class="theme-nav-group"><p class="theme-nav-heading">%s</p>`, template.HTMLEscapeString(text(group.LabelEN, group.LabelKO)))
		for _, item := range group.Items {
			current := ""
			if activeHref == item.Href || strings.HasPrefix(activeHref, item.Href+"/") {
				current = ` aria-current="page"`
			}
			fmt.Fprintf(&navBuf, `<a href="%s%s"%s>%s</a>`, template.HTMLEscapeString(u.basePath), item.Href, current, template.HTMLEscapeString(adminShellText(lang, item.Key)))
		}
		navBuf.WriteString(`</div>`)
	}
	navBuf.WriteString(`</nav>`)
	brandHeader := execAdminTpl("goauthy-brand", map[string]any{
		"Base": u.basePath, "LogoURL": brand.LogoURL, "LogoDarkURL": brand.LogoDarkURL, "Name": brand.Name,
	})
	themeToggle := execAdminTpl("button", map[string]any{"Type": "button", "Variant": "outline", "Size": "icon", "AriaLabel": text("Switch theme", "테마 전환"), "Class": "theme-toggle-btn", "Attrs": map[string]string{"data-theme-cycle": ""}})
	langSelect := execAdminTpl("select", map[string]any{
		"Class": "language-select admin-language", "AriaLabel": text("Language", "언어"), "Value": lang,
		"Options": []map[string]any{{"Value": "en", "Label": "English"}, {"Value": "ko", "Label": "한국어"}},
		"Attrs":   map[string]string{"data-language-select": ""},
	})
	footerHTML := fmt.Sprintf(`<div class="theme-nav-footer-controls">%s%s</div><div class="theme-nav-footer"><a href="%s/account">%s</a><a href="%s/oidc/logout">%s</a></div>`,
		themeToggle, langSelect,
		template.HTMLEscapeString(u.basePath), template.HTMLEscapeString(adminShellText(lang, "My account ↗")),
		template.HTMLEscapeString(u.basePath), template.HTMLEscapeString(adminShellText(lang, "Log out")),
	)
	return execAdminTpl("app-sidebar", map[string]any{
		"Label":   text("Administration", "관리"),
		"Header":  template.HTML(fmt.Sprintf(`<a class="auth-brand" href="%s/auth/v1/admin">%s</a>`, template.HTMLEscapeString(u.basePath), brandHeader)),
		"Content": template.HTML(navBuf.String()),
		"Footer":  template.HTML(footerHTML),
	})
}

func (u *UI) renderAdminShell(w http.ResponseWriter, r *http.Request, activeHref, pageTitle string, crumbs []map[string]any, brand branding.Brand, mainHTML template.HTML) {
	lang := i18n.UILanguageFromRequest(r)
	sidebarLabel := "Administration"
	if lang == "ko" {
		sidebarLabel = "관리"
	}
	sidebarHTML := u.buildAdminSidebar(lang, activeHref, brand)
	toolbarHTML := template.HTML("")

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Language", lang)
	w.Header().Add("Vary", "Accept-Language")
	w.Header().Add("Vary", "Cookie")
	var out bytes.Buffer
	if err := adminPageTemplate.Execute(&out, struct {
		Language, BasePath, PageTitle, SidebarLabel string
		Brand                                       branding.Brand
		SidebarHTML, ToolbarHTML, MainHTML          template.HTML
	}{
		Language:     lang,
		BasePath:     u.basePath,
		PageTitle:    pageTitle,
		SidebarLabel: sidebarLabel,
		Brand:        brand,
		SidebarHTML:  sidebarHTML,
		ToolbarHTML:  toolbarHTML,
		MainHTML:     mainHTML,
	}); err != nil {
		http.Error(w, "Page unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write(out.Bytes())
}
