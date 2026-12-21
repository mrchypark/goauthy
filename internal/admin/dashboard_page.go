package admin

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"

	"github.com/mrchypark/goauthy/internal/i18n"
)

func (u *UI) handleDashboardPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; frame-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	lang := i18n.UILanguageFromRequest(r)
	text := func(en, ko string) string {
		if lang == "ko" {
			return ko
		}
		return en
	}
	brand, err := u.resolveAdminBrand(r, "")
	if err != nil {
		http.Error(w, "Brand unavailable", http.StatusServiceUnavailable)
		return
	}
	type linkItem struct {
		Path, Label string
	}
	areas := []struct {
		Title string
		Desc  string
		Links []linkItem
	}{
		{
			Title: text("Identity", "계정 및 권한"),
			Desc:  text("Manage service users, operators, roles, and groups.", "서비스 사용자, 운영자, 역할, 그룹을 관리합니다."),
			Links: []linkItem{
				{"/auth/v1/admin/operators", text("Operators", "운영자")},
				{"/auth/v1/admin/users", text("Service users", "서비스 사용자")},
				{"/auth/v1/admin/roles", text("Roles", "역할")},
				{"/auth/v1/admin/groups", text("Groups", "그룹")},
			},
		},
		{
			Title: text("Applications", "애플리케이션"),
			Desc:  text("Configure OAuth clients, branding, providers, and collections.", "OAuth 클라이언트, 브랜딩, 제공자, 컬렉션을 설정합니다."),
			Links: []linkItem{
				{"/auth/v1/admin/clients", text("OAuth clients", "OAuth 클라이언트")},
				{"/auth/v1/admin/branding", text("Brand & theme", "브랜드 및 테마")},
				{"/auth/v1/admin/login-providers", text("Login providers", "로그인 제공자")},
				{"/auth/v1/admin/collections", text("Collections", "컬렉션")},
				{"/auth/v1/admin/providers", text("SaaS providers", "SaaS 제공자")},
			},
		},
		{
			Title: text("Operations", "운영"),
			Desc:  text("Inspect sessions, audit events, API keys, and email templates.", "세션, 감사 이벤트, API 키, 이메일 템플릿을 점검합니다."),
			Links: []linkItem{
				{"/auth/v1/admin/sessions", text("Sessions", "세션")},
				{"/auth/v1/admin/events", text("Events", "이벤트")},
				{"/auth/v1/admin/api-keys", text("API keys", "API 키")},
				{"/auth/v1/admin/templates", text("Email templates", "이메일 템플릿")},
			},
		},
	}

	var areaCards bytes.Buffer
	for _, area := range areas {
		var links bytes.Buffer
		for _, item := range area.Links {
			links.WriteString(string(execAdminTpl("button", map[string]any{
				"Href":    u.basePath + item.Path,
				"Label":   item.Label,
				"Variant": "outline",
				"Size":    "sm",
			})))
			links.WriteByte(' ')
		}
		areaCards.WriteString(string(execAdminTpl("card", map[string]any{
			"Title":       area.Title,
			"Description": area.Desc,
			"Body":        template.HTML(`<div class="actions">` + links.String() + `</div>`),
		})))
	}

	var quickStats bytes.Buffer
	for _, stat := range []struct{ Label, Value, Href string }{
		{text("Branding", "브랜드"), text("Theme editor", "테마 편집기"), u.basePath + "/auth/v1/admin/branding"},
		{text("Clients", "클라이언트"), text("Manage apps", "앱 관리"), u.basePath + "/auth/v1/admin/clients"},
		{text("Users", "사용자"), text("Directory", "디렉터리"), u.basePath + "/auth/v1/admin/users"},
		{text("Templates", "템플릿"), text("Email preview", "이메일 미리보기"), u.basePath + "/auth/v1/admin/templates"},
	} {
		quickStats.WriteString(string(execAdminTpl("stat-card", map[string]any{
			"Label": stat.Label,
			"Value": stat.Value,
			"Href":  stat.Href,
		})))
	}

	mainHTML := template.HTML(`<div id="app">` + string(execAdminTpl("stack", map[string]any{
		"Body": template.HTML(fmt.Sprintf(`%s%s`,
			execAdminTpl("grid", map[string]any{"Body": template.HTML(quickStats.String())}),
			execAdminTpl("grid", map[string]any{"Body": template.HTML(areaCards.String())}),
		)),
	})) + `</div>`)
	crumbs := []map[string]any{
		{"Label": text("Admin", "관리"), "Href": u.basePath + "/auth/v1/admin"},
		{"Label": text("Dashboard", "대시보드")},
	}
	u.renderAdminShell(w, r, "/auth/v1/admin/dashboard", text("Dashboard", "대시보드"), crumbs, brand, mainHTML)
}
