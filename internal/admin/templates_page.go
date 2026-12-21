package admin

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"
	"net/url"

	"github.com/mrchypark/goauthy/internal/i18n"
)

func (u *UI) handleTemplatesPage(w http.ResponseWriter, r *http.Request) {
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
	var body bytes.Buffer
	if u.templates == nil {
		body.WriteString(string(execAdminTpl("empty-state", map[string]any{
			"Title":       text("No email templates configured", "설정된 이메일 템플릿이 없습니다"),
			"Description": text("Configure an email template provider to preview messages.", "미리보기를 사용하려면 이메일 템플릿 제공자를 설정하세요."),
		})))
	} else {
		types := u.templates.Types()
		selectedType := r.URL.Query().Get("type")
		if selectedType == "" && len(types) > 0 {
			selectedType = types[0]
		}
		selectedLang := r.URL.Query().Get("lang")
		mode := r.URL.Query().Get("mode")
		if mode != "dark" {
			mode = "light"
		}
		if len(types) == 0 {
			body.WriteString(string(execAdminTpl("empty-state", map[string]any{
				"Title":       text("No email templates available", "사용 가능한 이메일 템플릿이 없습니다"),
				"Description": text("Add template definitions to preview them here.", "템플릿 정의를 추가하면 여기에서 미리 볼 수 있습니다."),
			})))
		} else {
			langs := u.templates.Languages(selectedType)
			if selectedLang == "" && len(langs) > 0 {
				selectedLang = lang
				found := false
				for _, l := range langs {
					if l == selectedLang {
						found = true
						break
					}
				}
				if !found {
					selectedLang = langs[0]
				}
			}
			var typeLinks bytes.Buffer
			for _, typ := range types {
				variant := "outline"
				if typ == selectedType {
					variant = "primary"
				}
				typeLinks.WriteString(string(execAdminTpl("button", map[string]any{
					"Href":    fmt.Sprintf("%s/auth/v1/admin/templates?type=%s&lang=%s&mode=%s", u.basePath, url.QueryEscape(typ), url.QueryEscape(selectedLang), mode),
					"Label":   typ,
					"Variant": variant,
					"Size":    "sm",
				})))
				typeLinks.WriteByte(' ')
			}
			langOpts := make([]map[string]any, 0, len(langs))
			for _, l := range langs {
				langOpts = append(langOpts, map[string]any{"Value": l, "Label": themeLanguageLabel(l)})
			}
			langSelect := execAdminTpl("select", map[string]any{
				"ID":        "preview-lang-select",
				"Class":     "theme-preview-lang",
				"AriaLabel": text("Preview language", "미리보기 언어"),
				"Value":     selectedLang,
				"Options":   langOpts,
				"Attrs":     map[string]string{"data-preview-mode": mode},
			})
			nextMode, modeIcon, modeLabel := "dark", "light", text("Switch to dark preview", "다크 미리보기로 전환")
			if mode == "dark" {
				nextMode, modeIcon, modeLabel = "light", "dark", text("Switch to light preview", "라이트 미리보기로 전환")
			}
			modeToggle := fmt.Sprintf(`<a data-slot="button" data-variant="outline" data-size="icon" class="theme-mode-icon theme-mode-icon--%s" href="?type=%s&amp;lang=%s&amp;mode=%s" aria-label="%s" title="%s"></a>`,
				modeIcon, url.QueryEscape(selectedType), url.QueryEscape(selectedLang), nextMode,
				template.HTMLEscapeString(modeLabel),
				template.HTMLEscapeString(modeLabel),
			)
			previewURL := fmt.Sprintf("%s/auth/v1/admin/email-templates/preview?type=%s&lang=%s&mode=%s", u.basePath, url.QueryEscape(selectedType), url.QueryEscape(selectedLang), mode)
			body.WriteString(string(execAdminTpl("card", map[string]any{
				"Title":       text("Select template", "템플릿 선택"),
				"Description": text("Preview rendered email templates for all supported types and languages.", "지원되는 모든 유형과 언어의 이메일 템플릿을 미리 봅니다."),
				"Body":        template.HTML(fmt.Sprintf(`<div class="actions">%s</div>`, typeLinks.String())),
			})))
			body.WriteString(string(execAdminTpl("card", map[string]any{
				"Body": template.HTML(fmt.Sprintf(`<div class="theme-preview-head"><h3>%s</h3><nav class="theme-preview-modes" aria-label="%s">%s%s</nav></div><iframe class="theme-preview-frame" sandbox="" src="%s" title="%s"></iframe>`,
					template.HTMLEscapeString(selectedType),
					template.HTMLEscapeString(text("Preview controls", "미리보기 설정")),
					langSelect, modeToggle,
					template.HTMLEscapeString(previewURL), template.HTMLEscapeString(selectedType))),
			})))
		}
	}

	crumbs := []map[string]any{
		{"Label": text("Admin", "관리"), "Href": u.basePath + "/auth/v1/admin"},
		{"Label": text("Templates", "템플릿")},
	}
	u.renderAdminShell(w, r, "/auth/v1/admin/templates", text("Email templates", "이메일 템플릿"), crumbs, brand, execAdminTpl("stack", map[string]any{"Body": template.HTML(body.String())}))
}
