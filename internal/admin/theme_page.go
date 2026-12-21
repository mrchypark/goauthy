package admin

import (
	"bytes"
	"fmt"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/ui"
)

const themeEditorUploadLimit int64 = 10 << 20

var themeEditorTemplate = template.Must(template.Must(ui.NewTemplates("theme_page.html")).Funcs(template.FuncMap{
	"t": adminShellText,
}).ParseFS(uiFS, "theme_page.html"))

// SetThemeEditor enables the server-rendered elysdui theme editor at
// /auth/v1/admin/branding and /auth/v1/admin/clients/{id}/theme.
func (u *UI) SetThemeEditor(themes *branding.ThemeStore, logos *branding.ClientLogoStore, apiKeys *apikey.Store, csrfToken func(*http.Request) string) {
	u.themes = themes
	u.logos = logos
	u.apiKeys = apiKeys
	u.csrfToken = csrfToken
}

func parseThemeEditorRoute(path string) (clientID string, isGlobal bool, ok bool) {
	if path == "/auth/v1/admin/branding" {
		return "", true, true
	}
	const prefix = "/auth/v1/admin/clients/"
	const suffix = "/theme"
	if strings.HasPrefix(path, prefix) && strings.HasSuffix(path, suffix) {
		raw := strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix)
		if raw == "" || strings.Contains(raw, "/") {
			return "", false, false
		}
		decoded, err := url.PathUnescape(raw)
		if err != nil || decoded == "" || strings.Contains(decoded, "/") {
			return "", false, false
		}
		return decoded, false, true
	}
	return "", false, false
}

func (u *UI) handleThemeEditor(w http.ResponseWriter, r *http.Request, clientID string, isGlobal bool) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; frame-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	if r.Method == http.MethodPost {
		u.handleThemeEditorPost(w, r, clientID, isGlobal)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	u.renderThemeEditor(w, r, clientID, isGlobal, "", "")
}

func (u *UI) handleThemeEditorPost(w http.ResponseWriter, r *http.Request, clientID string, isGlobal bool) {
	redirectBase := u.basePath + "/auth/v1/admin/branding"
	if !isGlobal {
		redirectBase = u.basePath + "/auth/v1/admin/clients/" + url.PathEscape(clientID) + "/theme"
	}
	contentType := r.Header.Get("Content-Type")
	media, _, _ := mime.ParseMediaType(contentType)
	var action string
	if media == "multipart/form-data" {
		r.Body = http.MaxBytesReader(w, r.Body, themeEditorUploadLimit)
		if err := r.ParseMultipartForm(themeEditorUploadLimit); err != nil {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", "Upload exceeds the 10 MiB limit or is malformed.")
			return
		}
		action = r.FormValue("action")
	} else {
		if err := r.ParseForm(); err != nil {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", "Invalid form submission.")
			return
		}
		action = r.FormValue("action")
	}

	switch action {
	case "logo-upload":
		variant := r.FormValue("variant")
		if variant != "light" && variant != "dark" {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", "Invalid logo variant.")
			return
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", "Choose a PNG, JPEG, or SVG logo file.")
			return
		}
		defer file.Close()
		raw, err := io.ReadAll(io.LimitReader(file, themeEditorUploadLimit+1))
		if err != nil || int64(len(raw)) > themeEditorUploadLimit {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", "Logo file must be 10 MiB or smaller.")
			return
		}
		fileCT := header.Header.Get("Content-Type")
		if parsedCT, _, err := mime.ParseMediaType(fileCT); err == nil && parsedCT != "" {
			fileCT = parsedCT
		}
		assets, err := branding.ProcessLogoBytes(fileCT, raw, false)
		if err != nil {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", "Invalid logo image (use PNG, JPEG, or sanitized SVG): "+err.Error())
			return
		}
		switch {
		case isGlobal && variant == "dark":
			err = u.logos.ReplaceGlobalDarkAuthorized(r.Context(), assets, u.apiKeys, nil)
		case isGlobal:
			err = u.logos.ReplaceGlobalAuthorized(r.Context(), assets, u.apiKeys, nil)
		case variant == "dark":
			err = u.logos.ReplaceDarkAuthorized(r.Context(), clientID, assets, u.apiKeys, nil)
		default:
			err = u.logos.ReplaceAuthorized(r.Context(), clientID, assets, u.apiKeys, nil)
		}
		if err != nil {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", err.Error())
			return
		}
		http.Redirect(w, r, redirectBase+"?status=logo-saved", http.StatusSeeOther)
		return

	case "logo-delete":
		variant := r.FormValue("variant")
		if variant != "light" && variant != "dark" {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", "Invalid logo variant.")
			return
		}
		var err error
		switch {
		case isGlobal && variant == "dark":
			err = u.logos.DeleteGlobalDarkAuthorized(r.Context(), u.apiKeys, nil)
		case isGlobal:
			err = u.logos.DeleteGlobalAuthorized(r.Context(), u.apiKeys, nil)
		case variant == "dark":
			err = u.logos.DeleteDarkAuthorized(r.Context(), clientID, u.apiKeys, nil)
		default:
			err = u.logos.DeleteAuthorized(r.Context(), clientID, u.apiKeys, nil)
		}
		if err != nil {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", err.Error())
			return
		}
		http.Redirect(w, r, redirectBase+"?status=logo-removed", http.StatusSeeOther)
		return

	case "reset":
		var err error
		if isGlobal {
			err = u.themes.DeleteGlobalAuthorized(r.Context(), u.apiKeys, nil)
		} else {
			err = u.themes.DeleteAuthorized(r.Context(), clientID, u.apiKeys, nil)
		}
		if err != nil {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", err.Error())
			return
		}
		http.Redirect(w, r, redirectBase+"?status=reset", http.StatusSeeOther)
		return

	case "save":
		var loaded branding.Theme
		var err error
		if isGlobal {
			loaded, err = u.themes.GetGlobal(r.Context())
		} else {
			loaded, err = u.themes.GetFallback(r.Context(), clientID)
		}
		if err != nil {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", err.Error())
			return
		}
		loaded.BrandName = strings.TrimSpace(r.FormValue("brand_name"))
		loaded.FontFamily = strings.TrimSpace(r.FormValue("font_family"))
		loaded.BorderRadius = strings.TrimSpace(r.FormValue("border_radius"))
		if loaded.Login == nil {
			loaded.Login = &branding.LoginAppearance{Copy: map[string]branding.LoginCopy{}}
		}
		if loaded.Login.Copy == nil {
			loaded.Login.Copy = map[string]branding.LoginCopy{}
		}
		loaded.Login.LogoAlignment = strings.TrimSpace(r.FormValue("logo_alignment"))
		if cw := strings.TrimSpace(r.FormValue("card_width")); cw != "" {
			if n, convErr := strconv.Atoi(cw); convErr == nil {
				loaded.Login.CardWidth = n
			}
		} else {
			loaded.Login.CardWidth = 0
		}
		for _, lang := range []string{"en", "ko"} {
			loaded.Login.Copy[lang] = branding.LoginCopy{
				Title:       r.FormValue("copy_" + lang + "_title"),
				Description: r.FormValue("copy_" + lang + "_description"),
				Button:      r.FormValue("copy_" + lang + "_button"),
			}
		}
		parseHSL := func(key string, fallback []uint16) []uint16 {
			raw := strings.Fields(strings.TrimSpace(r.FormValue(key)))
			if len(raw) != 3 {
				return fallback
			}
			out := make([]uint16, 3)
			for i, s := range raw {
				v, convErr := strconv.Atoi(s)
				if convErr != nil || v < 0 || v > 360 {
					return fallback
				}
				out[i] = uint16(v)
			}
			return out
		}
		applyVariant := func(prefix string, dst *branding.ThemeCSS) {
			dst.Text = parseHSL(prefix+"_text", dst.Text)
			dst.TextHigh = parseHSL(prefix+"_text_high", dst.TextHigh)
			dst.Bg = parseHSL(prefix+"_bg", dst.Bg)
			dst.BgHigh = parseHSL(prefix+"_bg_high", dst.BgHigh)
			dst.Action = parseHSL(prefix+"_action", dst.Action)
			dst.Error = parseHSL(prefix+"_error", dst.Error)
			if v := strings.TrimSpace(r.FormValue(prefix + "_btn_text")); v != "" {
				dst.BtnText = v
			}
		}
		applyVariant("light", &loaded.Light)
		applyVariant("dark", &loaded.Dark)

		if isGlobal {
			loaded.ClientID = branding.GlobalBrandID
			err = u.themes.PutGlobalAuthorized(r.Context(), loaded, u.apiKeys, nil)
		} else {
			loaded.ClientID = clientID
			err = u.themes.PutAuthorized(r.Context(), loaded, u.apiKeys, nil)
		}
		if err != nil {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", err.Error())
			return
		}
		http.Redirect(w, r, redirectBase+"?status=saved", http.StatusSeeOther)
		return

	default:
		u.renderThemeEditor(w, r, clientID, isGlobal, "error", "Unknown theme action.")
	}
}

func (u *UI) renderThemeEditor(w http.ResponseWriter, r *http.Request, clientID string, isGlobal bool, statusTone, statusMsg string) {
	lang := i18n.UILanguageFromRequest(r)
	text := func(en, ko string) string {
		if lang == "ko" {
			return ko
		}
		return en
	}
	if statusMsg == "" {
		switch r.URL.Query().Get("status") {
		case "saved":
			statusTone, statusMsg = "success", text("Theme saved.", "테마를 저장했습니다.")
		case "reset":
			statusTone, statusMsg = "success", text("Theme reset.", "테마를 초기화했습니다.")
		case "logo-saved":
			statusTone, statusMsg = "success", text("Logo saved.", "로고를 저장했습니다.")
		case "logo-removed":
			statusTone, statusMsg = "success", text("Logo removed.", "로고를 삭제했습니다.")
		}
	}
	var theme branding.Theme
	var err error
	if isGlobal {
		theme, err = u.themes.GetGlobal(r.Context())
	} else {
		theme, err = u.themes.GetFallback(r.Context(), clientID)
	}
	if err != nil {
		http.Error(w, "Theme unavailable", http.StatusServiceUnavailable)
		return
	}
	brandID := ""
	if !isGlobal {
		brandID = clientID
	}
	brand, err := u.themes.Brand(r.Context(), u.logos, brandID)
	if err != nil {
		http.Error(w, "Brand unavailable", http.StatusServiceUnavailable)
		return
	}
	if strings.TrimSpace(brand.Name) == "" {
		brand.Name = "GoAuthy"
	}
	csrf := ""
	if u.csrfToken != nil {
		csrf = u.csrfToken(r)
	}
	actionURL := u.basePath + "/auth/v1/admin/branding"
	if !isGlobal {
		actionURL = u.basePath + "/auth/v1/admin/clients/" + url.PathEscape(clientID) + "/theme"
	}
	previewMode := r.URL.Query().Get("mode")
	if previewMode != "dark" {
		previewMode = "light"
	}
	previewURL := fmt.Sprintf("%s/auth/v1/admin/theme-preview?mode=%s&lang=%s", u.basePath, previewMode, lang)
	if !isGlobal {
		previewURL += "&client=" + url.QueryEscape(clientID)
	}

	execTpl := func(name string, data any) template.HTML {
		var buf bytes.Buffer
		if err := themeEditorTemplate.ExecuteTemplate(&buf, name, data); err != nil {
			return ""
		}
		return template.HTML(buf.String())
	}
	hslStr := func(vals []uint16) string {
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = strconv.Itoa(int(v))
		}
		return strings.Join(parts, " ")
	}
	var copyEN, copyKO branding.LoginCopy
	var logoAlign string
	var cardWidth int
	if theme.Login != nil {
		logoAlign = theme.Login.LogoAlignment
		cardWidth = theme.Login.CardWidth
		if theme.Login.Copy != nil {
			copyEN = theme.Login.Copy["en"]
			copyKO = theme.Login.Copy["ko"]
		}
	}

	// Build sidebar via elysdui app-sidebar
	var navBuf bytes.Buffer
	navItems := []struct{ Href, Key string }{
		{"/auth/v1/admin/dashboard", "Dashboard"},
		{"/auth/v1/admin/operators", "Operators"},
		{"/auth/v1/admin/users", "Service users"},
		{"/auth/v1/admin/branding", "Brand"},
		{"/auth/v1/admin/clients", "Clients"},
		{"/auth/v1/admin/roles", "Roles"},
		{"/auth/v1/admin/groups", "Groups"},
		{"/auth/v1/admin/api-keys", "API keys"},
		{"/auth/v1/admin/sessions", "Sessions"},
		{"/auth/v1/admin/events", "Events"},
	}
	navBuf.WriteString(`<nav class="theme-nav" aria-label="Primary">`)
	for _, item := range navItems {
		current := ""
		if (isGlobal && item.Href == "/auth/v1/admin/branding") || (!isGlobal && item.Href == "/auth/v1/admin/clients") {
			current = ` aria-current="page"`
		}
		fmt.Fprintf(&navBuf, `<a href="%s%s"%s>%s</a>`, template.HTMLEscapeString(u.basePath), item.Href, current, template.HTMLEscapeString(adminShellText(lang, item.Key)))
	}
	navBuf.WriteString(`</nav>`)
	brandHeader := execTpl("goauthy-brand", map[string]any{"Base": u.basePath, "LogoURL": brand.LogoURL, "LogoDarkURL": brand.LogoDarkURL, "Name": brand.Name})
	sidebarHTML := execTpl("app-sidebar", map[string]any{
		"Label":   text("Administration", "관리"),
		"Header":  template.HTML(fmt.Sprintf(`<a class="auth-brand" href="%s/auth/v1/admin">%s</a>`, template.HTMLEscapeString(u.basePath), brandHeader)),
		"Content": template.HTML(navBuf.String()),
		"Footer":  template.HTML(fmt.Sprintf(`<a href="%s/account">%s</a> · <a href="%s/oidc/logout">%s</a>`, template.HTMLEscapeString(u.basePath), template.HTMLEscapeString(adminShellText(lang, "My account ↗")), template.HTMLEscapeString(u.basePath), template.HTMLEscapeString(adminShellText(lang, "Log out")))),
	})

	// Build toolbar via elysdui app-toolbar + breadcrumb
	crumbs := []map[string]any{{"Label": text("Admin", "관리"), "Href": u.basePath + "/auth/v1/admin"}}
	pageTitle := text("Brand", "브랜드")
	if !isGlobal {
		crumbs = append(crumbs, map[string]any{"Label": text("Clients", "클라이언트"), "Href": u.basePath + "/auth/v1/admin/clients"})
		pageTitle = clientID
	}
	crumbs = append(crumbs, map[string]any{"Label": pageTitle})
	toolbarHTML := execTpl("app-toolbar", map[string]any{
		"Leading":  execTpl("breadcrumb", map[string]any{"Items": crumbs}),
		"Trailing": template.HTML(string(execTpl("button", map[string]any{"Type": "button", "Variant": "outline", "Size": "icon", "AriaLabel": text("Switch theme", "테마 전환"), "Class": "theme-toggle-btn", "Attrs": map[string]string{"data-theme-cycle": ""}}))),
	})

	// Build Logo cards with elysdui file-dropzone
	logoCard := func(variant, title, hint, currentURL, removeLabel string) template.HTML {
		var body bytes.Buffer
		if currentURL != "" {
			fmt.Fprintf(&body, `<img class="theme-logo-preview--%s" src="%s%s" alt="%s">`, variant, template.HTMLEscapeString(u.basePath), template.HTMLEscapeString(currentURL), template.HTMLEscapeString(title))
		}
		fmt.Fprintf(&body, `<form method="post" action="%s" enctype="multipart/form-data"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="logo-upload"><input type="hidden" name="variant" value="%s">%s%s</form>`,
			template.HTMLEscapeString(actionURL),
			template.HTMLEscapeString(csrf),
			variant,
			execTpl("file-dropzone", map[string]any{
				"ID":       "logo-" + variant,
				"Name":     "file",
				"Label":    text("Upload logo (PNG, JPEG, or SVG; up to 10 MiB)", "로고 업로드 (PNG, JPEG, SVG, 최대 10MiB)"),
				"DropZone": true,
				"Accept":   "image/png,image/jpeg,image/svg+xml",
			}),
			execTpl("button", map[string]any{"Type": "submit", "Label": text("Save logo", "로고 저장"), "Variant": "primary", "Size": "sm"}),
		)
		if currentURL != "" {
			fmt.Fprintf(&body, `<form method="post" action="%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="logo-delete"><input type="hidden" name="variant" value="%s">%s</form>`,
				template.HTMLEscapeString(actionURL),
				template.HTMLEscapeString(csrf),
				variant,
				execTpl("button", map[string]any{"Type": "submit", "Label": removeLabel, "Variant": "destructive", "Size": "sm"}),
			)
		}
		return execTpl("card", map[string]any{
			"Title":       title,
			"Description": hint,
			"Body":        template.HTML(body.String()),
		})
	}

	logosPanel := logoCard("light", text("Light mode logo", "라이트 모드 로고"), text("Default logo used in light mode and as dark-mode fallback.", "라이트 모드 및 다크 모드 대체 로고로 사용됩니다."), brand.LogoURL, text("Remove light logo", "라이트 로고 삭제")) +
		logoCard("dark", text("Dark mode logo (optional)", "다크 모드 로고 (선택 사항)"), text("Shown automatically in dark mode without mixing client/global brands.", "다크 모드에서 자동으로 전환됩니다."), brand.LogoDarkURL, text("Remove dark logo", "다크 로고 삭제"))

	fieldInput := func(id, name, label, val, desc string) template.HTML {
		return execTpl("field", map[string]any{
			"ID":           id,
			"For":          id + "-ctrl",
			"Label":        label,
			"HideOptional": true,
			"Description":  desc,
			"Body":         execTpl("input", map[string]any{"ID": id + "-ctrl", "Name": name, "Value": val}),
		})
	}
	hslFields := func(prefix string, v branding.ThemeCSS) template.HTML {
		var b bytes.Buffer
		for _, pair := range []struct {
			Key, Label string
			Val        []uint16
		}{
			{"text", text("Body text (H S L)", "본문 텍스트 (H S L)"), v.Text},
			{"text_high", text("Strong text (H S L)", "강조 텍스트 (H S L)"), v.TextHigh},
			{"bg", text("Background (H S L)", "배경 (H S L)"), v.Bg},
			{"bg_high", text("Raised background (H S L)", "카드 배경 (H S L)"), v.BgHigh},
			{"action", text("Action (H S L)", "액션 (H S L)"), v.Action},
			{"error", text("Error (H S L)", "오류 (H S L)"), v.Error},
		} {
			b.WriteString(string(fieldInput(prefix+"-"+pair.Key, prefix+"_"+pair.Key, pair.Label, hslStr(pair.Val), "")))
		}
		b.WriteString(string(fieldInput(prefix+"-btn-text", prefix+"_btn_text", text("Button text color", "버튼 텍스트 색상"), v.BtnText, "")))
		return template.HTML(b.String())
	}

	colorsPanel := execTpl("card", map[string]any{"Title": text("Light palette", "라이트 팔레트"), "Body": hslFields("light", theme.Light)}) +
		execTpl("card", map[string]any{"Title": text("Dark palette", "다크 팔레트"), "Body": hslFields("dark", theme.Dark)})

	copyPanel := execTpl("card", map[string]any{
		"Title": text("Brand & layout", "브랜드 및 레이아웃"),
		"Body": fieldInput("brand-name", "brand_name", text("Brand name", "브랜드 이름"), theme.BrandName, "") +
			fieldInput("font-family", "font_family", text("Font family", "글꼴"), theme.FontFamily, text("default, system, geist, pretendard, inter, or mono", "default, system, geist, pretendard, inter, mono")) +
			fieldInput("border-radius", "border_radius", text("Border radius", "모서리 둥글기"), theme.BorderRadius, "") +
			fieldInput("logo-alignment", "logo_alignment", text("Logo alignment", "로고 정렬"), logoAlign, text("start or center", "start 또는 center")) +
			fieldInput("card-width", "card_width", text("Card width (0 for default)", "카드 너비 (기본값 0)"), strconv.Itoa(cardWidth), ""),
	}) + execTpl("card", map[string]any{
		"Title": text("Login copy (English / 한국어)", "로그인 문구 (English / 한국어)"),
		"Body": fieldInput("copy-en-title", "copy_en_title", "English title", copyEN.Title, "") +
			fieldInput("copy-en-desc", "copy_en_description", "English description", copyEN.Description, "") +
			fieldInput("copy-en-btn", "copy_en_button", "English button", copyEN.Button, "") +
			fieldInput("copy-ko-title", "copy_ko_title", "한국어 제목", copyKO.Title, "") +
			fieldInput("copy-ko-desc", "copy_ko_description", "한국어 설명", copyKO.Description, "") +
			fieldInput("copy-ko-btn", "copy_ko_button", "한국어 버튼", copyKO.Button, ""),
	})

	var mainBuf bytes.Buffer
	if statusMsg != "" {
		mainBuf.WriteString(string(execTpl("alert", map[string]any{"Tone": statusTone, "Content": statusMsg})))
	}
	tabsHTML := execTpl("tabs", map[string]any{
		"ID":         "theme-editor-tabs",
		"PersistKey": "goauthy-theme-editor-tab",
		"Items": []map[string]any{
			{"Label": text("Logos", "로고"), "Value": "logos", "Content": logosPanel},
			{"Label": text("Colors", "색상"), "Value": "colors", "Content": template.HTML(fmt.Sprintf(`<form method="post" action="%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="save">%s<div class="actions">%s</div></form>`, template.HTMLEscapeString(actionURL), template.HTMLEscapeString(csrf), colorsPanel, execTpl("button", map[string]any{"Type": "submit", "Label": text("Save theme", "테마 저장"), "Variant": "primary"})))},
			{"Label": text("Copy & layout", "문구·레이아웃"), "Value": "copy", "Content": template.HTML(fmt.Sprintf(`<form method="post" action="%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="save">%s<div class="actions">%s</div></form>`, template.HTMLEscapeString(actionURL), template.HTMLEscapeString(csrf), copyPanel, execTpl("button", map[string]any{"Type": "submit", "Label": text("Save theme", "테마 저장"), "Variant": "primary"})))},
		},
	})
	resetForm := fmt.Sprintf(`<form method="post" action="%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="reset">%s</form>`,
		template.HTMLEscapeString(actionURL),
		template.HTMLEscapeString(csrf),
		execTpl("button", map[string]any{"Type": "submit", "Label": text("Reset theme", "테마 초기화"), "Variant": "outline"}),
	)
	modeLinks := fmt.Sprintf(`<nav class="actions" aria-label="%s"><a data-slot="button" data-variant="outline" data-size="sm" href="?mode=light">%s</a> <a data-slot="button" data-variant="outline" data-size="sm" href="?mode=dark">%s</a></nav>`,
		template.HTMLEscapeString(text("Preview mode", "미리보기 모드")),
		template.HTMLEscapeString(text("Light preview", "라이트 미리보기")),
		template.HTMLEscapeString(text("Dark preview", "다크 미리보기")),
	)
	previewCard := execTpl("card", map[string]any{
		"Title":       text("Preview", "미리보기"),
		"Description": text("Server-rendered preview using the active light/dark logo and theme.", "현재 라이트/다크 로고와 테마로 서버에서 렌더링한 미리보기입니다."),
		"Body":        template.HTML(modeLinks + fmt.Sprintf(`<iframe class="theme-preview-frame" title="%s" src="%s" sandbox="allow-same-origin"></iframe>`, template.HTMLEscapeString(text("Theme preview", "테마 미리보기")), template.HTMLEscapeString(previewURL))),
	})
	fmt.Fprintf(&mainBuf, `<div class="theme-workspace"><section class="theme-editor">%s%s</section><section class="theme-preview">%s</section></div>`, tabsHTML, resetForm, previewCard)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Language", lang)
	w.Header().Add("Vary", "Accept-Language")
	w.Header().Add("Vary", "Cookie")
	var out bytes.Buffer
	if err := themeEditorTemplate.Execute(&out, struct {
		Language, BasePath, PageTitle, SidebarLabel string
		Brand                                       branding.Brand
		SidebarHTML, ToolbarHTML                    template.HTML
		MainHTML                                    template.HTML
	}{
		Language:     lang,
		BasePath:     u.basePath,
		PageTitle:    pageTitle,
		SidebarLabel: text("Administration", "관리"),
		Brand:        brand,
		SidebarHTML:  sidebarHTML,
		ToolbarHTML:  toolbarHTML,
		MainHTML:     template.HTML(mainBuf.String()),
	}); err != nil {
		http.Error(w, "Theme editor unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write(out.Bytes())
}

func (u *UI) handleThemePreview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'self'; form-action 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	clientID := r.URL.Query().Get("client")
	mode := r.URL.Query().Get("mode")
	if mode != "dark" {
		mode = "light"
	}
	lang := r.URL.Query().Get("lang")
	if lang != "ko" {
		lang = "en"
	}
	brand, err := u.themes.Brand(r.Context(), u.logos, clientID)
	if err != nil {
		http.Error(w, "Preview unavailable", http.StatusServiceUnavailable)
		return
	}
	var head bytes.Buffer
	if err := themeEditorTemplate.ExecuteTemplate(&head, "goauthy-head", u.basePath); err != nil {
		http.Error(w, "Preview unavailable", http.StatusServiceUnavailable)
		return
	}
	var lockup bytes.Buffer
	if err := themeEditorTemplate.ExecuteTemplate(&lockup, "goauthy-brand", map[string]any{
		"Base": u.basePath, "LogoURL": brand.LogoURL, "LogoDarkURL": brand.LogoDarkURL, "Name": brand.Name,
	}); err != nil {
		http.Error(w, "Preview unavailable", http.StatusServiceUnavailable)
		return
	}
	themeLink := ""
	if strings.HasPrefix(brand.ThemeURL, "/") && !strings.HasPrefix(brand.ThemeURL, "//") {
		themeLink = fmt.Sprintf(`<link rel="stylesheet" href="%s%s">`, template.HTMLEscapeString(u.basePath), template.HTMLEscapeString(brand.ThemeURL))
	}
	title, desc, btn := "Sign in", "Enter your account details to continue.", "Continue"
	if lang == "ko" {
		title, desc, btn = "로그인", "계정 정보를 입력해 계속하세요.", "계속"
	}
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="%s" data-theme="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">%s<link rel="stylesheet" href="%s/auth/v1/theme/global.css">%s</head><body class="auth-page theme-%s"><header class="auth-topbar"><a class="auth-brand">%s</a></header><main class="auth-panel"><p class="auth-eyebrow">PREVIEW</p><h1>%s</h1><p class="auth-intro">%s</p><button data-slot="button" data-variant="primary" type="button" disabled>%s</button></main></body></html>`,
		lang, mode, head.String(), template.HTMLEscapeString(u.basePath), themeLink, mode, lockup.String(),
		template.HTMLEscapeString(title), template.HTMLEscapeString(desc), template.HTMLEscapeString(btn),
	)
}
