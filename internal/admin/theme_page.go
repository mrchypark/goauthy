package admin

import (
	"bytes"
	"fmt"
	"html/template"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/i18n"
)

const themeEditorUploadLimit int64 = 10 << 20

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
		if r.Form.Has("brand_name") {
			loaded.BrandName = strings.TrimSpace(r.FormValue("brand_name"))
		}
		if r.Form.Has("font_family") {
			loaded.FontFamily = strings.TrimSpace(r.FormValue("font_family"))
		}
		if r.Form.Has("border_radius") {
			br := strings.TrimSpace(r.FormValue("border_radius"))
			if br != "" {
				if n, convErr := strconv.Atoi(br); convErr == nil && n >= 0 {
					br = strconv.Itoa(n) + "px"
				}
			}
			loaded.BorderRadius = br
		}
		if loaded.Login == nil {
			loaded.Login = &branding.LoginAppearance{Copy: map[string]branding.LoginCopy{}}
		}
		if loaded.Login.Copy == nil {
			loaded.Login.Copy = map[string]branding.LoginCopy{}
		}
		if r.Form.Has("logo_alignment") {
			loaded.Login.LogoAlignment = strings.TrimSpace(r.FormValue("logo_alignment"))
		}
		if r.Form.Has("card_width") {
			if cw := strings.TrimSpace(r.FormValue("card_width")); cw != "" {
				if n, convErr := strconv.Atoi(cw); convErr == nil {
					if n != 0 && (n < 320 || n > 640) {
						if r.Header.Get("X-Requested-With") == "fetch" {
							w.Header().Set("Content-Type", "application/json")
							w.WriteHeader(http.StatusBadRequest)
							fmt.Fprintf(w, `{"ok":false,"error":%q}`, "Card width must be 320–640px.")
							return
						}
						u.renderThemeEditor(w, r, clientID, isGlobal, "error", "Card width must be 320–640px.")
						return
					}
					loaded.Login.CardWidth = n
				}
			} else {
				loaded.Login.CardWidth = 0
			}
		}
		for _, lang := range []string{"en", "ko"} {
			if r.Form.Has("copy_"+lang+"_title") || r.Form.Has("copy_"+lang+"_description") || r.Form.Has("copy_"+lang+"_button") {
				loaded.Login.Copy[lang] = branding.LoginCopy{
					Title:       r.FormValue("copy_" + lang + "_title"),
					Description: r.FormValue("copy_" + lang + "_description"),
					Button:      r.FormValue("copy_" + lang + "_button"),
				}
			}
		}
		parseColorHSL := func(key string, fallback []uint16) []uint16 {
			s := strings.TrimSpace(r.FormValue(key))
			if len(s) == 7 && s[0] == '#' {
				if rgb, convErr := strconv.ParseUint(s[1:], 16, 32); convErr == nil {
					rf := float64((rgb>>16)&0xff) / 255
					gf := float64((rgb>>8)&0xff) / 255
					bf := float64(rgb&0xff) / 255
					maxC := math.Max(rf, math.Max(gf, bf))
					minC := math.Min(rf, math.Min(gf, bf))
					l := (maxC + minC) / 2
					var h, sat float64
					if d := maxC - minC; d > 0 {
						sat = d / (1 - math.Abs(2*l-1))
						switch maxC {
						case rf:
							h = 60 * math.Mod((gf-bf)/d, 6)
						case gf:
							h = 60 * ((bf-rf)/d + 2)
						default:
							h = 60 * ((rf-gf)/d + 4)
						}
						if h < 0 {
							h += 360
						}
					}
					return []uint16{uint16(math.Round(h)), uint16(math.Round(sat * 100)), uint16(math.Round(l * 100))}
				}
			}
			raw := strings.Fields(s)
			if len(raw) != 3 {
				return fallback
			}
			out := make([]uint16, 3)
			for i, part := range raw {
				v, convErr := strconv.Atoi(part)
				if convErr != nil || v < 0 || v > 360 {
					return fallback
				}
				out[i] = uint16(v)
			}
			return out
		}
		applyVariant := func(prefix string, dst *branding.ThemeCSS) {
			dst.Text = parseColorHSL(prefix+"_text", dst.Text)
			dst.TextHigh = parseColorHSL(prefix+"_text_high", dst.TextHigh)
			dst.Bg = parseColorHSL(prefix+"_bg", dst.Bg)
			dst.BgHigh = parseColorHSL(prefix+"_bg_high", dst.BgHigh)
			dst.Action = parseColorHSL(prefix+"_action", dst.Action)
			dst.Error = parseColorHSL(prefix+"_error", dst.Error)
			dst.Approved = parseColorHSL(prefix+"_approved", dst.Approved)
			dst.Warning = parseColorHSL(prefix+"_warning", dst.Warning)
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
			if r.Header.Get("X-Requested-With") == "fetch" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprintf(w, `{"ok":false,"error":%q}`, err.Error())
				return
			}
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", err.Error())
			return
		}
		if r.Header.Get("X-Requested-With") == "fetch" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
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
	previewLang := r.URL.Query().Get("lang")
	if previewLang != "en" && previewLang != "ko" {
		previewLang = lang
	}
	previewURL := fmt.Sprintf("%s/auth/v1/admin/theme-preview?mode=%s&lang=%s", u.basePath, previewMode, previewLang)
	if !isGlobal {
		previewURL += "&client=" + url.QueryEscape(clientID)
	}

	execTpl := execAdminTpl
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

	crumbs := []map[string]any{{"Label": text("Admin", "관리"), "Href": u.basePath + "/auth/v1/admin"}}
	pageTitle := text("Brand", "브랜드")
	activeHref := "/auth/v1/admin/branding"
	if !isGlobal {
		crumbs = append(crumbs, map[string]any{"Label": text("Clients", "클라이언트"), "Href": u.basePath + "/auth/v1/admin/clients"})
		pageTitle = clientID
		activeHref = "/auth/v1/admin/clients"
	}
	crumbs = append(crumbs, map[string]any{"Label": pageTitle})

	// Build Logo cards with elysdui file-dropzone
	logoCard := func(variant, title, hint, currentURL, removeLabel string) template.HTML {
		var body bytes.Buffer
		if currentURL != "" {
			fmt.Fprintf(&body, `<img class="theme-logo-preview--%s" src="%s%s" alt="%s">`, variant, template.HTMLEscapeString(u.basePath), template.HTMLEscapeString(currentURL), template.HTMLEscapeString(title))
		}
		deleteBtn := template.HTML("")
		if currentURL != "" {
			deleteBtn = execTpl("button", map[string]any{"Type": "submit", "Name": "action", "Value": "logo-delete", "Label": removeLabel, "Variant": "destructive"})
		}
		saveBtn := execTpl("button", map[string]any{"Type": "submit", "Name": "action", "Value": "logo-upload", "Label": text("Save logo", "로고 저장"), "Variant": "primary"})
		fmt.Fprintf(&body, `<form method="post" action="%s" enctype="multipart/form-data"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="variant" value="%s">%s<div class="theme-logo-actions">%s%s</div></form>`,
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
			saveBtn,
			deleteBtn,
		)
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
	fieldSelect := func(id, name, label, val string, opts []map[string]any, desc string) template.HTML {
		return execTpl("field", map[string]any{
			"ID":           id,
			"For":          id + "-ctrl",
			"Label":        label,
			"HideOptional": true,
			"Description":  desc,
			"Body":         execTpl("select", map[string]any{"ID": id + "-ctrl", "Name": name, "Value": val, "Options": opts}),
		})
	}
	hslToHex := func(vals []uint16) string {
		if len(vals) != 3 {
			return "#888888"
		}
		h := math.Mod(float64(vals[0]), 360)
		if h < 0 {
			h += 360
		}
		s := math.Max(0, math.Min(100, float64(vals[1]))) / 100
		l := math.Max(0, math.Min(100, float64(vals[2]))) / 100
		c := (1 - math.Abs(2*l-1)) * s
		x := c * (1 - math.Abs(math.Mod(h/60, 2)-1))
		m := l - c/2
		var r, g, b float64
		switch {
		case h < 60:
			r, g, b = c, x, 0
		case h < 120:
			r, g, b = x, c, 0
		case h < 180:
			r, g, b = 0, c, x
		case h < 240:
			r, g, b = 0, x, c
		case h < 300:
			r, g, b = x, 0, c
		default:
			r, g, b = c, 0, x
		}
		clamp := func(v float64) int {
			return int(math.Round(math.Max(0, math.Min(1, v+m)) * 255))
		}
		return fmt.Sprintf("#%02x%02x%02x", clamp(r), clamp(g), clamp(b))
	}
	colorHex := func(raw string, v branding.ThemeCSS) string {
		s := strings.TrimSpace(strings.ToLower(raw))
		if len(s) == 7 && s[0] == '#' {
			return s
		}
		switch s {
		case "black":
			return "#000000"
		case "white":
			return "#ffffff"
		case "hsl(var(--bg))":
			return hslToHex(v.Bg)
		case "hsl(var(--text))":
			return hslToHex(v.Text)
		case "hsl(var(--text-high))":
			return hslToHex(v.TextHigh)
		default:
			return "#181613"
		}
	}
	fieldColorHSL := func(id, name, label string, val []uint16) template.HTML {
		hexVal := hslToHex(val)
		picker := execTpl("color-picker", map[string]any{
			"ID":    id + "-picker",
			"Name":  name + "_hex",
			"Value": hexVal,
		})
		ctrl := execTpl("input", map[string]any{"ID": id + "-ctrl", "Name": name, "Value": hexVal, "Placeholder": "#rrggbb"})
		return execTpl("field", map[string]any{
			"ID":           id,
			"For":          id + "-ctrl",
			"Label":        label,
			"HideOptional": true,
			"Body":         template.HTML(fmt.Sprintf(`<div class="theme-color-row">%s%s</div>`, picker, ctrl)),
		})
	}
	hslFields := func(prefix string, v branding.ThemeCSS) template.HTML {
		var b bytes.Buffer
		b.WriteString(`<div class="theme-palette-grid">`)
		for _, pair := range []struct {
			Key, Label string
			Val        []uint16
		}{
			{"text", text("Body text", "본문 텍스트"), v.Text},
			{"text_high", text("Strong text", "강조 텍스트"), v.TextHigh},
			{"bg", text("Background", "배경"), v.Bg},
			{"bg_high", text("Raised background", "카드 배경"), v.BgHigh},
			{"action", text("Action", "액션"), v.Action},
			{"error", text("Error", "오류"), v.Error},
			{"approved", text("Approved (optional)", "승인/성공 (선택)"), v.Approved},
			{"warning", text("Warning (optional)", "경고 (선택)"), v.Warning},
		} {
			b.WriteString(string(fieldColorHSL(prefix+"-"+pair.Key, prefix+"_"+pair.Key, pair.Label, pair.Val)))
		}
		btnHex := colorHex(v.BtnText, v)
		btnPicker := execTpl("color-picker", map[string]any{
			"ID":    prefix + "-btn-text-picker",
			"Name":  prefix + "_btn_text_hex",
			"Value": btnHex,
		})
		btnCtrl := execTpl("input", map[string]any{"ID": prefix + "-btn-text-ctrl", "Name": prefix + "_btn_text", "Value": btnHex, "Placeholder": "#rrggbb"})
		b.WriteString(string(execTpl("field", map[string]any{
			"ID":           prefix + "-btn-text",
			"For":          prefix + "-btn-text-ctrl",
			"Label":        text("Button text", "버튼 텍스트"),
			"HideOptional": true,
			"Body":         template.HTML(fmt.Sprintf(`<div class="theme-color-row">%s%s</div>`, btnPicker, btnCtrl)),
		})))
		b.WriteString(`</div>`)
		return template.HTML(b.String())
	}

	colorsPanel := execTpl("card", map[string]any{"Title": text("Light palette", "라이트 팔레트"), "Body": hslFields("light", theme.Light)}) +
		execTpl("card", map[string]any{"Title": text("Dark palette", "다크 팔레트"), "Body": hslFields("dark", theme.Dark)})

	fontOpts := []map[string]any{
		{"Value": "geist", "Label": "Geist"},
		{"Value": "pretendard", "Label": "Pretendard"},
		{"Value": "system", "Label": "System"},
		{"Value": "inter", "Label": "Inter"},
		{"Value": "mono", "Label": "Monospace"},
	}
	selectedFont := theme.FontFamily
	if selectedFont == "" {
		selectedFont = "geist"
	}
	alignOpts := []map[string]any{
		{"Value": "start", "Label": text("Left", "왼쪽")},
		{"Value": "center", "Label": text("Center", "가운데")},
		{"Value": "end", "Label": text("Right", "오른쪽")},
	}
	selectedAlign := logoAlign
	if selectedAlign == "" {
		selectedAlign = "start"
	}
	fieldNumber := func(id, name, label, val, minV, maxV, step, desc string) template.HTML {
		return execTpl("field", map[string]any{
			"ID":           id,
			"For":          id + "-ctrl",
			"Label":        label,
			"HideOptional": true,
			"Description":  desc,
			"Body":         execTpl("input", map[string]any{"ID": id + "-ctrl", "Name": name, "Type": "number", "Value": val, "Min": minV, "Max": maxV, "Step": step}),
		})
	}
	borderRadiusNum := strings.TrimSuffix(strings.TrimSpace(theme.BorderRadius), "px")
	if _, err := strconv.Atoi(borderRadiusNum); err != nil {
		borderRadiusNum = "5"
	}
	displayCardWidth := cardWidth
	if displayCardWidth == 0 {
		displayCardWidth = 420
	}
	copyPanel := execTpl("card", map[string]any{
		"Title": text("Brand & layout", "브랜드 및 레이아웃"),
		"Body": template.HTML(`<div class="theme-palette-grid">` + string(
			fieldInput("brand-name", "brand_name", text("Brand name", "브랜드 이름"), theme.BrandName, "")+
				fieldSelect("font-family", "font_family", text("Font family", "글꼴"), selectedFont, fontOpts, "")+
				fieldNumber("border-radius", "border_radius", text("Border radius (px)", "모서리 둥글기 (px)"), borderRadiusNum, "0", "32", "1", "")+
				fieldSelect("logo-alignment", "logo_alignment", text("Logo alignment", "로고 정렬"), selectedAlign, alignOpts, "")+
				fieldNumber("card-width", "card_width", text("Card width (px, 320–640)", "카드 너비 (px, 320–640)"), strconv.Itoa(displayCardWidth), "320", "640", "10", ""),
		) + `</div>`),
	}) + execTpl("card", map[string]any{
		"Title": text("Login copy (English / 한국어)", "로그인 문구 (English / 한국어)"),
		"Body": template.HTML(`<div class="theme-palette-grid">` + string(
			fieldInput("copy-en-title", "copy_en_title", "English title", copyEN.Title, "")+
				fieldInput("copy-ko-title", "copy_ko_title", "한국어 제목", copyKO.Title, "")+
				fieldInput("copy-en-desc", "copy_en_description", "English description", copyEN.Description, "")+
				fieldInput("copy-ko-desc", "copy_ko_description", "한국어 설명", copyKO.Description, "")+
				fieldInput("copy-en-btn", "copy_en_button", "English button", copyEN.Button, "")+
				fieldInput("copy-ko-btn", "copy_ko_button", "한국어 버튼", copyKO.Button, ""),
		) + `</div>`),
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
			{"Label": text("Colors", "색상"), "Value": "colors", "Content": template.HTML(fmt.Sprintf(`<form method="post" action="%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="save">%s</form>`, template.HTMLEscapeString(actionURL), template.HTMLEscapeString(csrf), colorsPanel))},
			{"Label": text("Copy & layout", "문구·레이아웃"), "Value": "copy", "Content": template.HTML(fmt.Sprintf(`<form method="post" action="%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="save">%s</form>`, template.HTMLEscapeString(actionURL), template.HTMLEscapeString(csrf), copyPanel))},
		},
	})
	resetForm := fmt.Sprintf(`<form class="theme-reset-form" method="post" action="%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="reset">%s</form>`,
		template.HTMLEscapeString(actionURL),
		template.HTMLEscapeString(csrf),
		execTpl("button", map[string]any{"Type": "submit", "Label": text("Reset theme", "테마 초기화"), "Variant": "outline", "Size": "sm"}),
	)
	lightActive, darkActive := "outline", "outline"
	if previewMode == "dark" {
		darkActive = "primary"
	} else {
		lightActive = "primary"
	}
	enActive, koActive := "outline", "outline"
	if previewLang == "ko" {
		koActive = "primary"
	} else {
		enActive = "primary"
	}
	modeLinks := fmt.Sprintf(`<nav class="theme-preview-modes" aria-label="%s"><a data-slot="button" data-variant="%s" class="theme-lang-btn" href="?mode=%s&amp;lang=en" aria-label="English" title="English">EN</a><a data-slot="button" data-variant="%s" class="theme-lang-btn" href="?mode=%s&amp;lang=ko" aria-label="한국어" title="한국어">KO</a><a data-slot="button" data-variant="%s" data-size="icon" class="theme-mode-icon theme-mode-icon--light" href="?mode=light&amp;lang=%s" aria-label="%s" title="%s"></a><a data-slot="button" data-variant="%s" data-size="icon" class="theme-mode-icon theme-mode-icon--dark" href="?mode=dark&amp;lang=%s" aria-label="%s" title="%s"></a></nav>`,
		template.HTMLEscapeString(text("Preview controls", "미리보기 설정")),
		enActive, previewMode,
		koActive, previewMode,
		lightActive, previewLang,
		template.HTMLEscapeString(text("Light preview", "라이트 미리보기")),
		template.HTMLEscapeString(text("Light preview", "라이트 미리보기")),
		darkActive, previewLang,
		template.HTMLEscapeString(text("Dark preview", "다크 미리보기")),
		template.HTMLEscapeString(text("Dark preview", "다크 미리보기")),
	)
	previewCard := execTpl("card", map[string]any{
		"Body": template.HTML(fmt.Sprintf(`<div class="theme-preview-head"><h3>%s</h3>%s</div><iframe class="theme-preview-frame" title="%s" src="%s" sandbox="allow-same-origin"></iframe>`,
			template.HTMLEscapeString(text("Preview", "미리보기")),
			modeLinks,
			template.HTMLEscapeString(text("Theme preview", "테마 미리보기")),
			template.HTMLEscapeString(previewURL),
		)),
	})
	fmt.Fprintf(&mainBuf, `<div class="theme-workspace"><section class="theme-editor">%s%s<span id="theme-autosave-status" class="hint theme-autosave-status" role="status" aria-live="polite"></span></section><section class="theme-preview">%s</section></div>`, resetForm, tabsHTML, previewCard)

	u.renderAdminShell(w, r, activeHref, pageTitle, crumbs, brand, template.HTML(mainBuf.String()))
}

func (u *UI) handleThemePreviewCSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	clientID := r.URL.Query().Get("client")
	var theme branding.Theme
	var err error
	if clientID == "" {
		theme, err = u.themes.GetGlobal(r.Context())
	} else {
		theme, err = u.themes.GetFallback(r.Context(), clientID)
	}
	if err != nil {
		http.Error(w, "Theme CSS unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte(theme.CSS()))
}

func (u *UI) handleThemePreview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Cache-Control", "no-store")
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
	var theme branding.Theme
	if clientID == "" {
		theme, err = u.themes.GetGlobal(r.Context())
	} else {
		theme, err = u.themes.GetFallback(r.Context(), clientID)
	}
	if err != nil {
		http.Error(w, "Preview unavailable", http.StatusServiceUnavailable)
		return
	}
	var head bytes.Buffer
	if err := adminPageTemplate.ExecuteTemplate(&head, "goauthy-head", u.basePath); err != nil {
		http.Error(w, "Preview unavailable", http.StatusServiceUnavailable)
		return
	}
	var lockup bytes.Buffer
	if err := adminPageTemplate.ExecuteTemplate(&lockup, "goauthy-brand", map[string]any{
		"Base": u.basePath, "LogoURL": brand.LogoURL, "LogoDarkURL": brand.LogoDarkURL, "Name": brand.Name,
	}); err != nil {
		http.Error(w, "Preview unavailable", http.StatusServiceUnavailable)
		return
	}
	cssQuery := url.Values{}
	if clientID != "" {
		cssQuery.Set("client", clientID)
	}
	if tVal := r.URL.Query().Get("t"); tVal != "" {
		cssQuery.Set("t", tVal)
	}
	cssURL := u.basePath + "/auth/v1/admin/theme-preview.css"
	if enc := cssQuery.Encode(); enc != "" {
		cssURL += "?" + enc
	}
	themeLink := fmt.Sprintf(`<link rel="stylesheet" href="%s">`, template.HTMLEscapeString(cssURL))
	title, desc, emailLabel, passwordLabel, btn := "Sign in", "Enter your account details to continue.", "Email", "Password", "Continue"
	if lang == "ko" {
		title, desc, emailLabel, passwordLabel, btn = "로그인", "계정 정보를 입력해 계속하세요.", "이메일", "비밀번호", "계속"
	}
	if theme.Login != nil {
		copy := theme.Login.CopyFor(lang)
		if strings.TrimSpace(copy.Title) != "" {
			title = copy.Title
		}
		if strings.TrimSpace(copy.Description) != "" {
			desc = copy.Description
		}
		if strings.TrimSpace(copy.Button) != "" {
			btn = copy.Button
		}
	}
	emailField := execAdminTpl("field", map[string]any{
		"ID": "preview-email", "For": "preview-email-input", "Label": emailLabel, "HideOptional": true,
		"Body": execAdminTpl("input", map[string]any{"ID": "preview-email-input", "Type": "email", "Value": "alex@example.test", "Disabled": true}),
	})
	passwordField := execAdminTpl("field", map[string]any{
		"ID": "preview-password", "For": "preview-password-input", "Label": passwordLabel, "HideOptional": true,
		"Body": execAdminTpl("input", map[string]any{"ID": "preview-password-input", "Type": "password", "Value": "sample-password", "Disabled": true}),
	})
	submitBtn := execAdminTpl("button", map[string]any{"Type": "button", "Label": btn, "Variant": "primary", "Disabled": true})
	errAlert, okAlert, warnAlert := "Example error message", "Example approved message", "Example warning message"
	if lang == "ko" {
		errAlert, okAlert, warnAlert = "오류 메시지 예시", "승인/성공 메시지 예시", "경고 메시지 예시"
	}
	alertsHTML := execAdminTpl("alert", map[string]any{"Tone": "error", "Content": errAlert}) +
		execAdminTpl("alert", map[string]any{"Tone": "success", "Content": okAlert}) +
		execAdminTpl("alert", map[string]any{"Tone": "warning", "Content": warnAlert})
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="%s" data-theme="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">%s<link rel="stylesheet" href="%s/auth/v1/theme/global.css">%s</head><body class="auth-page theme-%s"><header class="auth-topbar"><a class="auth-brand">%s</a></header><main class="auth-panel"><p class="auth-eyebrow">PREVIEW</p><h1>%s</h1><p class="auth-intro">%s</p><form aria-disabled="true">%s%s%s<div class="ui-stack">%s</div></form></main></body></html>`,
		lang, mode, head.String(), template.HTMLEscapeString(u.basePath), themeLink, mode, lockup.String(),
		template.HTMLEscapeString(title), template.HTMLEscapeString(desc), emailField, passwordField, submitBtn, alertsHTML,
	)
}
