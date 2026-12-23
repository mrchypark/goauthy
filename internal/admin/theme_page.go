package admin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/i18n"
)

const themeEditorUploadLimit int64 = 10 << 20

var themeLangTagPattern = regexp.MustCompile(`^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,2}$`)

var knownThemeLanguages = []i18n.LanguageOption{
	{Code: "en", Label: "English"},
	{Code: "ko", Label: "한국어 (Korean)"},
	{Code: "ja", Label: "日本語 (Japanese)"},
	{Code: "zh-CN", Label: "中文 简体 (Chinese Simplified)"},
	{Code: "zh-TW", Label: "中文 繁體 (Chinese Traditional)"},
	{Code: "fr", Label: "Français (French)"},
	{Code: "de", Label: "Deutsch (German)"},
	{Code: "es", Label: "Español (Spanish)"},
	{Code: "pt", Label: "Português (Portuguese)"},
	{Code: "it", Label: "Italiano (Italian)"},
	{Code: "vi", Label: "Tiếng Việt (Vietnamese)"},
	{Code: "th", Label: "ไทย (Thai)"},
	{Code: "id", Label: "Bahasa Indonesia (Indonesian)"},
	{Code: "ru", Label: "Русский (Russian)"},
	{Code: "ar", Label: "العربية (Arabic)"},
	{Code: "nl", Label: "Nederlands (Dutch)"},
	{Code: "pl", Label: "Polski (Polish)"},
	{Code: "tr", Label: "Türkçe (Turkish)"},
}

func themeLanguageLabel(code string) string {
	for _, opt := range knownThemeLanguages {
		if opt.Code == code {
			return opt.Label
		}
	}
	return code
}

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

type themeCopyFieldSpec struct {
	Key       string
	LabelEN   string
	LabelKO   string
	DefaultEN string
	DefaultKO string
}

type themePreviewScreen struct {
	ID      string
	LabelEN string
	LabelKO string
	Fields  []themeCopyFieldSpec
}

var themePreviewScreens = []themePreviewScreen{
	{
		ID: "login", LabelEN: "Sign in", LabelKO: "로그인",
		Fields: []themeCopyFieldSpec{
			{"title", "Title", "제목", "Sign in", "로그인"},
			{"description", "Description", "설명", "Enter your account details to continue.", "계정 정보를 입력해 계속하세요."},
			{"email_label", "Email label", "이메일 라벨", "Email or username", "이메일 또는 사용자 이름"},
			{"password_label", "Password label", "비밀번호 라벨", "Password", "비밀번호"},
			{"button", "Button", "버튼", "Sign in", "로그인"},
			{"passkey_button", "Passkey button", "패스키 버튼", "Sign in with a passkey", "패스키로 로그인"},
		},
	},
	{
		ID: "passkey", LabelEN: "Passkey verification", LabelKO: "패스키 확인",
		Fields: []themeCopyFieldSpec{
			{"title", "Title", "제목", "Sign in", "로그인"},
			{"description", "Description", "설명", "Complete the security key verification to continue.", "계속하려면 등록된 보안 키로 본인을 확인하세요."},
			{"button", "Button", "버튼", "Continue with security key", "보안 키로 계속"},
		},
	},
	{
		ID: "otp", LabelEN: "Two-step verification (OTP / TOTP)", LabelKO: "2단계 인증 (OTP / TOTP)",
		Fields: []themeCopyFieldSpec{
			{"title", "Title", "제목", "Enter verification code", "인증 코드 입력"},
			{"description", "Description", "설명", "Enter the 6-digit code from your authenticator app or email.", "인증 앱 또는 이메일로 받은 6자리 코드를 입력하세요."},
			{"code_label", "Code label", "인증 코드 라벨", "Verification code", "인증 코드"},
			{"button", "Verify button", "확인 버튼", "Verify", "확인"},
			{"secondary_button", "Resend button", "재전송 버튼", "Resend code", "코드 다시 보내기"},
		},
	},
	{
		ID: "register", LabelEN: "Create account", LabelKO: "계정 만들기",
		Fields: []themeCopyFieldSpec{
			{"title", "Title", "제목", "Create your account", "계정 만들기"},
			{"description", "Description", "설명", "Start with your email. We’ll send a link to set your password.", "이메일을 확인한 뒤 비밀번호를 설정합니다."},
			{"email_label", "Email label", "이메일 라벨", "Email address", "이메일"},
			{"button", "Button", "버튼", "Send email link", "이메일로 링크 받기"},
		},
	},
	{
		ID: "password_reset", LabelEN: "Password reset", LabelKO: "비밀번호 재설정",
		Fields: []themeCopyFieldSpec{
			{"title", "Title", "제목", "A fresh start.", "비밀번호 재설정"},
			{"description", "Description", "설명", "Restore access to your account with an email link.", "계정의 비밀번호를 안전하게 다시 설정하세요."},
			{"button", "Button", "버튼", "Verify link and continue", "링크 확인하고 계속"},
		},
	},
	{
		ID: "consent", LabelEN: "Review access (Consent)", LabelKO: "접근 권한 검토 (Consent)",
		Fields: []themeCopyFieldSpec{
			{"eyebrow", "Eyebrow", "상단 라벨", "SERVICE CONNECTION", "서비스 연결"},
			{"title", "Title", "제목", "Review Access", "접근 권한 검토"},
			{"description", "Description", "설명", "is requesting access to the following.", "앱이 다음 정보에 접근하려고 합니다."},
			{"scopes_heading", "Scopes heading", "요청 범위 제목", "Requested scopes", "요청 범위"},
			{"button", "Allow button", "허용 버튼", "Allow access", "접근 허용"},
			{"secondary_button", "Deny button", "거부 버튼", "Deny", "거부"},
		},
	},
	{
		ID: "device", LabelEN: "Device verification", LabelKO: "기기 확인",
		Fields: []themeCopyFieldSpec{
			{"eyebrow", "Eyebrow", "상단 라벨", "Device access", "기기 접근"},
			{"title", "Title", "제목", "Device verification", "기기 확인"},
			{"description", "Description", "설명", "Enter the code displayed on your TV, CLI, or other device.", "TV, CLI 또는 다른 기기에 표시된 코드를 입력하세요."},
			{"code_label", "Code label", "기기 코드 라벨", "User code", "기기 코드"},
			{"button", "Button", "버튼", "Continue", "계속"},
		},
	},
	{
		ID: "profile", LabelEN: "Update profile", LabelKO: "프로필 업데이트",
		Fields: []themeCopyFieldSpec{
			{"eyebrow", "Eyebrow", "상단 라벨", "YOUR ACCOUNT", "내 계정"},
			{"title", "Title", "제목", "Update Profile", "프로필 업데이트"},
			{"name_label", "Display name label", "표시 이름 라벨", "Display name", "표시 이름"},
			{"button", "Button", "버튼", "Save", "저장"},
		},
	},
}

func themeHasLanguage(theme branding.Theme, code string) bool {
	if i18n.IsSupportedLanguage(code) {
		return true
	}
	if theme.Login != nil {
		if _, ok := theme.Login.Copy[code]; ok {
			return true
		}
		if _, ok := theme.Login.Screens[code]; ok {
			return true
		}
	}
	return false
}

func themeCopyLanguages(theme branding.Theme) []i18n.LanguageOption {
	builtIn := i18n.SupportedLanguages()
	seen := make(map[string]bool, len(builtIn))
	out := make([]i18n.LanguageOption, 0, len(builtIn))
	for _, opt := range builtIn {
		seen[opt.Code] = true
		out = append(out, i18n.LanguageOption{Code: opt.Code, Label: themeLanguageLabel(opt.Code)})
	}
	var extra []string
	if theme.Login != nil {
		for code := range theme.Login.Copy {
			if !seen[code] {
				seen[code] = true
				extra = append(extra, code)
			}
		}
		for code := range theme.Login.Screens {
			if !seen[code] {
				seen[code] = true
				extra = append(extra, code)
			}
		}
	}
	sort.Strings(extra)
	for _, code := range extra {
		out = append(out, i18n.LanguageOption{Code: code, Label: themeLanguageLabel(code)})
	}
	return out
}

func resolveScreenText(theme branding.Theme, lang, screenID string, spec themeCopyFieldSpec) string {
	if theme.Login != nil {
		if v := theme.Login.ScreenCopyFor(lang, screenID, spec.Key); v != "" {
			return v
		}
	}
	if lang == "ko" {
		return spec.DefaultKO
	}
	return spec.DefaultEN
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
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", "Invalid form submission.")
			return
		}
		action = r.FormValue("action")
	}
	if r.FormValue("copy_add") != "" {
		action = "copy-add"
	} else if code := r.FormValue("copy_delete"); code != "" {
		if i18n.IsSupportedLanguage(code) || !themeLangTagPattern.MatchString(code) {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", "Built-in languages cannot be removed.")
			return
		}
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
		if loaded.Login != nil && loaded.Login.Copy != nil {
			delete(loaded.Login.Copy, code)
		}
		if loaded.Login != nil && loaded.Login.Screens != nil {
			delete(loaded.Login.Screens, code)
		}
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
	}

	switch action {
	case "logo-upload":
		variant := r.FormValue("variant")
		if variant != "light" && variant != "dark" && variant != "favicon" {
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
		assets, err := branding.ProcessLogoBytes(fileCT, raw, variant == "favicon")
		if err != nil {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", "Invalid logo image (use PNG, JPEG, or sanitized SVG): "+err.Error())
			return
		}
		if variant == "favicon" && len(assets) != 1 {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", "Invalid favicon image.")
			return
		}
		switch {
		case isGlobal && variant == "favicon":
			err = u.logos.ReplaceGlobalFaviconAuthorized(r.Context(), assets[0], u.apiKeys, nil)
		case variant == "favicon":
			err = u.logos.ReplaceFaviconAuthorized(r.Context(), clientID, assets[0], u.apiKeys, nil)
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
		status := "logo-saved"
		if variant == "favicon" {
			status = "favicon-saved"
		}
		http.Redirect(w, r, redirectBase+"?status="+status, http.StatusSeeOther)
		return

	case "logo-delete":
		variant := r.FormValue("variant")
		if variant != "light" && variant != "dark" && variant != "favicon" {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", "Invalid logo variant.")
			return
		}
		var err error
		switch {
		case isGlobal && variant == "favicon":
			err = u.logos.DeleteGlobalFaviconAuthorized(r.Context(), u.apiKeys, nil)
		case variant == "favicon":
			err = u.logos.DeleteFaviconAuthorized(r.Context(), clientID, u.apiKeys, nil)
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
		status := "logo-removed"
		if variant == "favicon" {
			status = "favicon-removed"
		}
		http.Redirect(w, r, redirectBase+"?status="+status, http.StatusSeeOther)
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

	case "copy-add":
		code := strings.TrimSpace(r.FormValue("lang_code"))
		if !themeLangTagPattern.MatchString(code) {
			u.renderThemeEditor(w, r, clientID, isGlobal, "error", "Enter a valid language code (e.g. ja, zh-CN, fr).")
			return
		}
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
		if loaded.Login == nil {
			loaded.Login = &branding.LoginAppearance{Copy: map[string]branding.LoginCopy{}}
		}
		if loaded.Login.Copy == nil {
			loaded.Login.Copy = map[string]branding.LoginCopy{}
		}
		if _, exists := loaded.Login.Copy[code]; !exists {
			loaded.Login.Copy[code] = branding.LoginCopy{}
		}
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
		http.Redirect(w, r, redirectBase+"?status=saved&lang="+url.QueryEscape(code), http.StatusSeeOther)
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
							_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Card width must be 320–640px."})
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
		copyCodes := make(map[string]bool)
		for key := range r.Form {
			if strings.HasPrefix(key, "copy_") {
				rest := strings.TrimPrefix(key, "copy_")
				for _, suffix := range []string{"_title", "_description", "_button"} {
					if strings.HasSuffix(rest, suffix) {
						code := strings.TrimSuffix(rest, suffix)
						if themeLangTagPattern.MatchString(code) {
							copyCodes[code] = true
						}
					}
				}
			}
		}
		for code := range copyCodes {
			loaded.Login.Copy[code] = branding.LoginCopy{
				Title:       r.FormValue("copy_" + code + "_title"),
				Description: r.FormValue("copy_" + code + "_description"),
				Button:      r.FormValue("copy_" + code + "_button"),
			}
		}
		for key := range r.Form {
			if !strings.HasPrefix(key, "screen_copy_") {
				continue
			}
			// Format: screen_copy_<lang>_<screen>_<field>
			rest := strings.TrimPrefix(key, "screen_copy_")
			langCode := r.FormValue("copy_lang")
			if !themeLangTagPattern.MatchString(langCode) || !strings.HasPrefix(rest, langCode+"_") {
				continue
			}
			rest = strings.TrimPrefix(rest, langCode+"_")
			screenID := r.FormValue("copy_screen")
			if !strings.HasPrefix(rest, screenID+"_") {
				continue
			}
			field := strings.TrimPrefix(rest, screenID+"_")
			val := strings.TrimSpace(r.FormValue(key))
			if screenID == "login" && (field == "title" || field == "description" || field == "button") {
				c := loaded.Login.Copy[langCode]
				switch field {
				case "title":
					c.Title = val
				case "description":
					c.Description = val
				case "button":
					c.Button = val
				}
				if c.Title == "" && c.Description == "" && c.Button == "" {
					delete(loaded.Login.Copy, langCode)
				} else {
					loaded.Login.Copy[langCode] = c
				}
			}
			if val == "" {
				if loaded.Login.Screens != nil && loaded.Login.Screens[langCode] != nil && loaded.Login.Screens[langCode][screenID] != nil {
					delete(loaded.Login.Screens[langCode][screenID], field)
					if len(loaded.Login.Screens[langCode][screenID]) == 0 {
						delete(loaded.Login.Screens[langCode], screenID)
					}
					if len(loaded.Login.Screens[langCode]) == 0 {
						delete(loaded.Login.Screens, langCode)
					}
				}
				continue
			}
			if loaded.Login.Screens == nil {
				loaded.Login.Screens = map[string]map[string]branding.ScreenCopy{}
			}
			if loaded.Login.Screens[langCode] == nil {
				loaded.Login.Screens[langCode] = map[string]branding.ScreenCopy{}
			}
			if loaded.Login.Screens[langCode][screenID] == nil {
				loaded.Login.Screens[langCode][screenID] = branding.ScreenCopy{}
			}
			loaded.Login.Screens[langCode][screenID][field] = val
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
				maxV := 360
				if i > 0 {
					maxV = 100
				}
				v, convErr := strconv.Atoi(part)
				if convErr != nil || v < 0 || v > maxV {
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
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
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
		case "favicon-saved":
			statusTone, statusMsg = "success", text("Favicon saved.", "파비콘을 저장했습니다.")
		case "favicon-removed":
			statusTone, statusMsg = "success", text("Favicon removed.", "파비콘을 삭제했습니다.")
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
	brand, err := u.themes.BrandWithTheme(r.Context(), u.logos, brandID, theme)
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
	if !themeHasLanguage(theme, previewLang) {
		previewLang = lang
	}
	previewURL := fmt.Sprintf("%s/auth/v1/admin/theme-preview?mode=%s&lang=%s", u.basePath, previewMode, url.QueryEscape(previewLang))
	if !isGlobal {
		previewURL += "&client=" + url.QueryEscape(clientID)
	}

	execTpl := execAdminTpl
	var logoAlign string
	var cardWidth int
	if theme.Login != nil {
		logoAlign = theme.Login.LogoAlignment
		cardWidth = theme.Login.CardWidth
	}
	copyLangs := themeCopyLanguages(theme)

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
		saveLabel := text("Save logo", "로고 저장")
		dropLabel := text("Upload logo (PNG, JPEG, or SVG; up to 10 MiB)", "로고 업로드 (PNG, JPEG, SVG, 최대 10MiB)")
		if variant == "favicon" {
			saveLabel = text("Save favicon", "파비콘 저장")
			dropLabel = text("Upload favicon (PNG, JPEG, or SVG; up to 10 MiB)", "파비콘 업로드 (PNG, JPEG, SVG, 최대 10MiB)")
		}
		saveBtn := execTpl("button", map[string]any{"Type": "submit", "Name": "action", "Value": "logo-upload", "Label": saveLabel, "Variant": "primary"})
		fmt.Fprintf(&body, `<form method="post" action="%s" enctype="multipart/form-data"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="variant" value="%s">%s<div class="theme-logo-actions">%s%s</div></form>`,
			template.HTMLEscapeString(actionURL),
			template.HTMLEscapeString(csrf),
			variant,
			execTpl("file-dropzone", map[string]any{
				"ID":       "logo-" + variant,
				"Name":     "file",
				"Label":    dropLabel,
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
		logoCard("dark", text("Dark mode logo (optional)", "다크 모드 로고 (선택 사항)"), text("Shown automatically in dark mode without mixing client/global brands.", "다크 모드에서 자동으로 전환됩니다."), brand.LogoDarkURL, text("Remove dark logo", "다크 로고 삭제")) +
		logoCard("favicon", text("Favicon (optional)", "파비콘 (선택 사항)"), text("Browser tab icon. When unset, /favicon.ico falls back to the global light logo.", "브라우저 탭 아이콘입니다. 비워 두면 /favicon.ico가 글로벌 라이트 로고로 대체됩니다."), brand.FaviconURL, text("Remove favicon", "파비콘 삭제"))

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
		if len(s) == 4 && s[0] == '#' {
			return "#" + string([]byte{s[1], s[1], s[2], s[2], s[3], s[3]})
		}
		if strings.HasPrefix(s, "rgb(") && strings.HasSuffix(s, ")") {
			body := strings.TrimSpace(s[4 : len(s)-1])
			var parts []string
			if strings.Contains(body, ",") {
				parts = strings.Split(body, ",")
			} else {
				parts = strings.Fields(body)
			}
			if len(parts) == 3 {
				var ch [3]int
				ok := true
				for i, p := range parts {
					p = strings.TrimSpace(p)
					scale := 255.0
					if strings.HasSuffix(p, "%") {
						p, scale = strings.TrimSuffix(p, "%"), 100
					}
					n, err := strconv.ParseFloat(p, 64)
					if err != nil {
						ok = false
						break
					}
					ch[i] = int(math.Round(math.Max(0, math.Min(scale, n)) / scale * 255))
				}
				if ok {
					return fmt.Sprintf("#%02x%02x%02x", ch[0], ch[1], ch[2])
				}
			}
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
	fieldColorHSL := func(id, name, label string, val []uint16, fallback string) template.HTML {
		hexVal := fallback
		if len(val) == 3 {
			hexVal = hslToHex(val)
		}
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
		approvedDef, warningDef := "#267b4c", "#a25f12"
		if prefix == "dark" {
			approvedDef, warningDef = "#70c49a", "#f2b95e"
		}
		var b bytes.Buffer
		b.WriteString(`<div class="theme-palette-grid">`)
		for _, pair := range []struct {
			Key, Label, Fallback string
			Val                  []uint16
		}{
			{"bg", text("Page background", "페이지 배경"), "#faf9f5", v.Bg},
			{"bg_high", text("Card background", "입력·카드 배경"), "#f4f2ee", v.BgHigh},
			{"text_high", text("Primary text", "제목·본문 글자"), "#181613", v.TextHigh},
			{"text", text("Secondary text", "보조 글자"), "#5a6063", v.Text},
			{"action", text("Button background", "버튼 배경"), "#cc7400", v.Action},
		} {
			b.WriteString(string(fieldColorHSL(prefix+"-"+pair.Key, prefix+"_"+pair.Key, pair.Label, pair.Val, pair.Fallback)))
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
			"Label":        text("Button text", "버튼 글자"),
			"HideOptional": true,
			"Body":         template.HTML(fmt.Sprintf(`<div class="theme-color-row">%s%s</div>`, btnPicker, btnCtrl)),
		})))
		for _, pair := range []struct {
			Key, Label, Fallback string
			Val                  []uint16
		}{
			{"error", text("Error alert", "오류 알림"), "#bd2f00", v.Error},
			{"approved", text("Success alert (optional)", "성공 알림 (선택)"), approvedDef, v.Approved},
			{"warning", text("Warning alert (optional)", "경고 알림 (선택)"), warningDef, v.Warning},
		} {
			b.WriteString(string(fieldColorHSL(prefix+"-"+pair.Key, prefix+"_"+pair.Key, pair.Label, pair.Val, pair.Fallback)))
		}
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
	usedLangs := make(map[string]bool, len(copyLangs))
	for _, opt := range copyLangs {
		usedLangs[opt.Code] = true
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
	})

	var mainBuf bytes.Buffer
	if statusMsg != "" {
		mainBuf.WriteString(string(execTpl("alert", map[string]any{"Tone": statusTone, "Content": statusMsg})))
	}
	resetForm := fmt.Sprintf(`<form class="theme-reset-form" method="post" action="%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="reset">%s</form>`,
		template.HTMLEscapeString(actionURL),
		template.HTMLEscapeString(csrf),
		execTpl("button", map[string]any{"Type": "submit", "Label": text("Reset theme", "테마 초기화"), "Variant": "outline", "Size": "sm"}),
	)
	editorSections := fmt.Sprintf(`<div class="theme-editor-sections"><section class="theme-editor-section"><div class="theme-editor-head"><h3>%s</h3><span id="theme-autosave-status" class="hint theme-autosave-status" role="status" aria-live="polite"></span>%s</div><form method="post" action="%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="save">%s</form></section><section class="theme-editor-section"><h3>%s</h3>%s</section><section class="theme-editor-section"><h3>%s</h3><form method="post" action="%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="save">%s</form></section></div>`,
		template.HTMLEscapeString(text("Layout", "레이아웃")),
		resetForm,
		template.HTMLEscapeString(actionURL), template.HTMLEscapeString(csrf), copyPanel,
		template.HTMLEscapeString(text("Logos", "로고")),
		logosPanel,
		template.HTMLEscapeString(text("Colors", "색상")),
		template.HTMLEscapeString(actionURL), template.HTMLEscapeString(csrf), colorsPanel,
	)
	nextMode, modeIcon, modeLabel := "dark", "light", text("Switch to dark preview", "다크 미리보기로 전환")
	if previewMode == "dark" {
		nextMode, modeIcon, modeLabel = "light", "dark", text("Switch to light preview", "라이트 미리보기로 전환")
	}
	langOpts := make([]map[string]any, 0, len(copyLangs))
	for _, opt := range copyLangs {
		langOpts = append(langOpts, map[string]any{"Value": opt.Code, "Label": opt.Label})
	}
	langSelect := execTpl("select", map[string]any{
		"ID":        "preview-lang-select",
		"Class":     "theme-preview-lang",
		"AriaLabel": text("Edit & preview language", "편집·미리보기 언어"),
		"Value":     previewLang,
		"Options":   langOpts,
		"Attrs":     map[string]string{"data-preview-mode": previewMode},
	})
	modeToggle := fmt.Sprintf(`<a data-slot="button" data-variant="outline" data-size="icon" class="theme-mode-icon theme-mode-icon--%s" href="?mode=%s&amp;lang=%s" aria-label="%s" title="%s"></a>`,
		modeIcon, nextMode, url.QueryEscape(previewLang),
		template.HTMLEscapeString(modeLabel),
		template.HTMLEscapeString(modeLabel),
	)
	addOpts := make([]map[string]any, 0, len(knownThemeLanguages))
	for _, opt := range knownThemeLanguages {
		if !usedLangs[opt.Code] {
			addOpts = append(addOpts, map[string]any{"Value": opt.Code, "Label": fmt.Sprintf("%s · %s", opt.Label, opt.Code)})
		}
	}
	addLangToolbar := ""
	if len(addOpts) > 0 {
		addLangToolbar = fmt.Sprintf(`<form class="theme-copy-add-inline" method="post" action="%s"><input type="hidden" name="csrf_token" value="%s">%s%s</form>`,
			template.HTMLEscapeString(actionURL),
			template.HTMLEscapeString(csrf),
			execTpl("select", map[string]any{"ID": "copy-add-lang-ctrl", "Name": "lang_code", "AriaLabel": text("Add language", "언어 추가"), "Options": addOpts}),
			execTpl("button", map[string]any{"Type": "submit", "Name": "copy_add", "Value": "1", "Label": text("Add", "추가"), "Variant": "outline", "Size": "sm"}),
		)
	}
	delLangToolbar := ""
	if !i18n.IsSupportedLanguage(previewLang) {
		delLangToolbar = fmt.Sprintf(`<form method="post" action="%s"><input type="hidden" name="csrf_token" value="%s">%s</form>`,
			template.HTMLEscapeString(actionURL),
			template.HTMLEscapeString(csrf),
			execTpl("button", map[string]any{"Type": "submit", "Name": "copy_delete", "Value": previewLang, "Label": text("Remove language", "언어 삭제"), "Variant": "outline", "Size": "sm"}),
		)
	}
	modeLinks := fmt.Sprintf(`<nav class="theme-preview-modes" aria-label="%s">%s%s%s</nav>`,
		template.HTMLEscapeString(text("Preview controls", "미리보기 설정")),
		langSelect,
		delLangToolbar,
		modeToggle,
	)
	copyRow := func(id, name, label, val, placeholder string) string {
		return fmt.Sprintf(`<div class="theme-copy-row"><label class="theme-copy-row-label" for="%s">%s</label>%s</div>`,
			template.HTMLEscapeString(id),
			template.HTMLEscapeString(label),
			execTpl("input", map[string]any{"ID": id, "Name": name, "Value": val, "Placeholder": placeholder}),
		)
	}
	var previewList bytes.Buffer
	previewList.WriteString(`<div class="theme-preview-list">`)
	for i, screen := range themePreviewScreens {
		screenLabel := text(screen.LabelEN, screen.LabelKO)
		screenURL := fmt.Sprintf("%s&screen=%s", previewURL, url.QueryEscape(screen.ID))
		badge := execTpl("badge", map[string]any{"Text": screen.ID, "Variant": "secondary"})
		var fieldsBuf bytes.Buffer
		for _, spec := range screen.Fields {
			currentVal := ""
			if theme.Login != nil {
				if screen.ID == "login" && (spec.Key == "title" || spec.Key == "description" || spec.Key == "button") {
					if theme.Login.Copy != nil {
						c := theme.Login.Copy[previewLang]
						switch spec.Key {
						case "title":
							currentVal = c.Title
						case "description":
							currentVal = c.Description
						case "button":
							currentVal = c.Button
						}
					}
				}
				if theme.Login.Screens != nil && theme.Login.Screens[previewLang] != nil && theme.Login.Screens[previewLang][screen.ID] != nil {
					if v, ok := theme.Login.Screens[previewLang][screen.ID][spec.Key]; ok {
						currentVal = v
					}
				}
			}
			ph := spec.DefaultEN
			if previewLang == "ko" {
				ph = spec.DefaultKO
			}
			fieldName := fmt.Sprintf("screen_copy_%s_%s_%s", previewLang, screen.ID, spec.Key)
			fieldID := fmt.Sprintf("sc-%s-%s-%s", previewLang, screen.ID, spec.Key)
			fieldsBuf.WriteString(copyRow(fieldID, fieldName, text(spec.LabelEN, spec.LabelKO), currentVal, ph))
		}
		copyForm := fmt.Sprintf(`<form class="theme-screen-copy-form" method="post" action="%s" data-screen="%s" hidden><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="save"><input type="hidden" name="copy_lang" value="%s"><input type="hidden" name="copy_screen" value="%s"><div class="theme-copy-fields">%s</div></form>`,
			template.HTMLEscapeString(actionURL),
			template.HTMLEscapeString(screen.ID),
			template.HTMLEscapeString(csrf),
			template.HTMLEscapeString(previewLang),
			template.HTMLEscapeString(screen.ID),
			fieldsBuf.String(),
		)
		editBtn := execTpl("button", map[string]any{
			"Type":    "button",
			"Label":   text("Edit copy", "수정"),
			"Variant": "outline",
			"Size":    "sm",
			"Attrs": map[string]string{
				"data-toggle-copy": screen.ID,
				"aria-expanded":    "false",
			},
		})
		fmt.Fprintf(&previewList, `<section class="theme-preview-item" id="preview-%s"><div class="theme-preview-item-head"><div class="theme-preview-item-title"><h4>%d. %s</h4>%s</div>%s</div><div class="theme-preview-split" data-split="%s"><iframe class="theme-preview-frame" title="%s" src="%s" sandbox="" loading="lazy" data-screen="%s"></iframe>%s</div></section>`,
			template.HTMLEscapeString(screen.ID),
			i+1,
			template.HTMLEscapeString(screenLabel),
			badge,
			editBtn,
			template.HTMLEscapeString(screen.ID),
			template.HTMLEscapeString(screenLabel),
			template.HTMLEscapeString(screenURL),
			template.HTMLEscapeString(screen.ID),
			copyForm,
		)
	}
	previewList.WriteString(`</div>`)
	previewCard := execTpl("card", map[string]any{
		"Body": template.HTML(fmt.Sprintf(`<div class="theme-preview-head"><h3>%s</h3>%s</div>%s%s`,
			template.HTMLEscapeString(text("Preview & copy", "미리보기 · 문구")),
			modeLinks,
			addLangToolbar,
			previewList.String(),
		)),
	})
	fmt.Fprintf(&mainBuf, `<div class="theme-workspace"><section class="theme-editor">%s</section><section class="theme-preview">%s</section></div>`, editorSections, previewCard)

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
	var theme branding.Theme
	var err error
	if clientID == "" {
		theme, err = u.themes.GetGlobal(r.Context())
	} else {
		theme, err = u.themes.GetFallback(r.Context(), clientID)
	}
	if err != nil {
		http.Error(w, "Preview unavailable", http.StatusServiceUnavailable)
		return
	}
	if !themeHasLanguage(theme, lang) {
		lang = "en"
	}
	brand, err := u.themes.BrandWithTheme(r.Context(), u.logos, clientID, theme)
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
	screen := r.URL.Query().Get("screen")
	if screen == "" {
		screen = "login"
	}
	isKo := lang == "ko"
	tx := func(en, ko string) string {
		if isKo {
			return ko
		}
		return en
	}
	sc := func(screenID, field, defEN, defKO string) string {
		spec := themeCopyFieldSpec{Key: field, DefaultEN: defEN, DefaultKO: defKO}
		return resolveScreenText(theme, lang, screenID, spec)
	}
	var eyebrow, title, desc, bodyHTML string
	switch screen {
	case "passkey":
		eyebrow = ""
		title = sc("passkey", "title", "Sign in", "로그인")
		desc = sc("passkey", "description", "Complete the security key verification to continue.", "계속하려면 등록된 보안 키로 본인을 확인하세요.")
		bodyHTML = string(execAdminTpl("button", map[string]any{"Type": "button", "Label": sc("passkey", "button", "Continue with security key", "보안 키로 계속"), "Variant": "primary", "Disabled": true})) +
			`<nav class="auth-links" aria-label="Account help"><a href="#">` + template.HTMLEscapeString(tx("Use another account", "다른 계정으로 로그인")) + `</a></nav>`

	case "otp":
		eyebrow = ""
		title = sc("otp", "title", "Enter verification code", "인증 코드 입력")
		desc = sc("otp", "description", "Enter the 6-digit code from your authenticator app or email.", "인증 앱 또는 이메일로 받은 6자리 코드를 입력하세요.")
		codeField := execAdminTpl("field", map[string]any{
			"ID": "preview-otp", "For": "preview-otp-input", "Label": sc("otp", "code_label", "Verification code", "인증 코드"), "HideOptional": true,
			"Body": execAdminTpl("input", map[string]any{"ID": "preview-otp-input", "Type": "text", "Value": "123456", "Disabled": true}),
		})
		bodyHTML = `<form aria-disabled="true">` + string(codeField) +
			string(execAdminTpl("button", map[string]any{"Type": "button", "Label": sc("otp", "button", "Verify", "확인"), "Variant": "primary", "Disabled": true})) +
			string(execAdminTpl("button", map[string]any{"Type": "button", "Label": sc("otp", "secondary_button", "Resend code", "코드 다시 보내기"), "Variant": "secondary", "Disabled": true})) +
			`</form>`

	case "register":
		eyebrow = ""
		title = sc("register", "title", "Create your account", "계정 만들기")
		desc = sc("register", "description", "Start with your email. We’ll send a link to set your password.", "이메일을 확인한 뒤 비밀번호를 설정합니다.")
		emailField := execAdminTpl("field", map[string]any{
			"ID": "preview-reg-email", "For": "preview-reg-email-input", "Label": sc("register", "email_label", "Email address", "이메일"), "HideOptional": true,
			"Body": execAdminTpl("input", map[string]any{"ID": "preview-reg-email-input", "Type": "email", "Value": "alex@example.test", "Disabled": true}),
		})
		bodyHTML = `<form aria-disabled="true">` + string(emailField) +
			string(execAdminTpl("button", map[string]any{"Type": "button", "Label": sc("register", "button", "Send email link", "이메일로 링크 받기"), "Variant": "primary", "Disabled": true})) +
			`</form><nav class="auth-links" aria-label="Account navigation"><a href="#">` + template.HTMLEscapeString(tx("Account sign-in", "계정 로그인")) + `</a><a href="#">` + template.HTMLEscapeString(tx("Home", "홈으로")) + `</a></nav>`

	case "password_reset":
		eyebrow = ""
		title = sc("password_reset", "title", "A fresh start.", "비밀번호 재설정")
		desc = sc("password_reset", "description", "Restore access to your account with an email link.", "계정의 비밀번호를 안전하게 다시 설정하세요.")
		bodyHTML = string(execAdminTpl("button", map[string]any{"Type": "button", "Label": sc("password_reset", "button", "Verify link and continue", "링크 확인하고 계속"), "Variant": "primary", "Disabled": true})) +
			`<nav class="auth-links" aria-label="Account navigation"><a href="#">` + template.HTMLEscapeString(tx("Account sign-in", "계정 로그인")) + `</a><a href="#">` + template.HTMLEscapeString(tx("Home", "홈으로")) + `</a></nav>`

	case "consent":
		appName := strings.TrimSpace(brand.Name)
		if appName == "" {
			appName = "GoAuthy"
		}
		eyebrow = sc("consent", "eyebrow", "SERVICE CONNECTION", "서비스 연결")
		title = sc("consent", "title", "Review Access", "접근 권한 검토")
		desc = fmt.Sprintf("%s %s", appName, sc("consent", "description", "is requesting access to the following.", "앱이 다음 정보에 접근하려고 합니다."))
		scopeBadges := string(execAdminTpl("badge", map[string]any{"Text": "openid", "Variant": "secondary"})) +
			string(execAdminTpl("badge", map[string]any{"Text": "profile", "Variant": "secondary"})) +
			string(execAdminTpl("badge", map[string]any{"Text": "email", "Variant": "secondary"}))
		bodyHTML = `<section class="consent-scopes-section"><h2>` + template.HTMLEscapeString(sc("consent", "scopes_heading", "Requested scopes", "요청 범위")) + `</h2><div class="consent-scopes">` + scopeBadges + `</div></section>` +
			`<div class="ui-stack">` +
			string(execAdminTpl("button", map[string]any{"Type": "button", "Label": sc("consent", "button", "Allow access", "접근 허용"), "Variant": "primary", "Disabled": true})) +
			string(execAdminTpl("button", map[string]any{"Type": "button", "Label": sc("consent", "secondary_button", "Deny", "거부"), "Variant": "secondary", "Disabled": true})) +
			`</div><p><a href="#">` + template.HTMLEscapeString(tx("Exit to account", "계정으로 나가기")) + `</a></p>`

	case "device":
		eyebrow = sc("device", "eyebrow", "Device access", "기기 접근")
		title = sc("device", "title", "Device verification", "기기 확인")
		desc = sc("device", "description", "Enter the code displayed on your TV, CLI, or other device.", "TV, CLI 또는 다른 기기에 표시된 코드를 입력하세요.")
		codeField := execAdminTpl("field", map[string]any{
			"ID": "preview-device-code", "For": "preview-device-code-input", "Label": sc("device", "code_label", "User code", "기기 코드"), "HideOptional": true,
			"Body": execAdminTpl("input", map[string]any{"ID": "preview-device-code-input", "Type": "text", "Value": "WDJB-MJHT", "Disabled": true}),
		})
		bodyHTML = `<form aria-disabled="true">` + string(codeField) +
			string(execAdminTpl("button", map[string]any{"Type": "button", "Label": sc("device", "button", "Continue", "계속"), "Variant": "primary", "Disabled": true})) +
			`</form>`

	case "profile":
		eyebrow = sc("profile", "eyebrow", "YOUR ACCOUNT", "내 계정")
		title = sc("profile", "title", "Update Profile", "프로필 업데이트")
		desc = ""
		nameField := execAdminTpl("field", map[string]any{
			"ID": "preview-profile-name", "For": "preview-profile-name-input", "Label": sc("profile", "name_label", "Display name", "표시 이름"), "HideOptional": true,
			"Body": execAdminTpl("input", map[string]any{"ID": "preview-profile-name-input", "Type": "text", "Value": "Alex Kim", "Disabled": true}),
		})
		bodyHTML = `<form aria-disabled="true">` + string(nameField) +
			string(execAdminTpl("button", map[string]any{"Type": "button", "Label": sc("profile", "button", "Save", "저장"), "Variant": "primary", "Disabled": true})) +
			`</form><p><a href="#">` + template.HTMLEscapeString(tx("Exit to account", "계정으로 나가기")) + `</a></p>`

	default:
		screen = "login"
		eyebrow = ""
		title = sc("login", "title", "Sign in", "로그인")
		desc = sc("login", "description", "Enter your account details to continue.", "계정 정보를 입력해 계속하세요.")
		btn := sc("login", "button", "Sign in", "로그인")
		emailField := execAdminTpl("field", map[string]any{
			"ID": "preview-email", "For": "preview-email-input", "Label": sc("login", "email_label", "Email or username", "이메일 또는 사용자 이름"), "HideOptional": true,
			"Body": execAdminTpl("input", map[string]any{"ID": "preview-email-input", "Type": "email", "Value": "alex@example.test", "Disabled": true}),
		})
		passwordField := execAdminTpl("field", map[string]any{
			"ID": "preview-password", "For": "preview-password-input", "Label": sc("login", "password_label", "Password", "비밀번호"), "HideOptional": true,
			"Body": execAdminTpl("input", map[string]any{"ID": "preview-password-input", "Type": "password", "Value": "sample-password", "Disabled": true}),
		})
		submitBtn := execAdminTpl("button", map[string]any{"Type": "button", "Label": btn, "Variant": "primary"})
		passkeyBtn := execAdminTpl("button", map[string]any{"Type": "button", "Label": sc("login", "passkey_button", "Sign in with a passkey", "패스키로 로그인"), "Variant": "secondary"})
		alertsHTML := execAdminTpl("alert", map[string]any{"Tone": "error", "Content": tx("Example error message", "오류 메시지 예시")}) +
			execAdminTpl("alert", map[string]any{"Tone": "success", "Content": tx("Example approved message", "승인/성공 메시지 예시")}) +
			execAdminTpl("alert", map[string]any{"Tone": "warning", "Content": tx("Example warning message", "경고 메시지 예시")})
		bodyHTML = `<form aria-disabled="true">` + string(emailField) + string(passwordField) + string(submitBtn) + string(passkeyBtn) + `<div class="ui-stack">` + string(alertsHTML) + `</div></form><nav class="auth-links" aria-label="Account help"><a href="#">` + template.HTMLEscapeString(tx("Enter a device code", "기기 코드 입력")) + `</a><a href="#">` + template.HTMLEscapeString(tx("Forgot password?", "비밀번호를 잊으셨나요?")) + `</a><a href="#">` + template.HTMLEscapeString(tx("Create an account", "계정 만들기")) + `</a></nav>`
	}
	eyebrowHTML := ""
	if eyebrow != "" {
		eyebrowHTML = `<p class="auth-eyebrow">` + template.HTMLEscapeString(eyebrow) + `</p>`
	}
	descHTML := ""
	if desc != "" {
		descHTML = `<p class="auth-intro">` + template.HTMLEscapeString(desc) + `</p>`
	}
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="%s" data-theme="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">%s<link rel="stylesheet" href="%s/auth/v1/theme/global.css">%s</head><body class="auth-page theme-%s"><header class="auth-topbar"><a class="auth-brand">%s</a></header><main class="auth-panel">%s<h1>%s</h1>%s%s</main></body></html>`,
		lang, mode, head.String(), template.HTMLEscapeString(u.basePath), themeLink, mode, lockup.String(),
		eyebrowHTML, template.HTMLEscapeString(title), descHTML, bodyHTML,
	)
}
