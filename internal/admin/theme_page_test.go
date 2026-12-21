package admin

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func testPNGBytes(t *testing.T, c color.RGBA) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 96, 96))
	for y := range 96 {
		for x := range 96 {
			img.Set(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestServerRenderedElysduiThemeEditorAndDualLogo(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "node-1", DataDir: filepath.Join(t.TempDir(), "db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	themes, err := branding.NewThemeStore(db)
	if err != nil {
		t.Fatal(err)
	}
	logos, err := branding.NewClientLogoStore(db)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	ui, err := NewUI(func(w http.ResponseWriter, r *http.Request, requireCSRF bool) bool {
		if requireCSRF && r.FormValue("csrf_token") != "ok-csrf" {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return false
		}
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	ui.SetThemeEditor(themes, logos, keys, func(*http.Request) string { return "ok-csrf" })

	// 1. GET renders real elysdui v0.23.1 layout/components without app.js/themes.js.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/v1/admin/branding", nil)
	req.Header.Set("Accept", "text/html")
	ui.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("GET branding status=%d body=%s", rec.Code, body)
	}
	for _, want := range []string{
		`data-ui-component="app-shell"`,
		`class="ely-app-sidebar"`,
		`data-ui-component="app-toolbar"`,
		`class="ui-breadcrumb"`,
		`data-ui-component="file-dropzone"`,
		`data-toggle-copy="login"`,
		`class="theme-editor-sections"`,
		`data-ui-component="color-picker"`,
		`data-slot="select"`,
		`name="font_family"`,
		`name="logo_alignment"`,
		`class="ui-card"`,
		`data-slot="field"`,
		`name="csrf_token" value="ok-csrf"`,
		`/auth/v1/admin/theme-preview`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("theme editor HTML missing %q", want)
		}
	}
	for _, forbidden := range []string{`app.js`, `themes.js`, `unsafe-inline`, `unsafe-eval`} {
		if strings.Contains(body, forbidden) || strings.Contains(rec.Header().Get("Content-Security-Policy"), forbidden) {
			t.Fatalf("theme editor response unexpectedly contained %q", forbidden)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self'") {
		t.Fatalf("expected form-action 'self' in CSP, got %q", csp)
	}

	// 2. POST save theme persists brand_name via PRG redirect.
	form := url.Values{
		"csrf_token":  {"ok-csrf"},
		"action":      {"save"},
		"brand_name":  {"Acme ID"},
		"font_family": {"geist"},
		"border_radius": {"8px"},
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/auth/v1/admin/branding", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ui.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "status=saved") {
		t.Fatalf("POST save status=%d loc=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	saved, err := themes.GetGlobal(ctx)
	if err != nil || saved.BrandName != "Acme ID" {
		t.Fatalf("saved theme=%+v err=%v", saved, err)
	}

	// 2b. Multi-language login copy: add ja, save ja title, verify preview, then remove ja.
	addForm := url.Values{"csrf_token": {"ok-csrf"}, "action": {"save"}, "copy_add": {"1"}, "lang_code": {"ja"}}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/auth/v1/admin/branding", strings.NewReader(addForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ui.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST copy_add status=%d body=%s", rec.Code, rec.Body.String())
	}
	saveJA := url.Values{"csrf_token": {"ok-csrf"}, "action": {"save"}, "copy_ja_title": {"ようこそ"}}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/auth/v1/admin/branding", strings.NewReader(saveJA.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ui.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST save ja status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/auth/v1/admin/theme-preview?screen=login&lang=ja", nil)
	ui.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ようこそ") {
		t.Fatalf("preview ja status=%d body=%s", rec.Code, rec.Body.String())
	}
	delJA := url.Values{"csrf_token": {"ok-csrf"}, "action": {"save"}, "copy_delete": {"ja"}}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/auth/v1/admin/branding", strings.NewReader(delJA.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ui.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST copy_delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	afterDel, err := themes.GetGlobal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if afterDel.Login != nil {
		if _, exists := afterDel.Login.Copy["ja"]; exists {
			t.Fatalf("expected ja copy to be deleted, got %+v", afterDel.Login.Copy)
		}
	}

	// 2c. Per-screen copy override (consent) saves and renders in consent preview.
	saveConsent := url.Values{
		"csrf_token":                          {"ok-csrf"},
		"action":                              {"save"},
		"copy_lang":                           {"ko"},
		"copy_screen":                         {"consent"},
		"screen_copy_ko_consent_title":        {"권한 승인 확인"},
		"screen_copy_ko_consent_scopes_heading": {"허용할 권한"},
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/auth/v1/admin/branding", strings.NewReader(saveConsent.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ui.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST save consent copy status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/auth/v1/admin/theme-preview?screen=consent&lang=ko", nil)
	ui.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "권한 승인 확인") || !strings.Contains(rec.Body.String(), "허용할 권한") {
		t.Fatalf("consent preview missing custom copy: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. POST light & dark logo upload via multipart form.
	for _, variant := range []string{"light", "dark"} {
		var mp bytes.Buffer
		mw := multipart.NewWriter(&mp)
		_ = mw.WriteField("csrf_token", "ok-csrf")
		_ = mw.WriteField("action", "logo-upload")
		_ = mw.WriteField("variant", variant)
		h := make(textproto.MIMEHeader)
		h.Set("Content-Disposition", `form-data; name="file"; filename="logo.png"`)
		h.Set("Content-Type", "image/png")
		pw, err := mw.CreatePart(h)
		if err != nil {
			t.Fatal(err)
		}
		c := color.RGBA{R: 20, G: 40, B: 60, A: 255}
		if variant == "dark" {
			c = color.RGBA{R: 240, G: 240, B: 240, A: 255}
		}
		_, _ = pw.Write(testPNGBytes(t, c))
		_ = mw.Close()
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/auth/v1/admin/branding", &mp)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		ui.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "status=logo-saved") {
			t.Fatalf("POST logo-upload (%s) status=%d loc=%q body=%s", variant, rec.Code, rec.Header().Get("Location"), rec.Body.String())
		}
	}

	// 4. GET branding renders both Save logo and Remove light/dark logo buttons side by side.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/auth/v1/admin/branding", nil)
	req.Header.Set("Accept", "text/html")
	ui.ServeHTTP(rec, req)
	afterUpload := rec.Body.String()
	for _, want := range []string{`theme-logo-actions`, `value="logo-upload"`, `value="logo-delete"`, `Save logo`, `Remove light logo`, `Remove dark logo`} {
		if !strings.Contains(afterUpload, want) {
			t.Fatalf("branding page after logo upload missing %q", want)
		}
	}

	// 5. GET preview iframe includes both light & dark goauthy-brand logos and all auth screens render.
	for _, screen := range themePreviewScreens {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/auth/v1/admin/theme-preview?screen="+screen.ID+"&mode=dark&lang=ko", nil)
		ui.ServeHTTP(rec, req)
		preview := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(preview, "client-login-logo--light") || !strings.Contains(preview, "client-login-logo--dark") || !strings.Contains(preview, "variant=dark") {
			t.Fatalf("preview screen=%s status=%d body=%s", screen.ID, rec.Code, preview)
		}
		if !strings.Contains(afterUpload, `data-screen="`+screen.ID+`"`) || !strings.Contains(afterUpload, `>`+screen.ID+`</span>`) {
			t.Fatalf("branding page missing preview screen %q", screen.ID)
		}
		if screen.ID == "consent" && (!strings.Contains(preview, "Acme ID") || !strings.Contains(preview, ">openid</span>")) {
			t.Fatalf("consent preview missing brand name or scope badges: %s", preview)
		}
	}

	// 5. Phase 2: /auth/v1/admin/dashboard uses elysdui app-shell, grid, stat-card, card without app.js.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/auth/v1/admin/dashboard", nil)
	req.Header.Set("Accept", "text/html")
	ui.ServeHTTP(rec, req)
	dash := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("GET dashboard status=%d body=%s", rec.Code, dash)
	}
	for _, want := range []string{`data-ui-component="app-shell"`, `ui-stat-card`, `ui-grid`, `ui-card`} {
		if !strings.Contains(dash, want) {
			t.Fatalf("dashboard HTML missing %q", want)
		}
	}
	if strings.Contains(dash, `app.js`) {
		t.Fatalf("dashboard unexpectedly loaded app.js")
	}

	// 6. Phase 2: /auth/v1/admin/templates uses elysdui empty-state when no provider is configured.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/auth/v1/admin/templates", nil)
	req.Header.Set("Accept", "text/html")
	ui.ServeHTTP(rec, req)
	tpls := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(tpls, `ui-empty`) || strings.Contains(tpls, `app.js`) {
		t.Fatalf("templates empty-state status=%d body=%s", rec.Code, tpls)
	}
}
