package branding

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/apikey"
)

func TestDarkLogoVariantLifecycleAndFallbackIsolation(t *testing.T) {
	t.Parallel()
	ctx, db := clientFaviconDB(t)
	logos, err := NewClientLogoStore(db)
	if err != nil {
		t.Fatal(err)
	}
	themes, err := NewThemeStore(db)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	seedLogoClient(t, ctx, db, "client-custom-light", false)
	seedLogoClient(t, ctx, db, "client-both", false)
	seedLogoClient(t, ctx, db, "client-inherit", false)

	if err := logos.ReplaceGlobalAuthorized(ctx, []LogoAsset{{Resolution: "small", ContentType: "image/webp", Data: []byte("global-light")}}, keys, nil); err != nil {
		t.Fatal(err)
	}
	if err := logos.ReplaceGlobalDarkAuthorized(ctx, []LogoAsset{{Resolution: "small", ContentType: "image/webp", Data: []byte("global-dark")}}, keys, nil); err != nil {
		t.Fatal(err)
	}
	if err := logos.ReplaceAuthorized(ctx, "client-custom-light", []LogoAsset{{Resolution: "small", ContentType: "image/webp", Data: []byte("c1-light")}}, keys, nil); err != nil {
		t.Fatal(err)
	}
	if err := logos.ReplaceAuthorized(ctx, "client-both", []LogoAsset{{Resolution: "small", ContentType: "image/webp", Data: []byte("c2-light")}}, keys, nil); err != nil {
		t.Fatal(err)
	}
	if err := logos.ReplaceDarkAuthorized(ctx, "client-both", []LogoAsset{{Resolution: "small", ContentType: "image/webp", Data: []byte("c2-dark")}}, keys, nil); err != nil {
		t.Fatal(err)
	}

	globalBrand, err := themes.Brand(ctx, logos, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(globalBrand.LogoURL, "/auth/v1/branding/logo?updated=") || !strings.HasPrefix(globalBrand.LogoDarkURL, "/auth/v1/branding/logo?variant=dark&updated=") {
		t.Fatalf("unexpected global brand URLs: %+v", globalBrand)
	}

	inheritBrand, err := themes.Brand(ctx, logos, "client-inherit")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(inheritBrand.LogoURL, "/auth/v1/clients/client-inherit/logo?updated=") || !strings.HasPrefix(inheritBrand.LogoDarkURL, "/auth/v1/clients/client-inherit/logo?variant=dark&updated=") {
		t.Fatalf("unexpected inherit brand URLs: %+v", inheritBrand)
	}

	cimdBrand, err := themes.Brand(ctx, logos, "https://antigravity.google/oauth/client-metadata.json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cimdBrand.LogoURL, "/auth/v1/branding/logo?updated=") ||
		!strings.HasPrefix(cimdBrand.LogoDarkURL, "/auth/v1/branding/logo?variant=dark&updated=") ||
		!strings.HasPrefix(cimdBrand.ThemeURL, "/auth/v1/branding/theme/") {
		t.Fatalf("unexpected CIMD global fallback brand URLs: %+v", cimdBrand)
	}

	// Client with custom light logo must NOT inherit global dark logo.
	customLightBrand, err := themes.Brand(ctx, logos, "client-custom-light")
	if err != nil {
		t.Fatal(err)
	}
	if customLightBrand.LogoURL == "" || customLightBrand.LogoDarkURL != "" {
		t.Fatalf("custom light client must not mix global dark logo: %+v", customLightBrand)
	}

	bothBrand, err := themes.Brand(ctx, logos, "client-both")
	if err != nil {
		t.Fatal(err)
	}
	if bothBrand.LogoURL == "" || bothBrand.LogoDarkURL == "" {
		t.Fatalf("client with both logos missing URL: %+v", bothBrand)
	}

	handler, err := NewClientLogoHandler(logos, keys, func(http.ResponseWriter, *http.Request, bool) bool { return true })
	if err != nil {
		t.Fatal(err)
	}

	// GET global dark
	rec := httptest.NewRecorder()
	handler.GlobalLogo(rec, clientLogoRequest(http.MethodGet, "/auth/v1/branding/logo?variant=dark", nil, ""))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), []byte("global-dark")) {
		t.Fatalf("global dark status=%d body=%q", rec.Code, rec.Body.String())
	}

	// GET client dark
	rec = httptest.NewRecorder()
	handler.Logo(rec, clientLogoRequest(http.MethodGet, "/auth/v1/clients/client-both/logo?variant=dark", nil, "client-both"))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), []byte("c2-dark")) {
		t.Fatalf("client dark status=%d body=%q", rec.Code, rec.Body.String())
	}

	// Invalid variant returns 400
	rec = httptest.NewRecorder()
	handler.GlobalLogo(rec, clientLogoRequest(http.MethodGet, "/auth/v1/branding/logo?variant=sepia", nil, ""))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid variant status=%d want 400", rec.Code)
	}

	// DELETE global dark preserves global light
	rec = httptest.NewRecorder()
	handler.GlobalLogo(rec, clientLogoRequest(http.MethodDelete, "/auth/v1/branding/logo?variant=dark", nil, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete global dark status=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.GlobalLogo(rec, clientLogoRequest(http.MethodGet, "/auth/v1/branding/logo?variant=dark", nil, ""))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("deleted global dark status=%d want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.GlobalLogo(rec, clientLogoRequest(http.MethodGet, "/auth/v1/branding/logo", nil, ""))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), []byte("global-light")) {
		t.Fatalf("global light affected by dark delete: status=%d body=%q", rec.Code, rec.Body.String())
	}
}
