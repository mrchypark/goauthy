package branding

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mrchypark/goauthy/internal/apikey"
)

func TestFaviconHandlerFallbackOrder(t *testing.T) {
	ctx, db := clientFaviconDB(t)
	store, err := NewClientLogoStore(db)
	if err != nil {
		t.Fatal(err)
	}
	keys, principal := logoUpdateKey(t, ctx, db, "global-favicon-key")
	h := FaviconHandler(store)

	// 1. Empty DB -> bundled gateway.svg
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/svg+xml" {
		t.Fatalf("default favicon status=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}

	// 2. Global light logo uploaded -> /favicon.ico falls back to global light logo
	logo := LogoAsset{Resolution: "small", ContentType: "image/webp", Data: []byte("global-light-logo")}
	if err := store.ReplaceGlobalAuthorized(ctx, []LogoAsset{logo}, keys, principal); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/webp" || !bytes.Equal(rec.Body.Bytes(), logo.Data) {
		t.Fatalf("logo fallback status=%d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.Bytes())
	}

	// 3. Global favicon uploaded -> /favicon.ico prefers global favicon
	fav := LogoAsset{Resolution: "favicon", ContentType: "image/webp", Data: []byte("global-favicon")}
	if err := store.ReplaceGlobalFaviconAuthorized(ctx, fav, keys, principal); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/webp" || !bytes.Equal(rec.Body.Bytes(), fav.Data) {
		t.Fatalf("global favicon status=%d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.Bytes())
	}

	// 4. HEAD returns headers without body
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/favicon.ico", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "image/webp" {
		t.Fatalf("HEAD global favicon status=%d len=%d ct=%q", rec.Code, rec.Body.Len(), rec.Header().Get("Content-Type"))
	}

	// 5. Delete global favicon -> falls back to global light logo again
	if err := store.DeleteGlobalFaviconAuthorized(ctx, keys, principal); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), logo.Data) {
		t.Fatalf("post-delete fallback status=%d body=%q", rec.Code, rec.Body.Bytes())
	}

	// 6. Unauthorized key rejected
	if err := keys.Delete(ctx, nil, principal.Name); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceGlobalFaviconAuthorized(ctx, fav, keys, principal); !errors.Is(err, apikey.ErrForbidden) {
		t.Fatalf("expected forbidden for revoked key, got %v", err)
	}
}

func TestGlobalFaviconHTTP(t *testing.T) {
	ctx, db := clientFaviconDB(t)
	store, err := NewClientLogoStore(db)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := logoUpdateKey(t, ctx, db, "global-favicon-http-key")
	h, err := NewClientLogoHandler(store, keys, func(http.ResponseWriter, *http.Request, bool) bool { return true })
	if err != nil {
		t.Fatal(err)
	}

	// Empty GET -> 404
	rec := httptest.NewRecorder()
	h.GlobalFavicon(rec, httptest.NewRequest(http.MethodGet, "/auth/v1/branding/favicon", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("empty GET status=%d", rec.Code)
	}

	// PUT PNG -> 200 + Clear-Site-Data
	putReq := logoHTTPMultipartRequest(t, http.MethodPut, "/auth/v1/branding/favicon", "image/png", encodePNG(t, logoFixture(40, 40)))
	rec = httptest.NewRecorder()
	h.GlobalFavicon(rec, putReq)
	if rec.Code != http.StatusOK || rec.Header().Get("Clear-Site-Data") != `"cache"` {
		t.Fatalf("PUT status=%d clear=%q", rec.Code, rec.Header().Get("Clear-Site-Data"))
	}

	// GET -> 200 + nosniff + CSP
	rec = httptest.NewRecorder()
	h.GlobalFavicon(rec, httptest.NewRequest(http.MethodGet, "/auth/v1/branding/favicon?updated=1", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Content-Security-Policy") != clientLogoCSP || rec.Body.Len() == 0 {
		t.Fatalf("GET status=%d nosniff=%q csp=%q len=%d", rec.Code, rec.Header().Get("X-Content-Type-Options"), rec.Header().Get("Content-Security-Policy"), rec.Body.Len())
	}

	// HEAD -> 200 + nosniff + empty body
	rec = httptest.NewRecorder()
	h.GlobalFavicon(rec, httptest.NewRequest(http.MethodHead, "/auth/v1/branding/favicon", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Body.Len() != 0 {
		t.Fatalf("HEAD status=%d nosniff=%q len=%d", rec.Code, rec.Header().Get("X-Content-Type-Options"), rec.Body.Len())
	}

	// DELETE -> 200 + Clear-Site-Data, idempotent
	delReq := httptest.NewRequest(http.MethodDelete, "/auth/v1/branding/favicon", nil)
	rec = httptest.NewRecorder()
	h.GlobalFavicon(rec, delReq)
	if rec.Code != http.StatusOK || rec.Header().Get("Clear-Site-Data") != `"cache"` {
		t.Fatalf("DELETE status=%d clear=%q", rec.Code, rec.Header().Get("Clear-Site-Data"))
	}
	rec = httptest.NewRecorder()
	h.GlobalFavicon(rec, httptest.NewRequest(http.MethodGet, "/auth/v1/branding/favicon", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("post-DELETE GET status=%d", rec.Code)
	}
}
