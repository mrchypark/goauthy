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
