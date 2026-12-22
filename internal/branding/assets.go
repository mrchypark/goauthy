package branding

import (
	"bytes"
	"embed"
	"errors"
	"net/http"
	"strconv"
	"time"
)

//go:embed assets/*
var brandAssets embed.FS

// BrandAssetHandler serves only files bundled with the application.
func BrandAssetHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveBrandAsset(w, r, r.PathValue("name"))
	})
}

func DefaultFaviconHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveBrandAsset(w, r, "gateway.svg")
	})
}

// FaviconHandler serves the global DB favicon, falling back to the global light
// logo and then the bundled gateway.svg when no explicit file is configured.
func FaviconHandler(logos *ClientLogoStore) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if logos != nil {
			asset, err := logos.GetGlobalFavicon(r.Context())
			if errors.Is(err, ErrLogoNotFound) {
				asset, err = logos.GetGlobal(r.Context())
			}
			if err == nil && len(asset.Data) > 0 {
				w.Header().Set("Content-Type", asset.ContentType)
				w.Header().Set("Content-Length", strconv.Itoa(len(asset.Data)))
				w.Header().Set("Content-Security-Policy", clientLogoCSP)
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.Header().Set("Cache-Control", "public, max-age=300, must-revalidate")
				if r.Method == http.MethodGet {
					_, _ = w.Write(asset.Data)
				}
				return
			}
		}
		serveBrandAsset(w, r, "gateway.svg")
	})
}

func serveBrandAsset(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	contentTypes := map[string]string{"brand.css": "text/css", "locale.js": "text/javascript; charset=utf-8", "manrope.ttf": "font/ttf", "pretendard.woff2": "font/woff2", "gateway.svg": "image/svg+xml"}
	contentType, ok := contentTypes[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	body, err := brandAssets.ReadFile("assets/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if contentType == "font/ttf" || contentType == "font/woff2" {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	}
	w.Header().Set("Cache-Control", globalCSSCacheControl)
	if name == "brand.css" || name == "locale.js" {
		w.Header().Set("Cache-Control", "no-cache")
	}
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(body))
}
