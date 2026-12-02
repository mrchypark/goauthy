package branding

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
)

// Source: Rauthy v0.36.2 frontend/src/css/global.css,
// https://github.com/sebadob/rauthy/blob/v0.36.2/frontend/src/css/global.css.
// Licensed under Apache-2.0; see licenses/RAUTHY-APACHE-2.0.txt.
//
//go:embed global.css
var globalCSS []byte

var globalCSSETag = func() string {
	sum := sha256.Sum256(globalCSS)
	return `"` + base64.RawURLEncoding.EncodeToString(sum[:]) + `"`
}()

const globalCSSCacheControl = "public, no-cache"

// GlobalCSSHandler serves the embedded global stylesheet at its mounted route.
func GlobalCSSHandler() http.Handler {
	body := globalCSS
	etag := globalCSSETag
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("Cache-Control", globalCSSCacheControl)
		w.Header().Set("ETag", etag)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if inm := r.Header.Get("If-None-Match"); inm == etag || inm == "*" || strings.Contains(inm, etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(body)
	})
}
