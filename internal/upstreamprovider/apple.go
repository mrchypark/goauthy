package upstreamprovider

import (
	"mime"
	"net/http"
	"net/url"
)

// Apple's consent response uses form_post. Restore the first-party GET
// navigation before reading SameSite=Lax session cookies. This bridge does not
// exchange codes or establish identity; the normal state/session/nonce checks
// run on the redirected callback, using the registered callback URI only.
func (h *Handler) bridgeAppleCallback(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	id := r.PathValue("providerID")
	if id == "" {
		id = extractProviderID(r.URL.Path)
	}
	cfg, found := h.configs[id]
	callback := h.linkCallbacks[id]
	if !found || cfg.NormalizedKind() != ProviderKindOIDC || cfg.Issuer != "https://appleid.apple.com" || callback == "" {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return true
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	reject := func() { http.Error(w, "Invalid upstream authentication", http.StatusBadRequest) }
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || len(r.Header.Values("Content-Type")) != 1 || media != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		reject()
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil || len(r.PostForm["state"]) != 1 || len(r.PostForm["code"]) != 1 || len(r.PostForm["error"]) != 0 {
		reject()
		return true
	}
	state, code := r.PostForm.Get("state"), r.PostForm.Get("code")
	if state == "" || code == "" || len(state)+len(code) > maxQueryLen {
		reject()
		return true
	}
	target, err := url.Parse(callback)
	if err != nil || validateCallbackURI(callback) != nil || target.RawQuery != "" || target.ForceQuery {
		reject()
		return true
	}
	query := target.Query()
	query.Set("state", state)
	query.Set("code", code)
	target.RawQuery = query.Encode()
	http.Redirect(w, r, target.String(), http.StatusSeeOther)
	return true
}
