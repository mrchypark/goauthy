package branding

import (
	"errors"
	"net/http"
	"strconv"
)

// Favicon handles the public client favicon and its Clients.Update-protected
// mutations at /auth/v1/clients/{id}/favicon.
func (h *ClientLogoHandler) Favicon(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil {
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}

	id := r.PathValue("id")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h.getFavicon(w, r, id, false)
	case http.MethodPut:
		h.putFavicon(w, r, id, false)
	case http.MethodDelete:
		h.deleteFavicon(w, r, id, false)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// GlobalFavicon handles GET, HEAD, PUT, and DELETE at /auth/v1/branding/favicon.
func (h *ClientLogoHandler) GlobalFavicon(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil {
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h.getFavicon(w, r, GlobalBrandID, true)
	case http.MethodPut:
		h.putFavicon(w, r, GlobalBrandID, true)
	case http.MethodDelete:
		h.deleteFavicon(w, r, GlobalBrandID, true)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *ClientLogoHandler) getFavicon(w http.ResponseWriter, r *http.Request, id string, global bool) {
	_, cached, err := clientLogoUpdated(r)
	if err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	var favicon StoredLogo
	if global {
		favicon, err = h.store.GetGlobalFavicon(r.Context())
	} else {
		// Favicon lookup is deliberately exact. Unlike /logo, it has no client or
		// global fallback.
		favicon, err = h.store.Find(r.Context(), id, "favicon")
	}
	if errors.Is(err, ErrLogoNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	writeClientImage(w, r, favicon, cached)
}

func (h *ClientLogoHandler) putFavicon(w http.ResponseWriter, r *http.Request, id string, global bool) {
	principal, ok := h.authorize(w, r)
	if !ok {
		return
	}
	if r.ContentLength < 0 || r.ContentLength > clientLogoUploadLimit {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	assets, err := decodeClientLogoMultipart(w, r, true)
	if err != nil || len(assets) != 1 {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	if global {
		err = h.store.ReplaceGlobalFaviconAuthorized(r.Context(), assets[0], h.apiKeys, principal)
	} else {
		err = h.store.ReplaceFaviconAuthorized(r.Context(), id, assets[0], h.apiKeys, principal)
	}
	if err != nil {
		h.logoMutationError(w, err)
		return
	}

	w.Header().Set("Clear-Site-Data", `"cache"`)
	w.WriteHeader(http.StatusOK)
}

func (h *ClientLogoHandler) deleteFavicon(w http.ResponseWriter, r *http.Request, id string, global bool) {
	principal, ok := h.authorize(w, r)
	if !ok {
		return
	}
	var err error
	if global {
		err = h.store.DeleteGlobalFaviconAuthorized(r.Context(), h.apiKeys, principal)
	} else {
		err = h.store.DeleteFaviconAuthorized(r.Context(), id, h.apiKeys, principal)
	}
	if err != nil {
		h.logoMutationError(w, err)
		return
	}
	w.Header().Set("Clear-Site-Data", `"cache"`)
	w.WriteHeader(http.StatusOK)
}

func writeClientImage(w http.ResponseWriter, r *http.Request, logo StoredLogo, cached bool) {
	w.Header().Set("Content-Type", logo.ContentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(logo.Data)))
	w.Header().Set("Content-Security-Policy", clientLogoCSP)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if cached {
		w.Header().Set("Cache-Control", "max-age=31104000, stale-while-revalidate=2592000, public")
	}
	if r != nil && r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(logo.Data)
}
