package logincollection

import (
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/mrchypark/goauthy/internal/device"
)

func (h *Handler) DeviceProviderStart(store *device.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.securityHeaders(w)
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		tableID, providerID := r.PathValue("collection"), r.PathValue("provider")
		definition, err := h.store.PublicDefinition(r.Context(), tableID)
		if err != nil || !definition.OIDCEnabled || !slices.Contains(definition.TrustedMFAProviderIDs, providerID) {
			http.NotFound(w, r)
			return
		}
		if _, ok := h.deviceTableSession(r, tableID); !ok {
			http.Error(w, "Authentication required", http.StatusUnauthorized)
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(query) != 1 || len(query["user_code"]) != 1 {
			http.Error(w, "Invalid verification request", http.StatusBadRequest)
			return
		}
		if !h.allowAttempt(w, r, false, false) {
			return
		}
		code := device.NormalizeUserCode(query.Get("user_code"))
		review, err := store.Review(r.Context(), code, time.Now().UTC())
		if err != nil || review.UserTableID != tableID {
			http.Error(w, "This code is unavailable", http.StatusBadRequest)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: deviceContinuationCookie + tableID, Value: code, Path: h.cookiePath(tableID), MaxAge: 600, Secure: h.secureCookies, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		forwarded := r.Clone(r.Context())
		copiedURL := *r.URL
		copiedURL.Path = h.basePath(tableID) + "/oidc/" + url.PathEscape(providerID) + "/start"
		copiedURL.RawQuery = "mfa=1"
		forwarded.URL = &copiedURL
		h.OIDCStart(w, forwarded)
	}
}
