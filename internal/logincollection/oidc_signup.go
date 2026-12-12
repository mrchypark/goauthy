package logincollection

import (
	"net/http"
	"net/url"
)

// oidcSignupURL returns the table-specific signup URL for a pending OIDC
// authorization. The signup handler validates the request before it uses it.
func (h *Handler) oidcSignupURL(tableID, token string) string {
	return h.basePath(tableID) + "/signup?request=" + url.QueryEscape(token)
}

// oidcSignupContinuation verifies that a signup request belongs to the
// current browser and table. An absent request is a normal table signup.
func (h *Handler) oidcSignupContinuation(r *http.Request, tableID string) (string, bool) {
	if _, present := r.URL.Query()["request"]; !present {
		return "", true
	}
	token, binding, ok := h.oidcAuthorizationToken(r, tableID)
	if !ok || h.oidcRequests == nil {
		return "", false
	}
	if _, err := h.oidcRequests.LoadOIDCAuthorization(r.Context(), token, tableID, binding); err != nil {
		return "", false
	}
	return token, true
}
