package rbac

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/mrchypark/goauthy/internal/upstreamprovider"
)

func (h *Handler) ConnectionManagementOAuth2Start(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		h.methodNotAllowed(w)
		return
	}
	if len(r.Header.Values("DPoP")) > 0 || len(r.Header.Values("If-Match")) > 0 || len(r.Header.Values("X-CSRF-Token")) > 0 || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Cookie")) != 0 || h.saasCredentials == nil || h.saasProviderStore == nil || h.connectionManagementReturnURI == "" {
		h.genericUnauthorized(w)
		return
	}
	owner, authority, ok := h.authorizedConnectionRequest(w, r, "goauthy.connections.write", h.connectionManagementAuthorizer)
	if !ok {
		return
	}
	var in struct {
		ProviderID       string `json:"provider_id"`
		ReturnState      string `json:"return_state"`
		ReconnectVersion *int64 `json:"reconnect_version"`
	}
	if err := decodeJSON(r, &in, map[string]bool{"provider_id": true, "return_state": true, "reconnect_version": true}, []string{"provider_id", "return_state"}, nil); err != nil || strings.TrimSpace(in.ProviderID) == "" {
		h.badRequest(w)
		return
	}
	collection, connection := r.PathValue("collection_id"), r.PathValue("connection_id")
	callback := h.issuer + "/auth/v1/saas/callback/" + url.PathEscape(in.ProviderID)
	if in.ReconnectVersion != nil {
		if *in.ReconnectVersion < 1 || *in.ReconnectVersion == 1<<63-1 {
			h.badRequest(w)
			return
		}
		if err := h.saasCredentials.ValidateConnectionManagementOAuthBridge(r.Context(), h.saasProviderStore, owner, collection, connection, in.ProviderID, callback, h.connectionManagementReturnURI, in.ReturnState, authority); err != nil {
			h.oauth2ConnectionError(w, err)
			return
		}
		if _, err := h.saasCredentials.PrepareUncertainOAuth2Reconnect(r.Context(), owner, collection, connection, in.ProviderID, *in.ReconnectVersion, authority); err != nil {
			h.oauth2ConnectionError(w, err)
			return
		}
	}
	ticket, err := h.saasCredentials.CreateConnectionManagementOAuthBridge(r.Context(), h.saasProviderStore, owner, collection, connection, in.ProviderID, callback, h.connectionManagementReturnURI, in.ReturnState, authority)
	if err != nil {
		h.oauth2ConnectionError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"authorization_url": h.issuer + "/auth/v1/connection-management/oauth2/authorize/" + url.PathEscape(ticket)})
}

func (h *Handler) ConnectionManagementOAuth2Authorize(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		h.methodNotAllowed(w)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || !emptyBody(r) || len(r.Header.Values("Authorization")) != 0 || h.saasCredentials == nil || h.saasProviderStore == nil {
		h.genericUnauthorized(w)
		return
	}
	owner, authority, ok := h.authConnectionSubject(w, r)
	if !ok {
		return
	}
	cookies := r.CookiesNamed(mustCookieName(h.issuer))
	if len(cookies) != 1 || cookies[0].Value == "" {
		h.genericUnauthorized(w)
		return
	}
	ticket := r.PathValue("ticket")
	bridge, err := h.saasCredentials.ConsumeConnectionManagementOAuthBridge(r.Context(), ticket, owner, upstreamprovider.DigestSHA256(cookies[0].Value), authority)
	if err != nil || bridge.ReturnURI != h.connectionManagementReturnURI {
		h.genericUnauthorized(w)
		return
	}
	callback := h.issuer + "/auth/v1/saas/callback/" + url.PathEscape(bridge.ProviderID)
	start, err := h.saasCredentials.BeginOAuth2(r.Context(), h.saasProviderStore, bridge.Owner, bridge.CollectionID, bridge.ConnectionID, bridge.ProviderID, bridge.SessionDigest, callback, authority)
	if err != nil {
		h.oauth2ConnectionError(w, err)
		return
	}
	u, err := url.Parse(start.AuthorizationURL)
	if err != nil || u.Scheme != "https" || u.Query().Get("state") == "" {
		h.unavailable(w)
		return
	}
	if err := h.saasCredentials.LinkConnectionManagementOAuthBridge(r.Context(), ticket, u.Query().Get("state")); err != nil {
		h.unavailable(w)
		return
	}
	http.Redirect(w, r, start.AuthorizationURL, http.StatusSeeOther)
}
