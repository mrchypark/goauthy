package rbac

import (
	"net/http"
	"strconv"

	"github.com/mrchypark/goauthy/internal/saas"
)

// ConnectionManagementAPIKey lets a configured management client register,
// rotate, or locally revoke an API-key credential for its authenticated owner
// over the write-only Bearer boundary. It never returns secret key material.
func (h *Handler) ConnectionManagementAPIKey(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	if r.Method != http.MethodPut && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "PUT, DELETE")
		h.methodNotAllowed(w)
		return
	}
	owner, authority, ok := h.connectionManagementBoundary(w, r)
	if !ok {
		return
	}
	collectionID, connectionID := r.PathValue("collection_id"), r.PathValue("connection_id")
	if collectionID == "" || connectionID == "" {
		h.notFound(w)
		return
	}
	switch r.Method {
	case http.MethodPut:
		if len(r.Header.Values("If-Match")) != 0 {
			h.badRequest(w)
			return
		}
		var in struct {
			APIKey          string  `json:"api_key"`
			Version         int64   `json:"version"`
			ConnectorDigest *string `json:"connector_digest"`
		}
		if err := decodeJSON(r, &in, map[string]bool{"api_key": true, "version": true, "connector_digest": true}, []string{"api_key", "version"}, nil); err != nil || in.Version < 0 || in.APIKey == "" {
			h.badRequest(w)
			return
		}
		var status saas.APIKeyStatus
		var err error
		if in.ConnectorDigest == nil {
			status, err = h.saasCredentials.PutAPIKey(r.Context(), owner, collectionID, connectionID, in.Version, in.APIKey, authority)
		} else {
			connector, loadErr := h.saasCredentials.APIKeyConnector(r.Context(), owner, collectionID, connectionID, authority)
			if loadErr != nil {
				h.writeAPIKeyError(w, loadErr)
				return
			}
			status, err = h.saasCredentials.PutBoundAPIKey(r.Context(), owner, collectionID, connectionID, in.Version, in.APIKey, connector, *in.ConnectorDigest, authority)
		}
		if err != nil {
			h.writeAPIKeyError(w, err)
			return
		}
		w.Header().Set("ETag", `"`+strconv.FormatInt(status.Version, 10)+`"`)
		h.writeAPIKeyStatus(w, status)
	case http.MethodDelete:
		if !emptyBody(r) {
			h.badRequest(w)
			return
		}
		version, err := clientRevision(r)
		if err != nil {
			h.error(w, http.StatusPreconditionRequired, "If-Match revision required")
			return
		}
		if err := h.saasCredentials.RevokeAPIKey(r.Context(), owner, collectionID, connectionID, version, authority); err != nil {
			h.writeAPIKeyError(w, err)
			return
		}
		w.Header().Set("ETag", `"`+strconv.FormatInt(version, 10)+`"`)
		h.writeAPIKeyStatus(w, saas.APIKeyStatus{Registered: false, Version: version})
	}
}
