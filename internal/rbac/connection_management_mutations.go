package rbac

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mrchypark/goauthy/internal/saas"
)

// ConnectionManagementConnections lets a registered management client
// create a connection for its authenticated owner.
func (h *Handler) ConnectionManagementConnections(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		h.methodNotAllowed(w)
		return
	}
	owner, authority, ok := h.connectionManagementBoundary(w, r)
	if !ok {
		return
	}
	if len(r.Header.Values("If-Match")) != 0 {
		h.badRequest(w)
		return
	}
	var in connectionManagementConnectionInput
	if err := decodeJSON(r, &in, map[string]bool{"definition_revision": true, "name": true}, []string{"definition_revision", "name"}, nil); err != nil || in.DefinitionRevision < 1 || !validConnectionManagementName(in.Name) {
		h.badRequest(w)
		return
	}
	collectionID := r.PathValue("collection_id")
	definition, err := h.authCollections.GetDefinition(r.Context(), collectionID, authority)
	if err != nil {
		h.authCollectionResponse(w, nil, 0, http.StatusCreated, err)
		return
	}
	metadata, _ := connectionManagementMetadata(nil, in.Name)
	connection, err := h.authCollections.CreateConnection(r.Context(), owner, collectionID, in.DefinitionRevision, metadata, authority)
	if err != nil {
		h.authCollectionResponse(w, nil, 0, http.StatusCreated, err)
		return
	}
	item, err := h.connectionOverviewProjection(r.Context(), owner, definition, connection, authority)
	if err != nil {
		h.unavailable(w)
		return
	}
	h.writeConnectionManagementConnection(w, item, http.StatusCreated)
}

func (h *Handler) ConnectionManagementConnection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", http.MethodPut)
		h.methodNotAllowed(w)
		return
	}
	owner, authority, ok := h.connectionManagementBoundary(w, r)
	if !ok {
		return
	}
	revision, err := clientRevision(r)
	if err != nil {
		h.error(w, http.StatusPreconditionRequired, "If-Match revision required")
		return
	}
	var in connectionManagementConnectionInput
	if err := decodeJSON(r, &in, map[string]bool{"definition_revision": true, "name": true}, []string{"definition_revision", "name"}, nil); err != nil || in.DefinitionRevision < 1 || !validConnectionManagementName(in.Name) {
		h.badRequest(w)
		return
	}
	collectionID, connectionID := r.PathValue("collection_id"), r.PathValue("connection_id")
	definition, err := h.authCollections.GetDefinition(r.Context(), collectionID, authority)
	if err != nil {
		h.authCollectionResponse(w, nil, 0, http.StatusOK, err)
		return
	}
	current, err := h.authCollections.GetConnection(r.Context(), owner, collectionID, connectionID, authority)
	if err != nil {
		h.authCollectionResponse(w, nil, 0, http.StatusOK, err)
		return
	}
	metadata, ok := connectionManagementMetadata(current.Metadata, in.Name)
	if !ok {
		h.badRequest(w)
		return
	}
	_, err = h.authCollections.UpdateConnection(r.Context(), owner, collectionID, connectionID, revision, in.DefinitionRevision, metadata, authority)
	if err != nil {
		h.authCollectionResponse(w, nil, 0, http.StatusOK, err)
		return
	}
	connection, err := h.authCollections.GetConnection(r.Context(), owner, collectionID, connectionID, authority)
	if err != nil {
		h.authCollectionResponse(w, nil, 0, http.StatusOK, err)
		return
	}
	if connection.Revision != revision+1 {
		h.error(w, http.StatusConflict, "Connection revision conflict")
		return
	}
	item, err := h.connectionOverviewProjection(r.Context(), owner, definition, connection, authority)
	if err != nil {
		h.unavailable(w)
		return
	}
	h.writeConnectionManagementConnection(w, item, http.StatusOK)
}

// ConnectionManagementGrants creates, atomically updates, and revokes stored
// OAuth2 consent. It never returns a credential or browser/OAuth session data.
func (h *Handler) ConnectionManagementGrants(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "POST, PUT, DELETE")
		h.methodNotAllowed(w)
		return
	}
	owner, authority, ok := h.connectionManagementBoundary(w, r)
	if !ok {
		return
	}
	if h.connectionUseResource == "" {
		h.unavailable(w)
		return
	}
	collectionID, connectionID := r.PathValue("collection_id"), r.PathValue("connection_id")
	if collectionID == "" || connectionID == "" {
		h.notFound(w)
		return
	}
	switch r.Method {
	case http.MethodPost:
		if len(r.Header.Values("If-Match")) != 0 {
			h.badRequest(w)
			return
		}
		var in saas.UseGrantInput
		if err := decodeJSON(r, &in, useGrantInputFields(), []string{"consumer_client_id", "mode", "purpose", "expires_at_unix_ms", "credential_version"}, nil); err != nil || in.ReviewedCredentialVersion == nil || *in.ReviewedCredentialVersion < 1 {
			h.badRequest(w)
			return
		}
		if !h.managementOAuth2Version(w, r, owner, collectionID, connectionID, *in.ReviewedCredentialVersion, authority) {
			return
		}
		grant, err := h.saasCredentials.CreateUseGrant(r.Context(), owner, collectionID, connectionID, h.connectionUseResource, in, authority)
		if err != nil {
			h.writeUseGrantError(w, err)
			return
		}
		h.writeUseGrant(w, grant, http.StatusCreated)
	case http.MethodPut:
		revision, err := clientRevision(r)
		if err != nil {
			h.error(w, http.StatusPreconditionRequired, "If-Match revision required")
			return
		}
		var in saas.UseGrantUpdateInput
		if err := decodeJSON(r, &in, map[string]bool{"purpose": true, "expires_at_unix_ms": true, "allow_refresh": true, "allow_workload": true, "credential_version": true}, []string{"purpose", "expires_at_unix_ms", "allow_refresh", "credential_version"}, nil); err != nil || in.ReviewedCredentialVersion == nil || *in.ReviewedCredentialVersion < 1 {
			h.badRequest(w)
			return
		}
		if !h.managementOAuth2Version(w, r, owner, collectionID, connectionID, *in.ReviewedCredentialVersion, authority) {
			return
		}
		grant, err := h.saasCredentials.UpdateUseGrant(r.Context(), owner, collectionID, connectionID, r.PathValue("grant_id"), revision, in, authority)
		if err != nil {
			h.writeUseGrantError(w, err)
			return
		}
		h.writeUseGrant(w, grant, http.StatusOK)
	case http.MethodDelete:
		if !emptyBody(r) {
			h.badRequest(w)
			return
		}
		revision, err := clientRevision(r)
		if err != nil {
			h.error(w, http.StatusPreconditionRequired, "If-Match revision required")
			return
		}
		if err := h.saasCredentials.RevokeUseGrant(r.Context(), owner, collectionID, connectionID, r.PathValue("grant_id"), revision, authority); err != nil {
			h.writeUseGrantError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (h *Handler) connectionManagementBoundary(w http.ResponseWriter, r *http.Request) (string, func() (string, []any), bool) {
	h.securityHeaders(w)
	if h.saasCredentials == nil {
		h.unavailable(w)
		return "", nil, false
	}
	owner, authority, ok := h.authorizedConnectionRequest(w, r, "goauthy.connections.write", h.connectionManagementAuthorizer)
	if !ok {
		return "", nil, false
	}
	if len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("X-CSRF-Token")) != 0 || len(r.Header.Values("DPoP")) != 0 {
		h.badRequest(w)
		return "", nil, false
	}
	return owner, authority, true
}

func (h *Handler) managementOAuth2Version(w http.ResponseWriter, r *http.Request, owner, collectionID, connectionID string, version int64, authority func() (string, []any)) bool {
	status, err := h.saasCredentials.OAuth2Status(r.Context(), owner, collectionID, connectionID, authority)
	if err != nil {
		h.writeUseGrantError(w, err)
		return false
	}
	if !status.Connected || status.Version != version {
		h.error(w, http.StatusConflict, "Credential version conflict")
		return false
	}
	return true
}

type connectionManagementConnectionInput struct {
	DefinitionRevision int64  `json:"definition_revision"`
	Name               string `json:"name"`
}

func validConnectionManagementName(name string) bool {
	return name != "" && strings.TrimSpace(name) == name && utf8.ValidString(name) && len(name) <= 256 && !strings.ContainsFunc(name, unicode.IsControl)
}

func connectionManagementMetadata(existing json.RawMessage, name string) (json.RawMessage, bool) {
	metadata := map[string]json.RawMessage{}
	if len(existing) != 0 && json.Unmarshal(existing, &metadata) != nil {
		return nil, false
	}
	if metadata == nil {
		metadata = map[string]json.RawMessage{}
	}
	encoded, err := json.Marshal(name)
	if err != nil {
		return nil, false
	}
	metadata["name"] = encoded
	out, err := json.Marshal(metadata)
	return out, err == nil
}

func useGrantInputFields() map[string]bool {
	return map[string]bool{"consumer_client_id": true, "mode": true, "purpose": true, "expires_at_unix_ms": true, "connector_digest": true, "credential_version": true, "allow_refresh": true, "allow_workload": true}
}

func (h *Handler) writeConnectionManagementConnection(w http.ResponseWriter, item connectionOverviewConnection, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", `"`+strconv.FormatInt(item.Revision, 10)+`"`)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(item)
}
