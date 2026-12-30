package rbac

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/mrchypark/goauthy/internal/authcollection"
	"github.com/mrchypark/goauthy/internal/saas"
)

type userResourceConnectionView struct {
	authcollection.Connection
	AuthMethod        string `json:"auth_method,omitempty"`
	CredentialState   string `json:"credential_state,omitempty"`
	CredentialVersion int64  `json:"credential_version,omitempty"`
}

func enrichConnectionView(conn authcollection.Connection, summary saas.CredentialSummary, ok bool) userResourceConnectionView {
	view := userResourceConnectionView{Connection: conn}
	if ok {
		view.AuthMethod = summary.AuthMethod
		view.CredentialState = summary.CredentialState
		view.CredentialVersion = summary.CredentialVersion
	}
	return view
}

// BindConnectionSecretAuthorizer wires the write-only secret-mutation resource
// authorizer (goauthy.connections.secret.write + GOAUTHY_CONNECTIONS_RESOURCE).
// Returning the OAuth client ID lets secret mutations emit structured audit
// logs without exposing secret values.
func (h *Handler) BindConnectionSecretAuthorizer(authorizer func(*http.Request, string) (string, string, func() (string, []any), error)) error {
	if h == nil || authorizer == nil {
		return errors.New("connection secret authorizer required")
	}
	h.connectionSecretAuthorizer = authorizer
	return nil
}

// UserResourceConnectionAPIKey provides a strictly write-only (PUT/DELETE),
// per-client opt-in Bearer API for headless CLI API-key registration and
// rotation. It requires the dedicated high-privilege scope
// goauthy.connections.secret.write on GOAUTHY_CONNECTIONS_RESOURCE, rejects
// cookies and GET requests, enforces version CAS, and records structured audit
// logs without ever logging secret material.
func (h *Handler) UserResourceConnectionAPIKey(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	if r.Method != http.MethodPut && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "PUT, DELETE")
		h.methodNotAllowed(w)
		return
	}
	if h.saasCredentials == nil {
		h.unavailable(w)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || h.crossSite(r) || h.connectionSecretAuthorizer == nil {
		h.genericUnauthorized(w)
		return
	}
	if len(r.Header.Values("Authorization")) != 1 || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")) == "" || len(r.Header.Values("Cookie")) != 0 {
		h.genericUnauthorized(w)
		return
	}
	owner, clientID, authority, err := h.connectionSecretAuthorizer(r, "goauthy.connections.secret.write")
	if err != nil || owner == "" || clientID == "" || authority == nil {
		h.genericUnauthorized(w)
		return
	}
	collectionID, connectionID := r.PathValue("collection_id"), r.PathValue("connection_id")
	if collectionID == "" || connectionID == "" {
		h.notFound(w)
		return
	}
	switch r.Method {
	case http.MethodPut:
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
		var putErr error
		if in.ConnectorDigest == nil {
			status, putErr = h.saasCredentials.PutAPIKey(r.Context(), owner, collectionID, connectionID, in.Version, in.APIKey, authority)
		} else {
			connector, loadErr := h.saasCredentials.APIKeyConnector(r.Context(), owner, collectionID, connectionID, authority)
			if loadErr != nil {
				h.writeAPIKeyError(w, loadErr)
				return
			}
			status, putErr = h.saasCredentials.PutBoundAPIKey(r.Context(), owner, collectionID, connectionID, in.Version, in.APIKey, connector, *in.ConnectorDigest, authority)
		}
		if putErr != nil {
			h.writeAPIKeyError(w, putErr)
			return
		}
		slog.Info("connection api_key bearer mutation", "action", "put", "client_id", clientID, "collection_id", collectionID, "connection_id", connectionID, "version", status.Version)
		h.writeAPIKeyStatus(w, status)
	case http.MethodDelete:
		if len(r.Header.Values("If-Match")) != 0 {
			h.badRequest(w)
			return
		}
		version, err := apiKeyVersion(r)
		if err != nil {
			h.badRequest(w)
			return
		}
		if err := h.saasCredentials.RevokeAPIKey(r.Context(), owner, collectionID, connectionID, version, authority); err != nil {
			h.writeAPIKeyError(w, err)
			return
		}
		slog.Info("connection api_key bearer mutation", "action", "delete", "client_id", clientID, "collection_id", collectionID, "connection_id", connectionID, "version", version)
		w.WriteHeader(http.StatusNoContent)
	}
}

// BindConnectionResourceAuthorizer wires the OAuth resource-server adapter.
// The adapter owns bearer verification and returns the subject plus the SQL
// authority predicate used by the auth-collection store.
func (h *Handler) BindConnectionResourceAuthorizer(authorizer func(*http.Request, string) (string, func() (string, []any), error)) error {
	if h == nil || authorizer == nil {
		return errors.New("connection resource authorizer required")
	}
	h.connectionResourceAuthorizer = authorizer
	return nil
}

func (h *Handler) BindConnectionManagementAuthorizer(authorizer func(*http.Request, string) (string, func() (string, []any), error)) error {
	if h == nil || authorizer == nil {
		return errors.New("connection management authorizer required")
	}
	h.connectionManagementAuthorizer = authorizer
	return nil
}

func (h *Handler) connectionResourceBoundary(w http.ResponseWriter, r *http.Request, scope string, mutation bool) (string, func() (string, []any), bool) {
	return h.authorizedConnectionRequest(w, r, scope, h.connectionResourceAuthorizer)
}
func (h *Handler) authorizedConnectionRequest(w http.ResponseWriter, r *http.Request, scope string, authorize func(*http.Request, string) (string, func() (string, []any), error)) (string, func() (string, []any), bool) {
	h.securityHeaders(w)
	if r.URL.RawQuery != "" || r.URL.ForceQuery || h.crossSite(r) || h.authCollections == nil || authorize == nil {
		h.genericUnauthorized(w)
		return "", nil, false
	}
	// Resource routes are bearer-only. Cookie fallback and mixed credentials
	// would make ownership ambiguous, and CSRF is not part of this boundary.
	if len(r.Header.Values("Authorization")) != 1 || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")) == "" || len(r.Header.Values("Cookie")) != 0 {
		h.genericUnauthorized(w)
		return "", nil, false
	}
	owner, guard, err := authorize(r, scope)
	if err != nil || owner == "" || guard == nil {
		h.genericUnauthorized(w)
		return "", nil, false
	}
	return owner, guard, true
}

func (h *Handler) UserResourceAuthCollections(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		h.methodNotAllowed(w)
		return
	}
	_, guard, ok := h.connectionResourceBoundary(w, r, "goauthy.connections.read", false)
	if !ok {
		return
	}
	items, err := h.authCollections.ListDefinitions(r.Context(), guard)
	h.authCollectionResponse(w, items, 0, http.StatusOK, err)
}

func (h *Handler) UserResourceConnections(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		h.methodNotAllowed(w)
		return
	}
	owner, guard, ok := h.connectionResourceBoundary(w, r, map[bool]string{true: "goauthy.connections.write", false: "goauthy.connections.read"}[r.Method == http.MethodPost], r.Method == http.MethodPost)
	if !ok {
		return
	}
	collectionID := r.PathValue("collection_id")
	if r.Method == http.MethodGet {
		items, err := h.authCollections.ListConnections(r.Context(), owner, collectionID, guard)
		if err != nil {
			h.authCollectionResponse(w, nil, 0, http.StatusOK, err)
			return
		}
		if h.saasCredentials == nil {
			h.authCollectionResponse(w, items, 0, http.StatusOK, nil)
			return
		}
		summaries, sumErr := h.saasCredentials.CollectionCredentialSummaries(r.Context(), owner, collectionID, guard)
		if sumErr != nil {
			if errors.Is(sumErr, saas.ErrCredentialUnauthorized) {
				h.genericUnauthorized(w)
				return
			}
			h.authCollectionResponse(w, nil, 0, http.StatusOK, sumErr)
			return
		}
		views := make([]userResourceConnectionView, 0, len(items))
		for _, item := range items {
			summary, ok := summaries[item.ID]
			views = append(views, enrichConnectionView(item, summary, ok))
		}
		h.authCollectionResponse(w, views, 0, http.StatusOK, nil)
		return
	}
	in, err := decodeAuthConnection(r)
	if err != nil {
		h.badRequest(w)
		return
	}
	item, err := h.authCollections.CreateConnection(r.Context(), owner, collectionID, in.DefinitionRevision, in.Metadata, guard)
	h.authCollectionResponse(w, item, item.Revision, http.StatusCreated, err)
}

func (h *Handler) UserResourceConnection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPut && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "GET, PUT, DELETE")
		h.methodNotAllowed(w)
		return
	}
	owner, guard, ok := h.connectionResourceBoundary(w, r, map[bool]string{true: "goauthy.connections.write", false: "goauthy.connections.read"}[r.Method != http.MethodGet], r.Method != http.MethodGet)
	if !ok {
		return
	}
	collectionID, id := r.PathValue("collection_id"), r.PathValue("connection_id")
	if r.Method == http.MethodGet {
		item, err := h.authCollections.GetConnection(r.Context(), owner, collectionID, id, guard)
		if err != nil {
			h.authCollectionResponse(w, nil, 0, http.StatusOK, err)
			return
		}
		if h.saasCredentials == nil {
			h.authCollectionResponse(w, item, item.Revision, http.StatusOK, nil)
			return
		}
		summary, ok, sumErr := h.saasCredentials.ConnectionCredentialSummary(r.Context(), owner, collectionID, id, guard)
		if sumErr != nil {
			if errors.Is(sumErr, saas.ErrCredentialUnauthorized) {
				h.genericUnauthorized(w)
				return
			}
			h.authCollectionResponse(w, nil, 0, http.StatusOK, sumErr)
			return
		}
		h.authCollectionResponse(w, enrichConnectionView(item, summary, ok), item.Revision, http.StatusOK, nil)
		return
	}
	revision, err := clientRevision(r)
	if err != nil {
		h.error(w, http.StatusPreconditionRequired, "If-Match revision required")
		return
	}
	if r.Method == http.MethodDelete {
		if !emptyBody(r) {
			h.badRequest(w)
			return
		}
		err := h.authCollections.DeleteConnection(r.Context(), owner, collectionID, id, revision, guard)
		h.authCollectionResponse(w, nil, 0, http.StatusNoContent, err)
		return
	}
	in, err := decodeAuthConnection(r)
	if err != nil {
		h.badRequest(w)
		return
	}
	item, err := h.authCollections.UpdateConnection(r.Context(), owner, collectionID, id, revision, in.DefinitionRevision, in.Metadata, guard)
	h.authCollectionResponse(w, item, item.Revision, http.StatusOK, err)
}
