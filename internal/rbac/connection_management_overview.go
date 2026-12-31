package rbac

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/mrchypark/goauthy/internal/authcollection"
	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/saas"
)

const (
	connectionOverviewMaxConnections = 64
	connectionOverviewMaxBytes       = 1 << 20
)

// ConnectionManagementOverview returns a bounded, owner-scoped projection.
// It excludes credentials and arbitrary connection metadata.
func (h *Handler) ConnectionManagementOverview(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		h.methodNotAllowed(w)
		return
	}
	if h.saasCredentials == nil {
		h.unavailable(w)
		return
	}
	owner, authority, ok := h.authorizedConnectionRequest(w, r, "goauthy.connections.read", h.connectionManagementAuthorizer)
	if !ok {
		return
	}
	// AuthorizeUserResource rejects machine, exchanged, actor and DPoP-bound
	// tokens. These checks reject request-level browser/proof mixing before a
	// store read.
	if !emptyBody(r) || len(r.Header.Values("If-Match")) != 0 || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("X-CSRF-Token")) != 0 || len(r.Header.Values("DPoP")) != 0 {
		h.badRequest(w)
		return
	}

	definitions, err := h.authCollections.ListDefinitions(r.Context(), authority)
	if err != nil {
		h.writeConnectionOverviewError(w)
		return
	}
	response := connectionManagementOverview{Collections: make([]connectionOverviewCollection, 0, len(definitions))}
	connections := 0
	for _, definition := range definitions {
		items, err := h.authCollections.ListConnections(r.Context(), owner, definition.ID, authority)
		if err != nil {
			h.writeConnectionOverviewError(w)
			return
		}
		connections += len(items)
		if connections > connectionOverviewMaxConnections {
			h.error(w, http.StatusServiceUnavailable, "Connection overview exceeds connection limit")
			return
		}
		collection := connectionOverviewCollection{
			ID: definition.ID, Name: definition.Name, AuthMethod: definition.AuthMethod,
			Enabled: definition.Enabled, Revision: definition.Revision,
			Providers:   append([]string{}, definition.ProviderIDs...),
			Connections: make([]connectionOverviewConnection, 0, len(items)),
		}
		for _, connection := range items {
			item, err := h.connectionOverviewProjection(r.Context(), owner, definition, connection, authority)
			if err != nil {
				h.writeConnectionOverviewError(w)
				return
			}
			collection.Connections = append(collection.Connections, item)
		}
		response.Collections = append(response.Collections, collection)
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		h.unavailable(w)
		return
	}
	if len(encoded) > connectionOverviewMaxBytes {
		h.error(w, http.StatusServiceUnavailable, "Connection overview exceeds response limit")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(append(encoded, '\n'))
}

func (h *Handler) connectionOverviewProjection(ctx context.Context, owner string, definition authcollection.Definition, connection authcollection.Connection, authority func() (string, []any)) (connectionOverviewConnection, error) {
	uses, err := h.saasCredentials.ListUseGrants(ctx, owner, definition.ID, connection.ID, authority)
	if err != nil {
		return connectionOverviewConnection{}, err
	}
	name := connectionMetadataName(connection.Metadata)
	if name == "" {
		name = connection.ID
	}
	projectedUses := make([]connectionOverviewUseGrant, len(uses))
	for i, use := range uses {
		consumerDisplayLabel, err := h.connectionOverviewConsumerDisplayLabel(ctx, use.ConsumerClientID, authority)
		if err != nil {
			return connectionOverviewConnection{}, err
		}
		projectedUses[i] = connectionOverviewUseGrant{UseGrant: use, ConsumerDisplayLabel: consumerDisplayLabel}
	}
	item := connectionOverviewConnection{
		ID: connection.ID, CollectionID: connection.CollectionID, OwnerSubject: owner,
		Revision: connection.Revision, Generation: connection.Generation, Name: name, Uses: projectedUses,
	}
	if definition.AuthMethod == "api_key" {
		if !definition.Enabled {
			return item, nil
		}
		status, err := h.saasCredentials.APIKeyStatus(ctx, owner, definition.ID, connection.ID, authority)
		if err != nil {
			// Keep the aggregate overview available if the collection is disabled
			// or a bound API-key provider was disabled/deleted.
			if errors.Is(err, saas.ErrCredentialNotFound) {
				return item, nil
			}
			return connectionOverviewConnection{}, err
		}
		item.APIKey = &connectionOverviewAPIKey{Registered: status.Registered, Version: status.Version}
		return item, nil
	}
	if definition.AuthMethod != "oauth2" {
		return item, nil
	}
	status, err := h.saasCredentials.OAuth2Status(ctx, owner, definition.ID, connection.ID, authority)
	if err != nil {
		return connectionOverviewConnection{}, err
	}
	if status.State != "draft" {
		providerDisplayLabel, err := h.connectionOverviewProviderDisplayLabel(ctx, status.ProviderID, authority)
		if err != nil {
			return connectionOverviewConnection{}, err
		}
		item.OAuth2 = &connectionOverviewOAuth2{Connected: status.Connected, State: status.State, Version: status.Version, ProviderID: status.ProviderID, ProviderDisplayLabel: providerDisplayLabel, AccountID: status.AccountID, Scopes: append([]string{}, status.Scopes...)}
	}
	return item, nil
}

func (h *Handler) connectionOverviewConsumerDisplayLabel(ctx context.Context, consumerClientID string, authority func() (string, []any)) (string, error) {
	if h.clients == nil {
		return "", nil
	}
	client, err := h.clients.GetWithGuard(ctx, consumerClientID, authority)
	if errors.Is(err, clients.ErrNotFound) {
		return "", nil
	}
	if err != nil || client.Name == nil {
		return "", err
	}
	return *client.Name, nil
}

func (h *Handler) connectionOverviewProviderDisplayLabel(ctx context.Context, providerID string, authority func() (string, []any)) (string, error) {
	if h.saasProviderStore == nil {
		return "", nil
	}
	provider, err := h.saasProviderStore.Get(ctx, providerID, authority)
	if errors.Is(err, saas.ErrProviderNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return provider.Name, nil
}

type connectionManagementOverview struct {
	Collections []connectionOverviewCollection `json:"collections"`
}

type connectionOverviewCollection struct {
	ID          string                         `json:"id"`
	Name        string                         `json:"name"`
	AuthMethod  string                         `json:"auth_method"`
	Enabled     bool                           `json:"enabled"`
	Revision    int64                          `json:"revision"`
	Providers   []string                       `json:"providers"`
	Connections []connectionOverviewConnection `json:"connections"`
}

type connectionOverviewConnection struct {
	ID           string                       `json:"id"`
	CollectionID string                       `json:"collection_id"`
	OwnerSubject string                       `json:"owner_subject"`
	Revision     int64                        `json:"revision"`
	Generation   string                       `json:"generation,omitempty"`
	Name         string                       `json:"name"`
	OAuth2       *connectionOverviewOAuth2    `json:"oauth2"`
	APIKey       *connectionOverviewAPIKey    `json:"api_key,omitempty"`
	Uses         []connectionOverviewUseGrant `json:"uses"`
}

type connectionOverviewAPIKey struct {
	Registered bool  `json:"registered"`
	Version    int64 `json:"version"`
}

type connectionOverviewUseGrant struct {
	saas.UseGrant
	ConsumerDisplayLabel string `json:"consumer_display_label,omitempty"`
}

type connectionOverviewOAuth2 struct {
	Connected            bool     `json:"connected"`
	State                string   `json:"state"`
	Version              int64    `json:"version"`
	ProviderID           string   `json:"provider_id"`
	ProviderDisplayLabel string   `json:"provider_display_label,omitempty"`
	AccountID            string   `json:"account_id"`
	Scopes               []string `json:"scopes"`
}

func connectionMetadataName(metadata json.RawMessage) string {
	var value struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(metadata, &value) != nil {
		return ""
	}
	return value.Name
}

func (h *Handler) writeConnectionOverviewError(w http.ResponseWriter) {
	// A failed metadata read can reveal another connection's state. Do not
	// project store-specific details through this aggregate endpoint.
	h.unavailable(w)
}
