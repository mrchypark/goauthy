package rbac

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/goauthy/internal/logincollection"
)

func (h *Handler) BindLoginCollections(store *logincollection.Store) error {
	if h == nil || store == nil {
		return errors.New("user table store required")
	}
	h.loginCollections = store
	return nil
}

func (h *Handler) SetLoginCollectionProviderCatalog(catalog func(context.Context) ([]logincollection.ProviderInfo, error)) {
	if h != nil {
		h.loginCollectionProviders = catalog
	}
}

func (h *Handler) LoginCollectionProviders(w http.ResponseWriter, r *http.Request) {
	if !h.loginCollectionBoundary(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		h.methodNotAllowed(w)
		return
	}
	actor, ok := h.actor(w, r, false)
	if !ok {
		return
	}
	_ = actor
	if h.loginCollectionProviders == nil {
		h.unavailable(w)
		return
	}
	providers, err := h.loginCollectionProviders(r.Context())
	if err != nil {
		h.unavailable(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(providers)
}

func (h *Handler) loginCollectionBoundary(w http.ResponseWriter, r *http.Request) bool {
	h.securityHeaders(w)
	if r.URL.RawQuery != "" || h.crossSite(r) {
		h.genericUnauthorized(w)
		return false
	}
	if (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete) && len(r.Header.Values("X-CSRF-Token")) != 1 {
		h.genericUnauthorized(w)
		return false
	}
	if h.loginCollections == nil {
		h.unavailable(w)
		return false
	}
	return true
}

func (h *Handler) LoginCollections(w http.ResponseWriter, r *http.Request) {
	if !h.loginCollectionBoundary(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		h.methodNotAllowed(w)
		return
	}
	if r.Method == http.MethodGet {
		actor, guard, ok := h.userTableActor(w, r, "", false)
		if !ok {
			return
		}
		items, err := h.loginCollections.ListDefinitions(r.Context(), guard)
		if err != nil {
			h.loginCollectionResponse(w, nil, 0, http.StatusOK, err)
			return
		}
		if _, hasAuth := r.Header["Authorization"]; !hasAuth {
			isGlobal, allowed, mgErr := h.store.managedUserTables(r.Context(), actor)
			if mgErr != nil {
				h.unavailable(w)
				return
			}
			if !isGlobal {
				filtered := items[:0]
				for _, item := range items {
					if allowed[item.ID] {
						filtered = append(filtered, item)
					}
				}
				items = filtered
			}
		}
		h.loginCollectionResponse(w, items, 0, http.StatusOK, nil)
		return
	}
	actor, ok := h.actor(w, r, true)
	if !ok {
		return
	}
	guard := h.clientAuthority(r, actor, nil, "", apikey.Read)
	in, err := decodeLoginCollection(r, true)
	if err != nil {
		h.badRequest(w)
		return
	}
	if !h.validLoginCollectionProviders(w, r, in.ProviderIDs) {
		return
	}
	item, err := h.loginCollections.CreateDefinition(r.Context(), in, guard)
	h.loginCollectionResponse(w, item, item.Revision, http.StatusCreated, err)
}

func (h *Handler) LoginCollection(w http.ResponseWriter, r *http.Request) {
	if !h.loginCollectionBoundary(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPut && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "GET, PUT, DELETE")
		h.methodNotAllowed(w)
		return
	}
	id := r.PathValue("collection_id")
	if r.Method == http.MethodGet {
		_, guard, ok := h.userTableActor(w, r, id, false)
		if !ok {
			return
		}
		item, err := h.loginCollections.GetDefinition(r.Context(), id, guard)
		h.loginCollectionResponse(w, item, item.Revision, http.StatusOK, err)
		return
	}
	actor, ok := h.actor(w, r, true)
	if !ok {
		return
	}
	guard := h.clientAuthority(r, actor, nil, "", apikey.Read)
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
		err := h.loginCollections.DeleteDefinition(r.Context(), id, revision, guard)
		h.loginCollectionResponse(w, nil, 0, http.StatusNoContent, err)
		return
	}
	in, err := decodeLoginCollection(r, false)
	if err != nil {
		h.badRequest(w)
		return
	}
	if !h.validLoginCollectionProviders(w, r, in.ProviderIDs) {
		return
	}
	item, err := h.loginCollections.UpdateDefinition(r.Context(), id, revision, in, guard)
	h.loginCollectionResponse(w, item, item.Revision, http.StatusOK, err)
}

func (h *Handler) validLoginCollectionProviders(w http.ResponseWriter, r *http.Request, selected []string) bool {
	if len(selected) == 0 || h.loginCollectionProviders == nil {
		return true
	}
	providers, err := h.loginCollectionProviders(r.Context())
	if err != nil {
		h.unavailable(w)
		return false
	}
	available := make(map[string]bool, len(providers))
	for _, provider := range providers {
		available[provider.ID] = true
	}
	for _, providerID := range selected {
		if !available[providerID] {
			h.badRequest(w)
			return false
		}
	}
	return true
}

func (h *Handler) LoginCollectionUsers(w http.ResponseWriter, r *http.Request) {
	if !h.loginCollectionBoundary(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		h.methodNotAllowed(w)
		return
	}
	actor, ok := h.actor(w, r, false)
	if !ok {
		return
	}
	guard := h.clientAuthority(r, actor, nil, "", apikey.Read)
	users, err := h.loginCollections.ListUsers(r.Context(), r.PathValue("collection_id"), guard)
	h.loginCollectionResponse(w, users, 0, http.StatusOK, err)
}

func decodeLoginCollection(r *http.Request, create bool) (logincollection.DefinitionInput, error) {
	var in logincollection.DefinitionInput
	fields := map[string]bool{"name": true, "identifier": true, "registration_enabled": true, "auth_methods": true, "provider_ids": true, "trusted_mfa_provider_ids": true, "fields": true, "enabled": true, "oidc_enabled": true, "force_mfa": true}
	required := []string{"name", "identifier", "registration_enabled", "auth_methods", "provider_ids", "fields"}
	if create {
		fields["id"] = true
		required = append(required, "id")
	}
	err := decodeJSON(r, &in, fields, required, nil)
	return in, err
}

func (h *Handler) loginCollectionResponse(w http.ResponseWriter, value any, revision int64, status int, err error) {
	if err != nil {
		switch {
		case errors.Is(err, logincollection.ErrUnauthorized):
			h.genericUnauthorized(w)
		case errors.Is(err, logincollection.ErrNotFound):
			h.error(w, http.StatusNotFound, "Not found")
		case errors.Is(err, logincollection.ErrConflict):
			h.error(w, http.StatusConflict, "Revision or state conflict")
		case errors.Is(err, logincollection.ErrInvalid):
			h.badRequest(w)
		default:
			h.unavailable(w)
		}
		return
	}
	if revision > 0 {
		w.Header().Set("ETag", `"`+strconv.FormatInt(revision, 10)+`"`)
	}
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
