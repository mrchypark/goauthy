package rbac

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
)

// UserTableRoles handles GET and POST table-local roles.
func (h *Handler) UserTableRoles(w http.ResponseWriter, r *http.Request) {
	h.userTableEntities(w, r, false)
}

// UserTableGroups handles GET and POST table-local groups.
func (h *Handler) UserTableGroups(w http.ResponseWriter, r *http.Request) {
	h.userTableEntities(w, r, true)
}

func (h *Handler) userTableEntities(w http.ResponseWriter, r *http.Request, group bool) {
	if !h.loginCollectionBoundary(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		h.methodNotAllowed(w)
		return
	}
	guard, ok := h.loginCollectionUserGuard(w, r)
	if !ok {
		return
	}
	tableID := r.PathValue("collection_id")
	if r.Method == http.MethodGet {
		var items []Entity
		var err error
		if group {
			items, err = h.store.ListUserTableGroups(r.Context(), tableID, guard)
		} else {
			items, err = h.store.ListUserTableRoles(r.Context(), tableID, guard)
		}
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		h.writeUserTableEntities(w, items)
		return
	}
	in, err := decodeRequest(w, r, !group)
	if err != nil {
		h.badRequest(w)
		return
	}
	var item Entity
	if group {
		item, err = h.store.CreateUserTableGroup(r.Context(), tableID, in.Name, in.Meta, guard)
	} else {
		item, err = h.store.CreateUserTableRole(r.Context(), tableID, in.Name, in.Meta, guard)
	}
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	h.writeUserTableEntity(w, item)
}

// UserTableRole handles GET, PUT, and DELETE table-local roles.
func (h *Handler) UserTableRole(w http.ResponseWriter, r *http.Request) {
	h.userTableEntity(w, r, false)
}

// UserTableGroup handles GET, PUT, and DELETE table-local groups.
func (h *Handler) UserTableGroup(w http.ResponseWriter, r *http.Request) {
	h.userTableEntity(w, r, true)
}
func (h *Handler) userTableEntity(w http.ResponseWriter, r *http.Request, group bool) {
	if !h.loginCollectionBoundary(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPut && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "GET, PUT, DELETE")
		h.methodNotAllowed(w)
		return
	}
	tableID := r.PathValue("collection_id")
	access, ok := h.userTableActor(w, r, tableID, r.Method != http.MethodGet)
	if !ok {
		return
	}
	guard := access.guard
	id := r.PathValue("id")
	if !validID(id) {
		h.notFound(w)
		return
	}
	var revision int64
	if r.Method == http.MethodPut || r.Method == http.MethodDelete {
		var revErr error
		revision, revErr = clientRevision(r)
		if revErr != nil {
			access.logMutation(tableID, r.Method, r.URL.Path, "precondition_required")
			h.error(w, http.StatusPreconditionRequired, "If-Match revision required")
			return
		}
	}
	var item Entity
	var err error
	if group {
		item, err = h.store.GetUserTableGroup(r.Context(), tableID, id, guard)
	} else {
		item, err = h.store.GetUserTableRole(r.Context(), tableID, id, guard)
	}
	if err != nil {
		if r.Method != http.MethodGet {
			access.logMutation(tableID, r.Method, r.URL.Path, "not_found")
		}
		h.writeStoreError(w, err)
		return
	}
	switch r.Method {
	case http.MethodGet:
		h.writeUserTableEntity(w, item)
	case http.MethodDelete:
		if revision != item.Revision {
			access.logMutation(tableID, r.Method, r.URL.Path, "conflict")
			h.error(w, http.StatusConflict, "revision conflict")
			return
		}
		if !emptyBody(r) {
			access.logMutation(tableID, r.Method, r.URL.Path, "bad_request")
			h.badRequest(w)
			return
		}
		if group {
			err = h.store.DeleteUserTableGroup(r.Context(), tableID, id, revision, guard)
		} else {
			err = h.store.DeleteUserTableRole(r.Context(), tableID, id, revision, guard)
		}
		if err != nil {
			access.logMutation(tableID, r.Method, r.URL.Path, "error")
			h.writeStoreError(w, err)
			return
		}
		access.logMutation(tableID, r.Method, r.URL.Path, "ok")
		w.WriteHeader(http.StatusOK)
	default:
		if revision != item.Revision {
			access.logMutation(tableID, r.Method, r.URL.Path, "conflict")
			h.error(w, http.StatusConflict, "revision conflict")
			return
		}
		in, decodeErr := decodeRequest(w, r, !group)
		if decodeErr != nil {
			access.logMutation(tableID, r.Method, r.URL.Path, "bad_request")
			h.badRequest(w)
			return
		}
		if group {
			item, err = h.store.UpdateUserTableGroup(r.Context(), tableID, id, revision, in.Name, in.Meta, guard)
		} else {
			item, err = h.store.UpdateUserTableRole(r.Context(), tableID, id, revision, in.Name, in.Meta, guard)
		}
		if err != nil {
			access.logMutation(tableID, r.Method, r.URL.Path, "error")
			h.writeStoreError(w, err)
			return
		}
		access.logMutation(tableID, r.Method, r.URL.Path, "ok")
		h.writeUserTableEntity(w, item)
	}
}

// UserTableMembership reads or patches one table account's memberships.
func (h *Handler) UserTableMembership(w http.ResponseWriter, r *http.Request) {
	if !h.loginCollectionBoundary(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		h.methodNotAllowed(w)
		return
	}
	tableID, userID := r.PathValue("collection_id"), r.PathValue("user_id")
	access, ok := h.userTableActor(w, r, tableID, r.Method != http.MethodGet)
	if !ok {
		return
	}
	guard := access.guard
	if !validID(userID) {
		h.notFound(w)
		return
	}
	if r.Method == http.MethodGet {
		if err := h.store.requireUserTableAccess(r.Context(), tableID, guard); err != nil {
			h.writeStoreError(w, err)
			return
		}
		principal, err := h.store.userTablePrincipal(r.Context(), tableID, userID, false)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		h.writeUserTableMembership(w, userID, principal)
		return
	}
	patch, err := decodeUserTableMembershipPatch(r)
	if err != nil {
		access.logMutation(tableID, r.Method, r.URL.Path, "bad_request")
		h.badRequest(w)
		return
	}
	roles, groups := []string(nil), []string(nil)
	if patch.Roles != nil {
		roles = *patch.Roles
	}
	if patch.Groups != nil {
		groups = *patch.Groups
	}
	principal, err := h.store.PatchUserTablePrincipal(r.Context(), tableID, userID, roles, groups, patch.Roles != nil, patch.Groups != nil, guard)
	if err != nil {
		if errors.Is(err, ErrInactiveSubject) {
			access.logMutation(tableID, r.Method, r.URL.Path, "not_found")
			h.notFound(w)
		} else {
			access.logMutation(tableID, r.Method, r.URL.Path, "error")
			h.writeStoreError(w, err)
		}
		return
	}
	access.logMutation(tableID, r.Method, r.URL.Path, "ok")
	h.writeUserTableMembership(w, userID, principal)
}

type userTableMembershipPatch struct {
	Roles  *[]string `json:"roles"`
	Groups *[]string `json:"groups"`
}

func decodeUserTableMembershipPatch(r *http.Request) (userTableMembershipPatch, error) {
	var in userTableMembershipPatch
	if err := decodeJSON(r, &in, map[string]bool{"roles": true, "groups": true}, nil, nil); err != nil {
		return userTableMembershipPatch{}, err
	}
	if in.Roles == nil && in.Groups == nil {
		return userTableMembershipPatch{}, ErrInvalid
	}
	return in, nil
}

func (h *Handler) writeUserTableEntities(w http.ResponseWriter, items []Entity) {
	w.Header().Set("Content-Type", "application/json")
	out := make([]userTableEntityResponse, len(items))
	for i, item := range items {
		out[i] = userTableEntityResponse{item.ID, item.Name, item.Meta, item.Revision}
	}
	_ = json.NewEncoder(w).Encode(out)
}
func (h *Handler) writeUserTableEntity(w http.ResponseWriter, item Entity) {
	w.Header().Set("ETag", `"`+strconv.FormatInt(item.Revision, 10)+`"`)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(userTableEntityResponse{item.ID, item.Name, item.Meta, item.Revision})
}

type userTableEntityResponse struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Meta     json.RawMessage `json:"meta,omitempty"`
	Revision int64           `json:"revision"`
}

func (h *Handler) writeUserTableMembership(w http.ResponseWriter, id string, p UserTablePrincipal) {
	roles := entityNames(p.Roles)
	groups := entityNames(p.Groups)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		ID       string   `json:"id"`
		Roles    []string `json:"roles"`
		Groups   []string `json:"groups"`
		Revision int64    `json:"revision"`
	}{id, roles, groups, p.Revision})
}
