package rbac

import (
	"net/http"

	"github.com/mrchypark/goauthy/internal/logincollection"
)

type adminUserRequest struct {
	Identifier    string         `json:"identifier"`
	Password      string         `json:"password"`
	Fields        map[string]any `json:"fields"`
	Disabled      bool           `json:"disabled"`
	EmailVerified bool           `json:"email_verified"`
}

type adminUserUpdateRequest struct {
	Identifier    *string         `json:"identifier"`
	Fields        *map[string]any `json:"fields"`
	Disabled      *bool           `json:"disabled"`
	EmailVerified *bool           `json:"email_verified"`
}

func (h *Handler) loginCollectionUserGuard(w http.ResponseWriter, r *http.Request) (func() (string, []any), bool) {
	access, ok := h.userTableActor(w, r, r.PathValue("collection_id"), r.Method != http.MethodGet)
	if !ok {
		return nil, false
	}
	return access.guard, true
}

// LoginCollectionUserCreate adds an account without the public registration
// policy. The caller must already be authorized for the table.
func (h *Handler) LoginCollectionUserCreate(w http.ResponseWriter, r *http.Request) {
	if !h.loginCollectionBoundary(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		h.methodNotAllowed(w)
		return
	}
	collectionID := r.PathValue("collection_id")
	access, ok := h.userTableActor(w, r, collectionID, true)
	if !ok {
		return
	}
	var in adminUserRequest
	if err := decodeJSON(r, &in, map[string]bool{"identifier": true, "password": true, "fields": true, "disabled": true, "email_verified": true}, []string{"identifier"}, nil); err != nil {
		access.logMutation(collectionID, r.Method, r.URL.Path, "bad_request")
		h.badRequest(w)
		return
	}
	user, err := h.loginCollections.CreateUser(r.Context(), collectionID, logincollection.AdminUserInput{
		Identifier: in.Identifier, Password: in.Password, Fields: in.Fields, Disabled: in.Disabled, EmailVerified: in.EmailVerified,
	}, access.guard)
	access.logMutation(collectionID, r.Method, r.URL.Path, outcomeLabel(err))
	h.loginCollectionResponse(w, user, 0, http.StatusCreated, err)
}

// LoginCollectionUser reads, replaces, or deletes one account.
func (h *Handler) LoginCollectionUser(w http.ResponseWriter, r *http.Request) {
	if !h.loginCollectionBoundary(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPut && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "GET, PUT, DELETE")
		h.methodNotAllowed(w)
		return
	}
	collectionID, userID := r.PathValue("collection_id"), r.PathValue("user_id")
	access, ok := h.userTableActor(w, r, collectionID, r.Method != http.MethodGet)
	if !ok {
		return
	}
	guard := access.guard
	switch r.Method {
	case http.MethodGet:
		user, err := h.loginCollections.AdminUser(r.Context(), collectionID, userID, guard)
		h.loginCollectionResponse(w, user, 0, http.StatusOK, err)
	case http.MethodPut:
		var in adminUserUpdateRequest
		if err := decodeJSON(r, &in, map[string]bool{"identifier": true, "fields": true, "disabled": true, "email_verified": true}, nil, nil); err != nil {
			access.logMutation(collectionID, r.Method, r.URL.Path, "bad_request")
			h.badRequest(w)
			return
		}
		user, err := h.loginCollections.UpdateUser(r.Context(), collectionID, userID, logincollection.AdminUserUpdate{
			Identifier: in.Identifier, Fields: in.Fields, Disabled: in.Disabled, EmailVerified: in.EmailVerified,
		}, guard)
		access.logMutation(collectionID, r.Method, r.URL.Path, outcomeLabel(err))
		h.loginCollectionResponse(w, user, 0, http.StatusOK, err)
	default:
		if !emptyBody(r) {
			access.logMutation(collectionID, r.Method, r.URL.Path, "bad_request")
			h.badRequest(w)
			return
		}
		err := h.loginCollections.DeleteUser(r.Context(), collectionID, userID, guard)
		access.logMutation(collectionID, r.Method, r.URL.Path, outcomeLabel(err))
		h.loginCollectionResponse(w, nil, 0, http.StatusNoContent, err)
	}
}

// LoginCollectionUserPassword replaces an account password without the
// previous one. It also revokes the account's sessions.
func (h *Handler) LoginCollectionUserPassword(w http.ResponseWriter, r *http.Request) {
	if !h.loginCollectionBoundary(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		h.methodNotAllowed(w)
		return
	}
	collectionID, userID := r.PathValue("collection_id"), r.PathValue("user_id")
	access, ok := h.userTableActor(w, r, collectionID, true)
	if !ok {
		return
	}
	var in struct {
		Password             string `json:"password"`
		PasswordConfirmation string `json:"password_confirmation"`
	}
	if err := decodeJSON(r, &in, map[string]bool{"password": true, "password_confirmation": true}, []string{"password", "password_confirmation"}, nil); err != nil || in.Password != in.PasswordConfirmation {
		access.logMutation(collectionID, r.Method, r.URL.Path, "bad_request")
		h.badRequest(w)
		return
	}
	err := h.loginCollections.ResetPassword(r.Context(), collectionID, userID, in.Password, access.guard)
	access.logMutation(collectionID, r.Method, r.URL.Path, outcomeLabel(err))
	h.loginCollectionResponse(w, nil, 0, http.StatusNoContent, err)
}

// LoginCollectionUserSessions lists or revokes every active session for an
// account.
func (h *Handler) LoginCollectionUserSessions(w http.ResponseWriter, r *http.Request) {
	if !h.loginCollectionBoundary(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "GET, DELETE")
		h.methodNotAllowed(w)
		return
	}
	collectionID, userID := r.PathValue("collection_id"), r.PathValue("user_id")
	access, ok := h.userTableActor(w, r, collectionID, r.Method != http.MethodGet)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		sessions, err := h.loginCollections.ListUserSessions(r.Context(), collectionID, userID, access.guard)
		h.loginCollectionResponse(w, sessions, 0, http.StatusOK, err)
		return
	}
	if !emptyBody(r) {
		access.logMutation(collectionID, r.Method, r.URL.Path, "bad_request")
		h.badRequest(w)
		return
	}
	_, err := h.loginCollections.RevokeUserSessions(r.Context(), collectionID, userID, "", access.guard)
	access.logMutation(collectionID, r.Method, r.URL.Path, outcomeLabel(err))
	h.loginCollectionResponse(w, nil, 0, http.StatusNoContent, err)
}

// LoginCollectionUserSession revokes one session by its opaque identifier.
func (h *Handler) LoginCollectionUserSession(w http.ResponseWriter, r *http.Request) {
	if !h.loginCollectionBoundary(w, r) {
		return
	}
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", "DELETE")
		h.methodNotAllowed(w)
		return
	}
	collectionID, userID, sessionID := r.PathValue("collection_id"), r.PathValue("user_id"), r.PathValue("session_id")
	access, ok := h.userTableActor(w, r, collectionID, true)
	if !ok {
		return
	}
	if !emptyBody(r) {
		access.logMutation(collectionID, r.Method, r.URL.Path, "bad_request")
		h.badRequest(w)
		return
	}
	err := h.loginCollections.RevokeUserSession(r.Context(), collectionID, userID, sessionID, access.guard)
	access.logMutation(collectionID, r.Method, r.URL.Path, outcomeLabel(err))
	h.loginCollectionResponse(w, nil, 0, http.StatusNoContent, err)
}

func outcomeLabel(err error) string {
	if err == nil {
		return "ok"
	}
	return "error"
}
