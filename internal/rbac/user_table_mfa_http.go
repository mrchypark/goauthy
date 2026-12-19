package rbac

import (
	"net/http"
)

// UserTableUserMFA reads the MFA factors and recovery state of one table user.
func (h *Handler) UserTableUserMFA(w http.ResponseWriter, r *http.Request) {
	if !h.loginCollectionBoundary(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		h.methodNotAllowed(w)
		return
	}
	guard, ok := h.loginCollectionUserGuard(w, r)
	if !ok {
		return
	}
	status, err := h.loginCollections.ListUserMFAFactors(r.Context(), r.PathValue("collection_id"), r.PathValue("user_id"), guard)
	h.loginCollectionResponse(w, status, 0, http.StatusOK, err)
}

// UserTableUserMFAReset removes an account's factors and revokes its sessions.
func (h *Handler) UserTableUserMFAReset(w http.ResponseWriter, r *http.Request) {
	if !h.loginCollectionBoundary(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		h.methodNotAllowed(w)
		return
	}
	if !emptyBody(r) {
		h.badRequest(w)
		return
	}
	guard, ok := h.loginCollectionUserGuard(w, r)
	if !ok {
		return
	}
	status, err := h.loginCollections.AdminResetUserMFA(r.Context(), r.PathValue("collection_id"), r.PathValue("user_id"), guard)
	h.loginCollectionResponse(w, status, 0, http.StatusOK, err)
}
