package logincollection

import (
	"net/http"
	"time"
)

func selfSessionGuard(collectionID, userID, digest string, now func() time.Time) func() (string, []any) {
	return func() (string, []any) {
		return `EXISTS(SELECT 1 FROM login_collection_sessions s
			JOIN login_collection_users u ON u.id=s.user_id AND u.collection_id=s.collection_id
			JOIN login_collection_definitions d ON d.id=s.collection_id
			WHERE s.token_digest=? AND s.collection_id=? AND s.user_id=?
			AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>?
			AND u.disabled=0 AND d.enabled=1)`, []any{digest, collectionID, userID, now().UTC().UnixMilli()}
	}
}

// ChangePasswordAPI rotates the signed-in account password. The account must
// prove the current password, or hold a fresh reauthentication proof when no
// local password exists.
func (h *Handler) ChangePasswordAPI(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	collectionID := r.PathValue("collection")
	user, digest, ok := h.authenticatedWebAuthnUser(w, r, collectionID)
	if !ok || !h.allowAttempt(w, r, false, true) {
		return
	}
	var in struct {
		CurrentPassword         string `json:"current_password"`
		NewPassword             string `json:"new_password"`
		NewPasswordConfirmation string `json:"new_password_confirmation"`
	}
	if err := decodeJSON(w, r, &in); err != nil || in.NewPassword != in.NewPasswordConfirmation {
		h.writeStoreError(w, ErrInvalid)
		return
	}
	if err := h.store.ChangePassword(r.Context(), collectionID, user.ID, digest, in.CurrentPassword, in.NewPassword); err != nil {
		h.writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// SessionsAPI lists or revokes the signed-in account sessions.
func (h *Handler) SessionsAPI(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	collectionID := r.PathValue("collection")
	user, digest, ok := h.authenticatedWebAuthnUser(w, r, collectionID)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		sessions, err := h.store.ListUserSessions(r.Context(), collectionID, user.ID, nil)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		for i := range sessions {
			sessions[i].Current = sessions[i].ID == digest
		}
		h.writeJSON(w, http.StatusOK, sessions)
	case http.MethodDelete:
		if _, err := h.store.RevokeUserSessions(r.Context(), collectionID, user.ID, digest, selfSessionGuard(collectionID, user.ID, digest, h.store.now)); err != nil {
			h.writeStoreError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		methodNotAllowed(w, http.MethodGet+", "+http.MethodDelete)
	}
}

// SessionAPI revokes one session owned by the signed-in account.
func (h *Handler) SessionAPI(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	if r.Method != http.MethodDelete {
		methodNotAllowed(w, http.MethodDelete)
		return
	}
	collectionID := r.PathValue("collection")
	user, digest, ok := h.authenticatedWebAuthnUser(w, r, collectionID)
	if !ok {
		return
	}
	if err := h.store.RevokeUserSession(r.Context(), collectionID, user.ID, r.PathValue("session_id"), selfSessionGuard(collectionID, user.ID, digest, h.store.now)); err != nil {
		h.writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// RevokeSessionPage signs out one session from the account page.
func (h *Handler) RevokeSessionPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	collectionID := r.PathValue("collection")
	d, err := h.store.PublicDefinition(r.Context(), collectionID)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "User table not found", nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil || !h.validCSRF(r, collectionID) {
		h.renderError(w, r, http.StatusForbidden, "Invalid request", &d)
		return
	}
	cookie, err := r.Cookie(h.sessionCookieName(collectionID))
	if err != nil {
		h.redirect(w, r, h.basePath(collectionID)+"/login")
		return
	}
	user, err := h.store.UserForToken(r.Context(), collectionID, cookie.Value)
	if err != nil {
		h.clearSessionCookie(w, collectionID)
		h.redirect(w, r, h.basePath(collectionID)+"/login")
		return
	}
	digest, err := tokenDigest(cookie.Value)
	if err != nil {
		h.redirect(w, r, h.basePath(collectionID)+"/login")
		return
	}
	target := r.PathValue("session_id")
	if err := h.store.RevokeUserSession(r.Context(), collectionID, user.ID, target, selfSessionGuard(collectionID, user.ID, digest, h.store.now)); err != nil && err != ErrNotFound {
		h.redirect(w, r, h.basePath(collectionID)+"/account?error=sessions")
		return
	}
	if target == digest {
		h.clearSessionCookie(w, collectionID)
		h.redirect(w, r, h.basePath(collectionID)+"/login")
		return
	}
	h.redirect(w, r, h.basePath(collectionID)+"/account?notice=sessions")
}
