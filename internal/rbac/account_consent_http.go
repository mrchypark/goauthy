package rbac

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/mrchypark/goauthy/internal/oauth"
)

// consentGrantStore is the durable per-subject consent surface exposed by the
// OAuth server. The account route reads and revokes only the current subject.
type consentGrantStore interface {
	ListConsentGrants(context.Context, string) ([]oauth.ConsentGrant, error)
	RevokeConsent(context.Context, string, string) error
}

// SetConsentGrants attaches the OAuth consent store to the account routes.
func (h *Handler) SetConsentGrants(store consentGrantStore) { h.consentGrants = store }

// AccountConsentGrants serves the authenticated owner's stored approvals.
// Other subjects need a separate administrator contract and are unavailable.
func (h *Handler) AccountConsentGrants(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	if h.consentGrants == nil || r.URL.RawQuery != "" || h.crossSite(r) {
		h.genericUnauthorized(w)
		return
	}
	id := r.PathValue("id")
	if r.Method == http.MethodGet && id != "" {
		h.methodNotAllowed(w)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodDelete {
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodDelete)
		h.methodNotAllowed(w)
		return
	}
	if r.Body != nil {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1))
		if err != nil || len(body) != 0 {
			h.badRequest(w)
			return
		}
	}
	owner, _, ok := h.authConnectionSubject(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		grants, err := h.consentGrants.ListConsentGrants(r.Context(), owner)
		if err != nil {
			h.unavailable(w)
			return
		}
		items := make([]map[string]any, 0, len(grants))
		for _, grant := range grants {
			items = append(items, map[string]any{
				"client_id": grant.ClientID, "scopes": grant.Scopes,
				"granted_at_unix_ms": grant.GrantedAt.UnixMilli(), "updated_at_unix_ms": grant.UpdatedAt.UnixMilli(),
			})
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(items)
		return
	}
	if id == "" {
		h.error(w, http.StatusNotFound, "Not found")
		return
	}
	if err := h.consentGrants.RevokeConsent(r.Context(), owner, id); err != nil {
		if errors.Is(err, oauth.ErrConsentInvalid) {
			h.error(w, http.StatusNotFound, "Not found")
			return
		}
		h.unavailable(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
