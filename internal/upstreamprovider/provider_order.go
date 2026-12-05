package upstreamprovider

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	strictjson "github.com/go-json-experiment/json"
	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/rhiza"
)

var ErrProviderOrderConflict = errors.New("Provider list changed. Reload before saving the order.")

func validProviderOrder(ids []string) bool {
	if len(ids) == 0 || len(ids) > 1000 {
		return false
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if len(id) != 24 || seen[id] {
			return false
		}
		for _, c := range id {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
				return false
			}
		}
		seen[id] = true
	}
	return true
}

// OrderAuthorized replaces display order only when the submitted provider set
// still matches the registry. Credentials and runtime versions remain intact.
func (s *RegistryStore) OrderAuthorized(ctx context.Context, ids []string, requestID string, keys *apikey.Store, principal *apikey.Principal) error {
	if s == nil || s.db == nil || keys == nil || requestID == "" || !validProviderOrder(ids) {
		return ErrInvalidConfig
	}
	body, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	response, authorized, err := keys.RunMutation(ctx, principal, authProvidersGroup, apikey.Update, requestID, []rhiza.SQLStatement{{
		SQL: `WITH desired AS (SELECT value AS provider_id, CAST(key AS INTEGER) AS position FROM json_each(?))
 INSERT INTO auth_provider_display_order(provider_id,position)
 SELECT d.provider_id,d.position FROM desired d
 WHERE (SELECT COUNT(*) FROM auth_providers)=?
 AND NOT EXISTS (SELECT 1 FROM desired x LEFT JOIN auth_providers p ON p.id=x.provider_id WHERE p.id IS NULL)
 AND ` + apikey.GuardExistsSQL() + `
 ON CONFLICT(provider_id) DO UPDATE SET position=excluded.position`,
		Args: []any{string(body), len(ids), requestID},
	}})
	if err != nil {
		return err
	}
	if !authorized {
		return apikey.ErrForbidden
	}
	if response.RowsAffected < int64(len(ids)+2) {
		return ErrProviderOrderConflict
	}
	return nil
}

func (h *RegistryHandler) OrderProviders(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", http.MethodPut)
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	principal, ok := h.authorize(w, r, apikey.Update)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	var req struct {
		IDs []string `json:"ids"`
	}
	if err != nil || strictjson.Unmarshal(body, &req, strictjson.RejectUnknownMembers(true)) != nil || !validProviderOrder(req.IDs) {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	requestID, err := providerMutationRequestID("order", "providers")
	if err != nil {
		http.Error(w, "Service Unavailable", 503)
		return
	}
	err = h.store.OrderAuthorized(r.Context(), req.IDs, requestID, h.keys, principal)
	if errors.Is(err, ErrProviderOrderConflict) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if errors.Is(err, apikey.ErrForbidden) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
