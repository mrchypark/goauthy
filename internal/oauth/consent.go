package oauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/ory/fosite"
)

// Consent errors. Callers may treat ErrConsentConflict as a retryable
// concurrent update and any other error as unavailable.
var (
	ErrConsentInvalid   = errors.New("invalid consent grant")
	ErrConsentConflict  = errors.New("consent grant conflict")
	ErrConsentNotStored = errors.New("consent grant not stored")
)

const (
	maxConsentScopes    = 64
	maxConsentScopeSize = 256
)

// ConsentGrant is one durable approval by a subject for a client. Scopes is
// the accumulated approved set; later approvals only add scopes.
type ConsentGrant struct {
	Subject   string
	ClientID  string
	Scopes    []string
	GrantedAt time.Time
	UpdatedAt time.Time
}

// SetConsentClients configures the clients that require a stored consent
// grant before an authorization code or refresh token is issued. An empty list
// disables consent enforcement unless the request uses prompt=consent.
func (s *Server) SetConsentClients(ids []string) error {
	set := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if !clientIDPattern.MatchString(id) {
			return ErrConsentInvalid
		}
		set[id] = struct{}{}
	}
	s.consentClients = set
	return nil
}

// ConsentRequired reports whether the client must hold a consent grant for
// its granted scopes. An empty configuration imposes no requirement.
func (s *Server) ConsentRequired(clientID string) bool {
	if s == nil || s.store == nil || clientID == "" {
		return false
	}
	_, ok := s.consentClients[clientID]
	return ok
}

// ConsentCovers reports whether a stored grant includes every requested
// scope. An empty request is always covered.
func (s *Server) ConsentCovers(ctx context.Context, subject, clientID string, scopes []string) (bool, error) {
	if s == nil || s.store == nil {
		return false, ErrConsentInvalid
	}
	return s.store.consentCovers(ctx, subject, clientID, scopes)
}

// GrantConsent records approval of the scope set. Existing scopes remain
// approved; the new set is the union with the stored set.
func (s *Server) GrantConsent(ctx context.Context, subject, clientID string, scopes []string) error {
	if s == nil || s.store == nil {
		return ErrConsentInvalid
	}
	return s.store.grantConsent(ctx, subject, clientID, scopes)
}

// RevokeConsent removes the stored approval. It is idempotent.
func (s *Server) RevokeConsent(ctx context.Context, subject, clientID string) error {
	if s == nil || s.store == nil {
		return ErrConsentInvalid
	}
	return s.store.revokeConsent(ctx, subject, clientID)
}

// ListConsentGrants returns the subject's stored approvals ordered by client.
func (s *Server) ListConsentGrants(ctx context.Context, subject string) ([]ConsentGrant, error) {
	if s == nil || s.store == nil {
		return nil, ErrConsentInvalid
	}
	return s.store.listConsentGrants(ctx, subject)
}

// WriteAuthorizationDenied completes the pending authorization request with
// access_denied. The login layer calls it when the user rejects consent.
func (s *Server) WriteAuthorizationDenied(w http.ResponseWriter, r *http.Request) {
	w = s.AuthorizationResponseWriter(w)
	authorizeRequest, err := s.parseAuthorizationRequest(r)
	if err != nil {
		s.provider.WriteAuthorizeError(r.Context(), w, authorizeRequest, err)
		return
	}
	s.provider.WriteAuthorizeError(r.Context(), w, authorizeRequest, fosite.ErrAccessDenied.WithHint("The user denied the consent request."))
}

// WriteConsentRequired completes a prompt=none authorization request with the
// OIDC consent_required error when no stored grant covers the request.
func (s *Server) WriteConsentRequired(w http.ResponseWriter, r *http.Request) {
	w = s.AuthorizationResponseWriter(w)
	authorizeRequest, err := s.parseAuthorizationRequest(r)
	if err != nil {
		s.provider.WriteAuthorizeError(r.Context(), w, authorizeRequest, err)
		return
	}
	s.provider.WriteAuthorizeError(r.Context(), w, authorizeRequest, errConsentRequired)
}

var errConsentRequired = &fosite.RFC6749Error{
	ErrorField:       "consent_required",
	DescriptionField: "The authorization server requires user consent.",
	CodeField:        http.StatusBadRequest,
}

func normalizeConsentScopes(scopes []string) ([]string, error) {
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		scope = strings.TrimSpace(scope)
		if scope == "" {
			continue
		}
		if len(scope) > maxConsentScopeSize {
			return nil, ErrConsentInvalid
		}
		if _, ok := seen[scope]; ok {
			continue
		}
		seen[scope] = struct{}{}
		out = append(out, scope)
	}
	if len(out) > maxConsentScopes {
		return nil, ErrConsentInvalid
	}
	sort.Strings(out)
	return out, nil
}

func consentScopeSet(scopes []string) map[string]struct{} {
	set := make(map[string]struct{}, len(scopes))
	for _, scope := range scopes {
		set[scope] = struct{}{}
	}
	return set
}

func consentCovers(granted, requested []string) bool {
	set := consentScopeSet(granted)
	for _, scope := range requested {
		if scope == "" {
			continue
		}
		if _, ok := set[scope]; !ok {
			return false
		}
	}
	return true
}

func consentUnion(current, added []string) []string {
	set := consentScopeSet(current)
	for _, scope := range added {
		set[scope] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for scope := range set {
		out = append(out, scope)
	}
	sort.Strings(out)
	return out
}

func consentRequestID(prefix string) string {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return ""
	}
	return prefix + base64.RawURLEncoding.EncodeToString(raw)
}

func (s *Store) loadConsent(ctx context.Context, subject, clientID string) (ConsentGrant, bool, error) {
	r, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:         `SELECT scopes_json,granted_at_unix_ms,updated_at_unix_ms FROM oauth_consent_grants WHERE subject=? AND client_id=?`,
		Args:        []any{subject, clientID},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return ConsentGrant{}, false, err
	}
	if len(r.Rows) == 0 {
		return ConsentGrant{}, false, nil
	}
	if len(r.Rows) != 1 || len(r.Rows[0]) != 3 {
		return ConsentGrant{}, false, errors.New("invalid consent row")
	}
	raw, ok := r.Rows[0][0].(string)
	if !ok {
		if bytes, isBytes := r.Rows[0][0].([]byte); isBytes {
			raw, ok = string(bytes), true
		}
	}
	if !ok {
		return ConsentGrant{}, false, errors.New("invalid consent scopes")
	}
	var scopes []string
	if err := json.Unmarshal([]byte(raw), &scopes); err != nil {
		return ConsentGrant{}, false, err
	}
	grantedAt, _ := r.Rows[0][1].(int64)
	updatedAt, _ := r.Rows[0][2].(int64)
	return ConsentGrant{Subject: subject, ClientID: clientID, Scopes: scopes, GrantedAt: time.UnixMilli(grantedAt).UTC(), UpdatedAt: time.UnixMilli(updatedAt).UTC()}, true, nil
}

func (s *Store) consentCovers(ctx context.Context, subject, clientID string, scopes []string) (bool, error) {
	requested, err := normalizeConsentScopes(scopes)
	if err != nil {
		return false, err
	}
	grant, found, err := s.loadConsent(ctx, subject, clientID)
	if err != nil || !found {
		return false, err
	}
	return consentCovers(grant.Scopes, requested), nil
}

func (s *Store) grantConsent(ctx context.Context, subject, clientID string, scopes []string) error {
	if subject == "" || !clientIDPattern.MatchString(clientID) {
		return ErrConsentInvalid
	}
	requested, err := normalizeConsentScopes(scopes)
	if err != nil {
		return err
	}
	for attempt := 0; attempt < 3; attempt++ {
		current, found, err := s.loadConsent(ctx, subject, clientID)
		if err != nil {
			return err
		}
		next := consentUnion(current.Scopes, requested)
		if found && len(next) == len(current.Scopes) {
			return nil
		}
		encoded, err := json.Marshal(next)
		if err != nil {
			return ErrConsentInvalid
		}
		now := s.now().UTC().UnixMilli()
		var response rhiza.ExecuteResponse
		if found {
			response, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
				RequestID: consentRequestID("oauth-consent-update-"),
				SQL:       `UPDATE oauth_consent_grants SET scopes_json=?,updated_at_unix_ms=? WHERE subject=? AND client_id=? AND updated_at_unix_ms=?`,
				Args:      []any{string(encoded), now, subject, clientID, current.UpdatedAt.UnixMilli()},
			})
		} else {
			response, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
				RequestID: consentRequestID("oauth-consent-insert-"),
				SQL:       `INSERT INTO oauth_consent_grants(subject,client_id,scopes_json,granted_at_unix_ms,updated_at_unix_ms) VALUES(?,?,?,?,?) ON CONFLICT(subject,client_id) DO NOTHING`,
				Args:      []any{subject, clientID, string(encoded), now, now},
			})
		}
		if err != nil {
			return err
		}
		if response.MutationReceipt.RowsAffected == 1 {
			return nil
		}
	}
	return ErrConsentConflict
}

func (s *Store) revokeConsent(ctx context.Context, subject, clientID string) error {
	if subject == "" || !clientIDPattern.MatchString(clientID) {
		return ErrConsentInvalid
	}
	_, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: consentRequestID("oauth-consent-revoke-"),
		SQL:       `DELETE FROM oauth_consent_grants WHERE subject=? AND client_id=?`,
		Args:      []any{subject, clientID},
	})
	return err
}

func (s *Store) listConsentGrants(ctx context.Context, subject string) ([]ConsentGrant, error) {
	if subject == "" {
		return nil, ErrConsentInvalid
	}
	r, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:         `SELECT client_id,scopes_json,granted_at_unix_ms,updated_at_unix_ms FROM oauth_consent_grants WHERE subject=? ORDER BY client_id LIMIT 64`,
		Args:        []any{subject},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return nil, err
	}
	grant := make([]ConsentGrant, 0, len(r.Rows))
	for _, row := range r.Rows {
		if len(row) != 4 {
			return nil, errors.New("invalid consent row")
		}
		clientID, ok := row[0].(string)
		if !ok {
			return nil, errors.New("invalid consent client")
		}
		raw, ok := row[1].(string)
		if !ok {
			if bytes, isBytes := row[1].([]byte); isBytes {
				raw, ok = string(bytes), true
			}
		}
		if !ok {
			return nil, errors.New("invalid consent scopes")
		}
		var scopes []string
		if err := json.Unmarshal([]byte(raw), &scopes); err != nil {
			return nil, err
		}
		grantedAt, _ := row[2].(int64)
		updatedAt, _ := row[3].(int64)
		grant = append(grant, ConsentGrant{Subject: subject, ClientID: clientID, Scopes: scopes, GrantedAt: time.UnixMilli(grantedAt).UTC(), UpdatedAt: time.UnixMilli(updatedAt).UTC()})
	}
	return grant, nil
}
