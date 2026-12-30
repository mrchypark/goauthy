package saas

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

const connectionManagementOAuthTTLMS int64 = 5 * 60 * 1000

var ErrConnectionManagementOAuthBridge = errors.New("connection management OAuth bridge invalid")

type ConnectionManagementOAuthBridge struct {
	Owner, CollectionID, ConnectionID, ProviderID, Generation, ReturnURI, ReturnState, SessionDigest string
	ProviderRevision                                                                                 int64
}

func ValidConnectionManagementReturnURI(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && raw != "" && len(raw) <= 2048 && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == "" && !strings.ContainsAny(raw, "\r\n")
}

func validConnectionManagementReturnState(value string) bool {
	if len(value) < 32 || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func (s *CredentialStore) connectionManagementOAuthBridgePreflight(ctx context.Context, providers *ProviderStore, owner, collection, connection, provider, callback, returnURI, returnState string, authority func() (string, []any)) (Provider, string, func() (string, []any), error) {
	if s == nil || s.db == nil || !validText(owner) || !validText(collection) || !validText(connection) || !ValidConnectionManagementReturnURI(returnURI) || !validConnectionManagementReturnState(returnState) {
		return Provider{}, "", nil, ErrConnectionManagementOAuthBridge
	}
	p, guard, err := oauth2Provider(ctx, providers, provider, callback, authority)
	if err != nil {
		return Provider{}, "", nil, err
	}
	g, ga := guard()
	q, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT generation FROM auth_collection_connections WHERE id=? AND owner_subject=? AND collection_id=? AND EXISTS(SELECT 1 FROM auth_collection_definitions d WHERE d.id=collection_id AND d.enabled=1 AND d.deleted=0 AND d.auth_method='oauth2' AND EXISTS(SELECT 1 FROM json_each(d.providers_json) WHERE value=?)) AND (` + g + `)`, Args: append([]any{connection, owner, collection, provider}, ga...), Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(q.Rows) != 1 || len(q.Rows[0]) != 1 {
		if err != nil {
			return Provider{}, "", nil, err
		}
		return Provider{}, "", nil, ErrCredentialNotFound
	}
	generation, ok := q.Rows[0][0].(string)
	if !ok || !validText(generation) {
		return Provider{}, "", nil, ErrConnectionManagementOAuthBridge
	}
	return p, generation, guard, nil
}

// ValidateConnectionManagementOAuthBridge performs the non-mutating bridge
// preflight. Recovery callers use it before they change credential state.
func (s *CredentialStore) ValidateConnectionManagementOAuthBridge(ctx context.Context, providers *ProviderStore, owner, collection, connection, provider, callback, returnURI, returnState string, authority func() (string, []any)) error {
	_, _, _, err := s.connectionManagementOAuthBridgePreflight(ctx, providers, owner, collection, connection, provider, callback, returnURI, returnState, authority)
	return err
}

func (s *CredentialStore) CreateConnectionManagementOAuthBridge(ctx context.Context, providers *ProviderStore, owner, collection, connection, provider, callback, returnURI, returnState string, authority func() (string, []any)) (string, error) {
	p, generation, guard, err := s.connectionManagementOAuthBridgePreflight(ctx, providers, owner, collection, connection, provider, callback, returnURI, returnState, authority)
	if err != nil {
		return "", err
	}
	ticket := newAuthorizationProof().state
	now := s.now()
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "connection-management-oauth-prune-" + randomCredentialClaim(), SQL: `DELETE FROM connection_management_oauth_bridges WHERE expires_at_unix_ms<=? OR completed_at_unix_ms IS NOT NULL`, Args: []any{now}}); err != nil {
		return "", err
	}
	g, ga := guard()
	r, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "connection-management-oauth-create-" + randomCredentialClaim(), SQL: `INSERT INTO connection_management_oauth_bridges(ticket_digest,owner_subject,collection_id,connection_id,provider_id,connection_generation,provider_revision,return_uri,return_state,created_at_unix_ms,expires_at_unix_ms) SELECT ?,?,?,?,?,?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM connection_management_oauth_bridges WHERE expires_at_unix_ms>? AND completed_at_unix_ms IS NULL)<128 AND EXISTS(SELECT 1 FROM auth_collection_connections WHERE id=? AND owner_subject=? AND collection_id=? AND generation=?) AND EXISTS(SELECT 1 FROM saas_providers WHERE id=? AND revision=? AND enabled=1 AND deleted=0) AND (` + g + `)`, Args: append([]any{authorizationDigest(ticket), owner, collection, connection, provider, generation, p.Revision, returnURI, returnState, now, now + connectionManagementOAuthTTLMS, now, connection, owner, collection, generation, provider, p.Revision}, ga...)})
	if err != nil {
		return "", err
	}
	if r.Status != "committed" || r.MutationReceipt.RowsAffected != 1 {
		return "", ErrCredentialConflict
	}
	return ticket, nil
}

func (s *CredentialStore) ConsumeConnectionManagementOAuthBridge(ctx context.Context, ticket, owner, sessionDigest string, authority func() (string, []any)) (ConnectionManagementOAuthBridge, error) {
	if s == nil || s.db == nil || !validState(ticket) || !validText(owner) || !validAuthorizationDigest(sessionDigest) {
		return ConnectionManagementOAuthBridge{}, ErrConnectionManagementOAuthBridge
	}
	now := s.now()
	digest := authorizationDigest(ticket)
	q, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT owner_subject,collection_id,connection_id,provider_id,connection_generation,provider_revision,return_uri,return_state FROM connection_management_oauth_bridges WHERE ticket_digest=? AND owner_subject=? AND consumed_at_unix_ms IS NULL AND expires_at_unix_ms>?`, Args: []any{digest, owner, now}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return ConnectionManagementOAuthBridge{}, err
	}
	if len(q.Rows) != 1 || len(q.Rows[0]) != 8 {
		return ConnectionManagementOAuthBridge{}, ErrAuthorizationNotFound
	}
	b, ok := decodeConnectionManagementOAuthBridge(q.Rows[0])
	if !ok {
		return ConnectionManagementOAuthBridge{}, ErrConnectionManagementOAuthBridge
	}
	g, ga, err := authorityGuard(authority)
	if err != nil {
		return ConnectionManagementOAuthBridge{}, err
	}
	r, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "connection-management-oauth-consume-" + randomCredentialClaim(), SQL: `UPDATE connection_management_oauth_bridges SET consumed_at_unix_ms=?,session_digest=? WHERE ticket_digest=? AND owner_subject=? AND consumed_at_unix_ms IS NULL AND expires_at_unix_ms>? AND EXISTS(SELECT 1 FROM auth_collection_connections WHERE id=? AND owner_subject=? AND collection_id=? AND generation=?) AND EXISTS(SELECT 1 FROM saas_providers WHERE id=? AND revision=? AND enabled=1 AND deleted=0) AND (` + g + `)`, Args: append([]any{now, sessionDigest, digest, owner, now, b.ConnectionID, owner, b.CollectionID, b.Generation, b.ProviderID, b.ProviderRevision}, ga...)})
	if err != nil {
		return ConnectionManagementOAuthBridge{}, err
	}
	if r.Status != "committed" || r.MutationReceipt.RowsAffected != 1 {
		return ConnectionManagementOAuthBridge{}, ErrAuthorizationNotFound
	}
	b.SessionDigest = sessionDigest
	return b, nil
}

func (s *CredentialStore) LinkConnectionManagementOAuthBridge(ctx context.Context, ticket, state string) error {
	if s == nil || s.db == nil || !validState(ticket) || !validState(state) {
		return ErrConnectionManagementOAuthBridge
	}
	now := s.now()
	r, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "connection-management-oauth-link-" + randomCredentialClaim(), SQL: `UPDATE connection_management_oauth_bridges SET oauth_state_digest=? WHERE ticket_digest=? AND oauth_state_digest IS NULL AND consumed_at_unix_ms IS NOT NULL AND expires_at_unix_ms>?`, Args: []any{authorizationDigest(state), authorizationDigest(ticket), now}})
	if err != nil {
		return err
	}
	if r.Status != "committed" || r.MutationReceipt.RowsAffected != 1 {
		return ErrAuthorizationNotFound
	}
	return nil
}

func (s *CredentialStore) ConnectionManagementOAuthBridgeByState(ctx context.Context, state, provider string) (ConnectionManagementOAuthBridge, error) {
	if s == nil || s.db == nil || !validState(state) || !providerID(provider) {
		return ConnectionManagementOAuthBridge{}, ErrConnectionManagementOAuthBridge
	}
	q, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT owner_subject,collection_id,connection_id,provider_id,connection_generation,provider_revision,return_uri,return_state,COALESCE(session_digest,'') FROM connection_management_oauth_bridges WHERE oauth_state_digest=? AND provider_id=? AND completed_at_unix_ms IS NULL AND expires_at_unix_ms>?`, Args: []any{authorizationDigest(state), provider, s.now()}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return ConnectionManagementOAuthBridge{}, err
	}
	if len(q.Rows) != 1 || len(q.Rows[0]) != 9 {
		return ConnectionManagementOAuthBridge{}, ErrAuthorizationNotFound
	}
	bridge, ok := decodeConnectionManagementOAuthBridge(q.Rows[0])
	if !ok {
		return ConnectionManagementOAuthBridge{}, ErrConnectionManagementOAuthBridge
	}
	return bridge, nil
}

func (s *CredentialStore) CompleteConnectionManagementOAuthBridge(ctx context.Context, state, provider, owner, sessionDigest string) (ConnectionManagementOAuthBridge, error) {
	bridge, err := s.ConnectionManagementOAuthBridgeByState(ctx, state, provider)
	if err != nil {
		return ConnectionManagementOAuthBridge{}, err
	}
	if bridge.Owner != owner || bridge.SessionDigest != sessionDigest {
		return ConnectionManagementOAuthBridge{}, ErrAuthorizationNotFound
	}
	r, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "connection-management-oauth-complete-" + randomCredentialClaim(), SQL: `UPDATE connection_management_oauth_bridges SET completed_at_unix_ms=? WHERE oauth_state_digest=? AND provider_id=? AND owner_subject=? AND session_digest=? AND completed_at_unix_ms IS NULL AND expires_at_unix_ms>?`, Args: []any{s.now(), authorizationDigest(state), provider, owner, sessionDigest, s.now()}})
	if err != nil {
		return ConnectionManagementOAuthBridge{}, err
	}
	if r.Status != "committed" || r.MutationReceipt.RowsAffected != 1 {
		return ConnectionManagementOAuthBridge{}, ErrAuthorizationNotFound
	}
	return bridge, nil
}

func decodeConnectionManagementOAuthBridge(row []any) (ConnectionManagementOAuthBridge, bool) {
	if len(row) != 8 && len(row) != 9 {
		return ConnectionManagementOAuthBridge{}, false
	}
	b := ConnectionManagementOAuthBridge{}
	var ok bool
	b.Owner, ok = row[0].(string)
	if !ok {
		return b, false
	}
	b.CollectionID, ok = row[1].(string)
	if !ok {
		return b, false
	}
	b.ConnectionID, ok = row[2].(string)
	if !ok {
		return b, false
	}
	b.ProviderID, ok = row[3].(string)
	if !ok {
		return b, false
	}
	b.Generation, ok = row[4].(string)
	if !ok {
		return b, false
	}
	b.ProviderRevision, ok = row[5].(int64)
	if !ok {
		return b, false
	}
	b.ReturnURI, ok = row[6].(string)
	if !ok {
		return b, false
	}
	b.ReturnState, ok = row[7].(string)
	if !ok {
		return b, false
	}
	if len(row) == 9 {
		b.SessionDigest, ok = row[8].(string)
		if !ok {
			return b, false
		}
	}
	return b, validText(b.Owner) && validText(b.CollectionID) && validText(b.ConnectionID) && providerID(b.ProviderID) && validText(b.Generation) && b.ProviderRevision > 0 && ValidConnectionManagementReturnURI(b.ReturnURI) && validConnectionManagementReturnState(b.ReturnState)
}
