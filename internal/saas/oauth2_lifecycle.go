package saas

import (
	"context"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

type OAuth2Status struct {
	RefreshStrategy  string   `json:"refresh_strategy,omitempty"`
	HasRefreshToken  bool     `json:"has_refresh_token"`
	RefreshAvailable bool     `json:"refresh_available"`
	TokenExpiresAt   int64    `json:"token_expires_at_unix_ms,omitempty"`
	RefreshExpiresAt int64    `json:"refresh_expires_at_unix_ms,omitempty"`
	Connected        bool     `json:"connected"`
	State            string   `json:"state"`
	Version          int64    `json:"version"`
	ProviderID       string   `json:"provider_id"`
	AccountID         string   `json:"account_id"`
	Scopes            []string `json:"scopes"`
	refreshRetryAfter int64
}

func (s *CredentialStore) OAuth2Status(ctx context.Context, owner, collection, connection string, authority func() (string, []any)) (OAuth2Status, error) {
	if ctx == nil || s == nil || s.db == nil || !validText(owner) || !validText(collection) || !validText(connection) {
		return OAuth2Status{}, ErrCredentialNotFound
	}
	g, ga, err := authorityGuard(authority)
	if err != nil {
		return OAuth2Status{}, err
	}
	q, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT c.owner_subject,c.collection_id,c.id,c.generation,COALESCE(x.provider_id,''),COALESCE(x.token_version,0),COALESCE(x.state,'draft'),x.credential,COALESCE(x.generation,''),x.refresh_claimed_at_unix_ms,CASE WHEN p.enabled=1 AND p.deleted=0 THEN CASE WHEN p.connector_json='' OR NOT json_valid(p.connector_json) THEN 'manual' WHEN json_extract(p.connector_json,'$.refresh.enabled')=0 THEN 'disabled' WHEN json_extract(p.connector_json,'$.refresh.strategy')='proactive' THEN 'proactive' WHEN json_extract(p.connector_json,'$.refresh.strategy')='on_demand' THEN 'on_demand' ELSE 'manual' END ELSE 'disabled' END,CASE WHEN p.enabled=1 AND p.deleted=0 AND p.connector_json!='' AND json_valid(p.connector_json) AND json_extract(p.connector_json,'$.refresh.enabled')=1 AND json_extract(p.connector_json,'$.refresh.token_rotation')='reusable' THEN 1 ELSE 0 END,COALESCE(x.refresh_retry_after_unix_ms,0) FROM auth_collection_connections c JOIN auth_collection_definitions d ON d.id=c.collection_id JOIN identity_users u ON u.subject=c.owner_subject LEFT JOIN saas_connection_credentials x ON x.connection_id=c.id LEFT JOIN saas_providers p ON p.id=x.provider_id WHERE c.owner_subject=? AND c.collection_id=? AND c.id=? AND d.auth_method='oauth2' AND u.disabled=0 AND (u.user_expires_at_unix_ms IS NULL OR u.user_expires_at_unix_ms > ?) AND (` + g + `)`, Args: append([]any{owner, collection, connection, s.now()}, ga...), Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return OAuth2Status{}, err
	}
	if len(q.Rows) != 1 || len(q.Rows[0]) != 13 {
		return OAuth2Status{}, ErrCredentialNotFound
	}
	row := q.Rows[0]
	bowner, ok := row[0].(string)
	if !ok {
		return OAuth2Status{}, errCredential
	}
	coll, ok := row[1].(string)
	if !ok {
		return OAuth2Status{}, errCredential
	}
	conn, ok := row[2].(string)
	if !ok {
		return OAuth2Status{}, errCredential
	}
	gen, ok := row[3].(string)
	if !ok {
		return OAuth2Status{}, errCredential
	}
	provider, ok := row[4].(string)
	if !ok {
		return OAuth2Status{}, errCredential
	}
	version, ok := row[5].(int64)
	if !ok {
		return OAuth2Status{}, errCredential
	}
	state, ok := row[6].(string)
	if !ok {
		return OAuth2Status{}, errCredential
	}
	status := OAuth2Status{State: state, Version: version, ProviderID: provider, Scopes: []string{}}
	if state != "draft" && state != "ready" && state != "refreshing" && state != "uncertain" && state != "revoked" {
		return OAuth2Status{}, errCredential
	}
	if version == 0 {
		return status, nil
	}
	credentialGeneration, ok := row[8].(string)
	if !ok {
		return OAuth2Status{}, errCredential
	}
	if credentialGeneration != gen && state == "revoked" {
		status.State = "reconnecting"
		return status, nil
	}
	env, ok := row[7].([]byte)
	if !ok {
		return OAuth2Status{}, errCredential
	}
	b := credentialBinding{Owner: bowner, CollectionID: coll, ConnectionID: conn, ProviderID: provider, Generation: gen, TokenVersion: version}
	value, err := openCredential(s.keys, b, env)
	if err != nil {
		return OAuth2Status{}, err
	}
	reusable, _ := row[11].(int64)
	if state == "refreshing" {
		claimedAt, hasClaimedAt := row[9].(int64)
		if !hasClaimedAt || claimedAt+refreshClaimLeaseMS <= s.now() {
			if reusable == 1 {
				state = "ready"
				status.State = "ready"
			} else {
				state = "uncertain"
				status.State = "uncertain"
			}
		}
	}
	status.refreshRetryAfter, _ = row[12].(int64)
	status.AccountID = value.AccountID
	status.Scopes = append([]string{}, value.Scopes...)
	status.Connected = state == "ready"
	status.RefreshStrategy, _ = row[10].(string)
	status.HasRefreshToken = value.RefreshToken != ""
	status.TokenExpiresAt = value.ExpiresAtUnixMS
	status.RefreshExpiresAt = value.RefreshExpiresAtUnixMS
	status.RefreshAvailable = status.RefreshStrategy != "disabled" && status.Connected && status.HasRefreshToken && (status.RefreshExpiresAt == 0 || status.RefreshExpiresAt > s.now())
	return status, nil
}

// PrepareOAuth2Reconnect preserves the connection ID and metadata. A new
// generation fences old callbacks/refreshes; the old revoked ciphertext remains
// until a new authorization atomically replaces it at the next token version.
func (s *CredentialStore) PrepareOAuth2Reconnect(ctx context.Context, owner, collection, connection string, expectedVersion int64, authority func() (string, []any)) (OAuth2Status, error) {
	if ctx == nil || s == nil || s.db == nil || !validText(owner) || !validText(collection) || !validText(connection) || expectedVersion < 1 || expectedVersion == 1<<63-1 {
		return OAuth2Status{}, ErrCredentialConflict
	}
	g, ga, err := authorityGuard(authority)
	if err != nil {
		return OAuth2Status{}, err
	}
	generation := randomCredentialClaim()
	if generation == "" {
		return OAuth2Status{}, errCredential
	}
	r, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "saas-oauth2-reconnect-" + generation, SQL: `UPDATE auth_collection_connections SET generation=?,revision=revision+1 WHERE id=? AND owner_subject=? AND collection_id=? AND revision<9223372036854775807 AND EXISTS(SELECT 1 FROM saas_connection_credentials x WHERE x.connection_id=auth_collection_connections.id AND x.owner_subject=auth_collection_connections.owner_subject AND x.collection_id=auth_collection_connections.collection_id AND x.generation=auth_collection_connections.generation AND x.token_version=? AND x.state='revoked') AND EXISTS(SELECT 1 FROM auth_collection_definitions d WHERE d.id=collection_id AND d.auth_method='oauth2' AND d.enabled=1 AND d.deleted=0) AND EXISTS(SELECT 1 FROM identity_users u WHERE u.subject=owner_subject AND u.disabled=0 AND (u.user_expires_at_unix_ms IS NULL OR u.user_expires_at_unix_ms>?)) AND (` + g + `)`, Args: append([]any{generation, connection, owner, collection, expectedVersion, s.now()}, ga...)})
	if err != nil {
		return OAuth2Status{}, err
	}
	if r.Status != "committed" || r.MutationReceipt.RowsAffected != 1 {
		return OAuth2Status{}, ErrCredentialConflict
	}
	return s.OAuth2Status(ctx, owner, collection, connection, authority)
}

// PrepareUncertainOAuth2Reconnect is the explicit owner recovery path for an
// unknown refresh outcome. It uses the current version as a fence, first
// revokes only an uncertain credential, then creates one new generation. A
// retry after an interrupted revoke can continue from revoked. Reconnecting
// is already prepared and is returned without another state transition.
func (s *CredentialStore) PrepareUncertainOAuth2Reconnect(ctx context.Context, owner, collection, connection, provider string, expectedVersion int64, authority func() (string, []any)) (OAuth2Status, error) {
	if !providerID(provider) || expectedVersion < 1 || expectedVersion == 1<<63-1 {
		return OAuth2Status{}, ErrCredentialConflict
	}
	status, err := s.OAuth2Status(ctx, owner, collection, connection, authority)
	if err != nil {
		return OAuth2Status{}, err
	}
	if status.Version != expectedVersion || status.ProviderID != provider {
		return OAuth2Status{}, ErrCredentialConflict
	}
	switch status.State {
	case "uncertain":
		if err := s.RevokeOAuth2(ctx, owner, collection, connection, expectedVersion, authority); err != nil {
			return OAuth2Status{}, err
		}
	case "revoked":
		// An earlier recovery attempt may have completed the safe revoke.
	case "reconnecting":
		return status, nil
	default:
		return OAuth2Status{}, ErrCredentialConflict
	}
	return s.PrepareOAuth2Reconnect(ctx, owner, collection, connection, expectedVersion, authority)
}

func (s *CredentialStore) RevokeOAuth2(ctx context.Context, owner, collection, connection string, expectedVersion int64, authority func() (string, []any)) error {
	if ctx == nil || s == nil || s.db == nil || !validText(owner) || !validText(collection) || !validText(connection) || expectedVersion < 1 {
		return ErrCredentialConflict
	}
	g, ga, err := authorityGuard(authority)
	if err != nil {
		return err
	}
	now := s.now()
	claim := randomCredentialClaim()
	if claim == "" {
		return errCredential
	}
	r, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "saas-oauth2-revoke-" + claim, SQL: `UPDATE saas_connection_credentials SET state='revoked',refresh_claim=NULL,refresh_claimed_at_unix_ms=NULL WHERE connection_id=? AND owner_subject=? AND collection_id=? AND generation=(SELECT generation FROM auth_collection_connections WHERE id=? AND owner_subject=? AND collection_id=?) AND token_version=? AND state IN ('ready','refreshing','uncertain') AND EXISTS (SELECT 1 FROM auth_collection_connections c JOIN auth_collection_definitions d ON d.id=c.collection_id JOIN identity_users u ON u.subject=c.owner_subject WHERE c.id=? AND c.owner_subject=? AND c.collection_id=? AND d.auth_method='oauth2' AND u.disabled=0 AND (u.user_expires_at_unix_ms IS NULL OR u.user_expires_at_unix_ms > ?) AND (` + g + `))`, Args: append([]any{connection, owner, collection, connection, owner, collection, expectedVersion, connection, owner, collection, now}, ga...)})
	if err != nil {
		return err
	}
	if r.Status != "committed" || r.MutationReceipt.RowsAffected != 1 {
		return ErrCredentialConflict
	}
	return nil
}
