package logincollection

import (
	"context"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func (s *Store) CreateOIDCAuthorization(ctx context.Context, authorization OIDCAuthorization) (string, error) {
	if !collectionIDPattern.MatchString(authorization.TableID) || len(authorization.BrowserBinding) != 43 || authorization.OriginalURL == "" {
		return "", ErrInvalid
	}
	token, digest, err := newToken()
	if err != nil {
		return "", err
	}
	now := s.now().UTC().UnixMilli()
	expires := authorization.ExpiresAt.UTC().UnixMilli()
	if expires <= now {
		return "", ErrInvalid
	}
	one := int64(1)
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: "ut-oidc-auth-" + randomID(),
		Statements: []rhiza.SQLStatement{
			{SQL: "DELETE FROM user_table_oidc_authorizations WHERE expires_at_unix_ms<=?", Args: []any{now}},
			{SQL: `INSERT INTO user_table_oidc_authorizations(token_digest,table_id,browser_binding,original_url,authenticated_session_digest,expires_at_unix_ms)
				VALUES(?,?,?,?,NULL,?)`, Args: []any{digest, authorization.TableID, authorization.BrowserBinding, authorization.OriginalURL, expires}, ExpectedRowsAffected: &one},
		},
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (s *Store) LoadOIDCAuthorization(ctx context.Context, token, tableID, binding string) (OIDCAuthorization, error) {
	digest, err := tokenDigest(token)
	if err != nil {
		return OIDCAuthorization{}, ErrUnauthorized
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: `SELECT original_url,authenticated_session_digest,expires_at_unix_ms FROM user_table_oidc_authorizations
			WHERE token_digest=? AND table_id=? AND browser_binding=? AND expires_at_unix_ms>?`,
		Args:        []any{digest, tableID, binding, s.now().UTC().UnixMilli()},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return OIDCAuthorization{}, err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 3 {
		return OIDCAuthorization{}, ErrUnauthorized
	}
	original, okURL := result.Rows[0][0].(string)
	expires, okExpiry := result.Rows[0][2].(int64)
	marker, okMarker := result.Rows[0][1].(string)
	if result.Rows[0][1] == nil {
		okMarker = true
	}
	if !okURL || !okMarker || !okExpiry {
		return OIDCAuthorization{}, ErrInvalid
	}
	return OIDCAuthorization{TableID: tableID, BrowserBinding: binding, OriginalURL: original, AuthenticatedSessionDigest: marker, ExpiresAt: time.UnixMilli(expires).UTC()}, nil
}

func (s *Store) MarkOIDCAuthorizationAuthenticated(ctx context.Context, token, tableID, browserBinding, sessionToken string) error {
	digest, err := tokenDigest(token)
	if err != nil {
		return ErrUnauthorized
	}
	if len(browserBinding) != 43 {
		return ErrUnauthorized
	}
	sessionDigest, err := tokenDigest(sessionToken)
	if err != nil {
		return ErrUnauthorized
	}
	one := int64(1)
	now := s.now().UTC().UnixMilli()
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "ut-oidc-auth-mark-" + randomID(), Statements: []rhiza.SQLStatement{{SQL: `UPDATE user_table_oidc_authorizations SET authenticated_session_digest=? WHERE token_digest=? AND table_id=? AND browser_binding=? AND expires_at_unix_ms>? AND EXISTS (SELECT 1 FROM login_collection_sessions s JOIN login_collection_users u ON u.id=s.user_id AND u.collection_id=s.collection_id JOIN login_collection_definitions d ON d.id=s.collection_id WHERE s.token_digest=? AND s.collection_id=? AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>? AND u.disabled=0 AND d.enabled=1)`, Args: []any{sessionDigest, digest, tableID, browserBinding, now, sessionDigest, tableID, now}, ExpectedRowsAffected: &one}}})
	if err != nil || result.RowsAffected != 1 {
		return ErrUnauthorized
	}
	return nil
}

func (s *Store) ConsumeOIDCAuthorization(ctx context.Context, token, tableID, binding string) (OIDCAuthorization, error) {
	authorization, err := s.LoadOIDCAuthorization(ctx, token, tableID, binding)
	if err != nil {
		return OIDCAuthorization{}, err
	}
	digest, _ := tokenDigest(token)
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: "user-table-oidc-consume-" + randomID(),
		SQL: `DELETE FROM user_table_oidc_authorizations
			WHERE token_digest=? AND table_id=? AND browser_binding=? AND expires_at_unix_ms>?`,
		Args: []any{digest, tableID, binding, s.now().UTC().UnixMilli()},
	})
	if err != nil {
		return OIDCAuthorization{}, err
	}
	if result.RowsAffected != 1 {
		return OIDCAuthorization{}, ErrUnauthorized
	}
	return authorization, nil
}

func (s *Store) OIDCTableSession(ctx context.Context, tableID, token string) (OIDCTableSession, error) {
	digest, err := tokenDigest(token)
	if err != nil {
		return OIDCTableSession{}, ErrUnauthorized
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: `SELECT u.id,s.created_at_unix_ms,s.auth_method
			FROM login_collection_sessions s
			JOIN login_collection_users u ON u.id=s.user_id AND u.collection_id=s.collection_id
			JOIN login_collection_definitions d ON d.id=s.collection_id
			WHERE s.token_digest=? AND s.collection_id=? AND s.revoked_at_unix_ms IS NULL
			  AND s.expires_at_unix_ms>? AND d.enabled=1 AND u.disabled=0`,
		Args:        []any{digest, tableID, s.now().UTC().UnixMilli()},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return OIDCTableSession{}, err
	}
	if len(result.Rows) != 1 {
		return OIDCTableSession{}, ErrUnauthorized
	}
	userID, okUser := result.Rows[0][0].(string)
	created, okTime := result.Rows[0][1].(int64)
	method, okMethod := result.Rows[0][2].(string)
	if !okUser || !okTime || !okMethod {
		return OIDCTableSession{}, ErrInvalid
	}
	return OIDCTableSession{UserID: userID, CreatedAt: time.UnixMilli(created).UTC(), ID: digest, Method: method}, nil
}
