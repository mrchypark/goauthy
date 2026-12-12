package oauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/ory/fosite"
)

const AdminUserTableID = "_admin"

var serviceTableID = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)
var serviceAccountID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// UserTableSubject forms the public OIDC subject of a table-local account.
func UserTableSubject(tableID, userID string) string {
	return "ut:" + tableID + ":" + userID
}

func clientUserTable(client fosite.Client) string {
	if managed, ok := client.(*clients.Client); ok {
		if managed.UserTableID != "" {
			return managed.UserTableID
		}
		// Rows written before schema v125 have no binding. The client write
		// path now rejects an unbound interactive client, so this fallback
		// keeps legacy administrators in the global namespace.
		return AdminUserTableID
	}
	// The bootstrap client and dynamic registrations have no administrator
	// binding field. They keep the global identity namespace.
	return AdminUserTableID
}

func parseUserTableSubject(subject string) (tableID, userID string, ok bool) {
	value, found := strings.CutPrefix(subject, "ut:")
	if !found {
		return "", "", false
	}
	tableID, userID, found = strings.Cut(value, ":")
	return tableID, userID, found && tableID != AdminUserTableID && serviceTableID.MatchString(tableID) && serviceAccountID.MatchString(userID)
}

func userTableSessionGuard(subject, sid, clientID string, cutoff any) (string, []any) {
	tableID, userID, ok := parseUserTableSubject(subject)
	if !ok || !validOIDCSessionID(sid) || clientID == "" {
		return " AND 0", nil
	}
	return ` AND EXISTS (SELECT 1 FROM user_table_oidc_sessions os
		JOIN login_collection_users u ON u.collection_id=os.table_id AND u.id=os.user_id
		JOIN login_collection_definitions d ON d.id=os.table_id
		WHERE os.sid=? AND os.client_id=? AND os.table_id=? AND os.user_id=?
		  AND os.revoked_at_unix_ms IS NULL AND os.expires_at_unix_ms>? AND u.disabled=0 AND d.enabled=1)`,
		[]any{sid, clientID, tableID, userID, cutoff}
}

func (s *Store) bindUserTableIssuance(ctx context.Context, subject, sid, clientID string) (context.Context, error) {
	guard, args := userTableSessionGuard(subject, sid, clientID, s.now().UTC().UnixMilli())
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:         "SELECT expires_at_unix_ms FROM user_table_oidc_sessions WHERE sid=?" + guard,
		Args:        append([]any{sid}, args...),
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return ctx, err
	}
	if len(result.Rows) != 1 {
		return ctx, fosite.ErrInvalidGrant
	}
	deadline, ok := result.Rows[0][0].(int64)
	if !ok {
		return ctx, fosite.ErrInvalidGrant
	}
	accounts := []accountExpiry{{subject: subject, deadline: &deadline, tableSID: sid, clientID: clientID}}
	return context.WithValue(ctx, accountExpiryContextKey{}, accounts), nil
}

// MatchUserTableLogout checks a signed logout hint against its stored source
// and session. A revoked row still matches to allow an idempotent retry.
func (s *Server) MatchUserTableLogout(ctx context.Context, subject, sid, clientID string) (tableSession, found bool, err error) {
	tableID, userID, ok := parseUserTableSubject(subject)
	if !ok {
		return false, false, nil
	}
	result, err := s.store.db.Query(ctx, rhiza.QueryRequest{
		SQL:         "SELECT 1 FROM user_table_oidc_sessions WHERE sid=? AND client_id=? AND table_id=? AND user_id=? AND expires_at_unix_ms>?",
		Args:        []any{sid, clientID, tableID, userID, s.store.now().UTC().UnixMilli()},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return true, false, err
	}
	return true, len(result.Rows) == 1, nil
}

// RevokeUserTableSessions revokes every active OIDC session for one table
// account. Account disable, password reset, and deletion call it so issued
// tokens stop working and back-channel logout can notify relying parties.
func (s *Server) RevokeUserTableSessions(ctx context.Context, tableID, userID string) error {
	if s == nil || s.store == nil {
		return errors.New("OIDC server is not configured")
	}
	result, err := s.store.db.Query(ctx, rhiza.QueryRequest{
		SQL:         "SELECT sid FROM user_table_oidc_sessions WHERE table_id=? AND user_id=? AND revoked_at_unix_ms IS NULL AND expires_at_unix_ms>?",
		Args:        []any{tableID, userID, s.store.now().UTC().UnixMilli()},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return err
	}
	for _, row := range result.Rows {
		if len(row) != 1 {
			return errors.New("invalid user table OIDC session row")
		}
		sid, ok := row[0].(string)
		if !ok || sid == "" {
			return errors.New("invalid user table OIDC session identifier")
		}
		if err := s.RevokeOIDCSession(ctx, sid); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) validateSubject(ctx context.Context, subject string) error {
	if _, _, ok := parseUserTableSubject(subject); ok {
		_, err := s.userTableProfile(ctx, subject)
		return err
	}
	if s.oidc == nil || s.oidc.ValidateSubject == nil {
		return identity.ErrInactiveSubject
	}
	return s.oidc.ValidateSubject(ctx, subject)
}

func (s *Server) resolveProfile(ctx context.Context, subject string) (oidc.ProfileClaims, error) {
	if _, _, ok := parseUserTableSubject(subject); ok {
		return s.userTableProfile(ctx, subject)
	}
	if s.oidc != nil && s.oidc.ResolveProfile != nil {
		return s.oidc.ResolveProfile(ctx, subject)
	}
	return oidc.ProfileClaims{}, nil
}

func (s *Server) userTableProfile(ctx context.Context, subject string) (oidc.ProfileClaims, error) {
	tableID, userID, ok := parseUserTableSubject(subject)
	if !ok {
		return oidc.ProfileClaims{}, identity.ErrInactiveSubject
	}
	result, err := s.store.db.Query(ctx, rhiza.QueryRequest{
		SQL: `SELECT d.identifier,u.identifier,u.email_verified FROM login_collection_users u
			JOIN login_collection_definitions d ON d.id=u.collection_id
			WHERE d.id=? AND u.id=? AND d.enabled=1 AND u.disabled=0
			AND NOT EXISTS (SELECT 1 FROM identity_users WHERE subject=?)`,
		Args: []any{tableID, userID, subject}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return oidc.ProfileClaims{}, err
	}
	if len(result.Rows) != 1 {
		return oidc.ProfileClaims{}, identity.ErrInactiveSubject
	}
	value, ok := result.Rows[0][1].(string)
	if !ok || value == "" {
		return oidc.ProfileClaims{}, identity.ErrInactiveSubject
	}
	switch result.Rows[0][0] {
	case "email":
		verified := result.Rows[0][2] == int64(1)
		return oidc.ProfileClaims{Email: &value, EmailVerified: &verified}, nil
	case "username":
		return oidc.ProfileClaims{PreferredUsername: &value}, nil
	default:
		return oidc.ProfileClaims{}, identity.ErrInactiveSubject
	}
}

type userTableAuthorization struct {
	tableID, userID, loginSID string
}

func (s *Server) CompleteUserTableAuthorization(w http.ResponseWriter, r *http.Request, tableID, userID string, scopes []string, authTime time.Time, sessionID, method string) {
	subject := UserTableSubject(tableID, userID)
	if _, _, ok := parseUserTableSubject(subject); !ok || !validOIDCSessionID(sessionID) {
		http.Error(w, "Invalid user table session", http.StatusForbidden)
		return
	}
	authMethods := map[string]string{"password": oidcAuthMethodPwd, "webauthn": oidcAuthMethodWebAuthn, "provider": oidcAuthMethodExternal, "email_otp": "otp", "api_key": "api_key"}
	s.completeAuthorization(w, r, subject, scopes, authTime, "", authMethods[method], true, &userTableAuthorization{tableID, userID, sessionID})
}

func (s *Server) createUserTableOIDCSession(ctx context.Context, request fosite.AuthorizeRequester, subject string, auth *userTableAuthorization) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	sid := base64.RawURLEncoding.EncodeToString(raw[:])
	now := s.store.now().UTC().UnixMilli()
	one := int64(1)
	_, err := storage.Execute(ctx, s.store.db, rhiza.ExecuteRequest{
		RequestID: "table-oidc-session-" + sid,
		Statements: []rhiza.SQLStatement{
			{SQL: "DELETE FROM user_table_oidc_sessions WHERE expires_at_unix_ms<=?", Args: []any{now}},
			{SQL: `INSERT INTO user_table_oidc_sessions(sid,client_id,table_id,user_id,expires_at_unix_ms)
				SELECT ?,?,u.collection_id,u.id,ls.expires_at_unix_ms
				FROM login_collection_sessions ls JOIN login_collection_users u ON u.collection_id=ls.collection_id AND u.id=ls.user_id
				JOIN login_collection_definitions d ON d.id=u.collection_id
				WHERE ls.token_digest=? AND ls.collection_id=? AND ls.user_id=? AND ls.revoked_at_unix_ms IS NULL
				AND ls.expires_at_unix_ms>? AND u.disabled=0 AND d.enabled=1
				AND NOT EXISTS(SELECT 1 FROM identity_users WHERE subject=?)`,
				Args: []any{sid, request.GetClient().GetID(), auth.loginSID, auth.tableID, auth.userID, now, subject}, ExpectedRowsAffected: &one},
		},
	})
	return sid, err
}
