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
	"github.com/mrchypark/goauthy/internal/dcr"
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
	evidenceSQL, evidenceArgs := storage.UserTableOIDCMFAEvidenceGuard(cutoff)
	return ` AND EXISTS (SELECT 1 FROM user_table_oidc_sessions os
        JOIN login_collection_sessions ls ON ls.token_digest=os.source_session_digest AND ls.collection_id=os.table_id AND ls.user_id=os.user_id
        JOIN login_collection_users u ON u.collection_id=os.table_id AND u.id=os.user_id
        JOIN login_collection_definitions d ON d.id=os.table_id
        WHERE os.sid=? AND os.client_id=? AND os.table_id=? AND os.user_id=?
        AND os.revoked_at_unix_ms IS NULL AND os.expires_at_unix_ms>? AND ls.revoked_at_unix_ms IS NULL
        AND ls.expires_at_unix_ms>? AND u.disabled=0 AND d.enabled=1
        AND (EXISTS(SELECT 1 FROM managed_oauth_clients current_client WHERE current_client.id=os.client_id AND current_client.enabled=1 AND current_client.deleted=0 AND json_extract(current_client.metadata_json,'$.user_table_id')=os.table_id)
        OR (EXISTS(SELECT 1 FROM dynamic_oauth_clients dc WHERE dc.client_id=os.client_id)
        AND NOT EXISTS(SELECT 1 FROM managed_oauth_clients mc WHERE mc.id=os.client_id)))
        AND ((os.mfa_proof_digest IS NULL AND d.force_mfa=0 AND COALESCE((SELECT force_mfa FROM managed_oauth_clients WHERE id=os.client_id),0)=0)
        OR (os.mfa_proof_digest IS NOT NULL AND ` + evidenceSQL + `)))`, append([]any{sid, clientID, tableID, userID, cutoff, cutoff}, evidenceArgs...)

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

// UserTableSessionRevocationStatements returns the OAuth revocation batch for
// direct table-session or account revocation. Execute it with the table-session
// mutation in one Rhiza transaction. sourceSessionDigest selects one direct
// session. An empty source selects all sessions. excludeSourceSessionDigest
// excludes one direct session, for example the session retained after a
// password change. The two selectors cannot be used together.
func UserTableSessionRevocationStatements(tableID, userID, sourceSessionDigest, excludeSourceSessionDigest string, at time.Time) ([]rhiza.SQLStatement, error) {
	if !serviceTableID.MatchString(tableID) || tableID == AdminUserTableID || !serviceAccountID.MatchString(userID) || at.IsZero() || at.UnixMilli() < 0 {
		return nil, errors.New("invalid user table session revocation")
	}
	if sourceSessionDigest != "" && excludeSourceSessionDigest != "" {
		return nil, errors.New("conflicting user table session revocation selectors")
	}
	if sourceSessionDigest != "" && !validOIDCSessionID(sourceSessionDigest) {
		return nil, errors.New("invalid user table source session digest")
	}
	if excludeSourceSessionDigest != "" && !validOIDCSessionID(excludeSourceSessionDigest) {
		return nil, errors.New("invalid excluded user table source session digest")
	}
	now := at.UTC().UnixMilli()
	selection := `table_id=? AND user_id=? AND revoked_at_unix_ms IS NULL AND expires_at_unix_ms>?`
	outboxSelection := `os.table_id=? AND os.user_id=? AND os.revoked_at_unix_ms IS NULL AND os.expires_at_unix_ms>?`
	args := []any{tableID, userID, now}
	if sourceSessionDigest != "" {
		selection += " AND source_session_digest=?"
		outboxSelection += " AND os.source_session_digest=?"
		args = append(args, sourceSessionDigest)
	}
	if excludeSourceSessionDigest != "" {
		selection += " AND source_session_digest<>?"
		outboxSelection += " AND os.source_session_digest<>?"
		args = append(args, excludeSourceSessionDigest)
	}
	sidSelection := "SELECT sid FROM user_table_oidc_sessions WHERE " + selection
	return []rhiza.SQLStatement{
		{SQL: `INSERT OR IGNORE INTO oidc_backchannel_deliveries
			(event_id,client_id,sid,logout_uri,allow_private,allow_http,attempts,next_attempt_at_unix_ms,created_at_unix_ms)
			SELECT 'user-table:' || os.sid, sc.client_id, os.sid, sc.logout_uri, sc.allow_private, sc.allow_http, 0, ?, ?
			FROM user_table_oidc_sessions os JOIN oidc_session_clients sc ON sc.sid=os.sid
			WHERE ` + outboxSelection + ` AND sc.logout_uri<>''`, Args: append([]any{now, now}, args...)},
		{SQL: `UPDATE oauth_authorize_codes SET invalidated=1 WHERE invalidated=0 AND json_extract(request_json,'$.extra.goauthy_oidc_session_id') IN (` + sidSelection + `)`, Args: args},
		{SQL: `DELETE FROM oauth_pkce_requests WHERE signature IN (SELECT signature FROM oauth_authorize_codes WHERE json_extract(request_json,'$.extra.goauthy_oidc_session_id') IN (` + sidSelection + `))`, Args: args},
		{SQL: `UPDATE oauth_refresh_tokens SET active=0 WHERE active=1 AND json_extract(request_json,'$.extra.goauthy_oidc_session_id') IN (` + sidSelection + `)`, Args: args},
		{SQL: `DELETE FROM oauth_access_tokens WHERE signature IN (SELECT signature FROM oauth_token_requests WHERE json_extract(request_json,'$.extra.goauthy_oidc_session_id') IN (` + sidSelection + `))`, Args: args},
		{SQL: `DELETE FROM oauth_token_requests WHERE json_extract(request_json,'$.extra.goauthy_oidc_session_id') IN (` + sidSelection + `)`, Args: args},
		{SQL: `DELETE FROM oidc_session_clients WHERE sid IN (` + sidSelection + `)`, Args: args},
		{SQL: `UPDATE user_table_oidc_sessions SET revoked_at_unix_ms=? WHERE ` + selection, Args: append([]any{now}, args...)},
	}, nil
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

// resolveForwardAuthProfile projects table-local identifiers without routing a
// table subject through the global identity store.
func (s *Server) resolveForwardAuthProfile(ctx context.Context, subject string) (ForwardAuthProfile, error) {
	if isUserTableSubject(subject) {
		profile, err := s.userTableProfile(ctx, subject)
		if err != nil {
			return ForwardAuthProfile{}, err
		}
		result := ForwardAuthProfile{EmailVerified: profile.EmailVerified != nil && *profile.EmailVerified}
		if profile.Email != nil {
			result.Email = *profile.Email
		}
		if profile.PreferredUsername != nil {
			result.PreferredUsername = *profile.PreferredUsername
		}
		return result, nil
	}
	if s.oidc == nil || s.oidc.ResolveForwardAuthProfile == nil {
		return ForwardAuthProfile{}, identity.ErrInactiveSubject
	}
	return s.oidc.ResolveForwardAuthProfile(ctx, subject)
}

// resolveForwardAuthPasskeyEnrollment reports only credentials owned by the
// table-local account. Global passkeys cannot enroll a table subject.
func (s *Server) resolveForwardAuthPasskeyEnrollment(ctx context.Context, subject string) (bool, error) {
	tableID, userID, ok := parseUserTableSubject(subject)
	if !ok {
		if s.oidc == nil || s.oidc.ResolveForwardAuthPasskeyEnrollment == nil {
			return false, identity.ErrInactiveSubject
		}
		return s.oidc.ResolveForwardAuthPasskeyEnrollment(ctx, subject)
	}
	result, err := s.store.db.Query(ctx, rhiza.QueryRequest{
		SQL:  `SELECT EXISTS(SELECT 1 FROM login_collection_webauthn_credentials WHERE collection_id=? AND user_id=?)`,
		Args: []any{tableID, userID}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return false, err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
		return false, identity.ErrInactiveSubject
	}
	enrolled, ok := result.Rows[0][0].(int64)
	if !ok || (enrolled != 0 && enrolled != 1) {
		return false, identity.ErrInactiveSubject
	}
	return enrolled == 1, nil
}

type userTableAuthorization struct {
	tableID, userID, loginSID string
	authTime                  time.Time
	method                    string
}

func (s *Server) CompleteUserTableAuthorization(w http.ResponseWriter, r *http.Request, tableID, userID string, scopes []string, authTime time.Time, sessionID, method string) {
	subject := UserTableSubject(tableID, userID)
	if _, _, ok := parseUserTableSubject(subject); !ok || !validOIDCSessionID(sessionID) {
		http.Error(w, "Invalid user table session", http.StatusForbidden)
		return
	}
	authMethods := map[string]string{"password": oidcAuthMethodPwd, "webauthn": oidcAuthMethodWebAuthn, "provider": oidcAuthMethodExternal, "email_otp": "otp", "api_key": "api_key", "mfa": oidcAuthMethodMFA}
	s.completeAuthorization(w, r, subject, scopes, authTime, "", authMethods[method], true, &userTableAuthorization{tableID: tableID, userID: userID, loginSID: sessionID})
}

func (s *Server) createUserTableOIDCSession(ctx context.Context, request fosite.AuthorizeRequester, subject string, auth *userTableAuthorization) (string, error) {
	if s.authorizationTable(request) != auth.tableID {
		return "", fosite.ErrInvalidGrant
	}
	sid, err := s.issueTableSession(ctx, request.GetClient(), subject, auth.tableID, auth.userID, auth.loginSID, "oidc_authorize", dcr.IsRegisteredClient(request.GetClient()))
	if err != nil {
		return "", err
	}
	assurance, err := s.userTableSessionAssurance(ctx, subject, sid, request.GetClient().GetID())
	if err != nil {
		return "", err
	}
	auth.authTime, auth.method = assurance.AuthTime, assurance.Method
	return sid, nil
}

// createUserTableOIDCSessionFromSource binds a non-browser user grant to the
// direct table session that authenticated or approved it. The source digest is
// never derived from a global session or an identifier.
func (s *Server) createUserTableOIDCSessionFromSource(ctx context.Context, client fosite.Client, subject, tableID, userID, sourceSessionDigest string, purposes ...string) (string, error) {
	purpose := "oidc_authorize"
	if len(purposes) > 1 {
		return "", fosite.ErrInvalidGrant
	}
	if len(purposes) == 1 {
		purpose = purposes[0]
	}
	if purpose != "oidc_authorize" && purpose != "device_approve" && purpose != "password" {
		return "", fosite.ErrInvalidGrant
	}
	return s.issueTableSession(ctx, client, subject, tableID, userID, sourceSessionDigest, purpose, false)
}

func (s *Server) issueTableSession(ctx context.Context, client fosite.Client, subject, tableID, userID, sourceSessionDigest, purpose string, dynamic bool) (string, error) {
	if parsedTable, parsedUser, parsed := parseUserTableSubject(subject); !parsed || parsedTable != tableID || parsedUser != userID {
		return "", fosite.ErrInvalidGrant
	}
	if !validOIDCSessionID(sourceSessionDigest) {
		return "", fosite.ErrInvalidGrant
	}
	var clientGuard string
	var clientArgs []any
	if dynamic && dcr.IsRegisteredClient(client) && purpose == "oidc_authorize" {
		clientGuard = ` AND EXISTS (SELECT 1 FROM dynamic_oauth_clients WHERE client_id=?) AND NOT EXISTS (SELECT 1 FROM managed_oauth_clients WHERE id=?)`
		clientArgs = []any{client.GetID(), client.GetID()}
	} else {
		managed, ok := client.(*clients.Client)
		if !ok || managed.ID == "" || managed.Generation == "" || managed.Revision < 1 || managed.UserTableID != tableID {
			return "", fosite.ErrInvalidGrant
		}
		clientGuard = ` AND EXISTS (SELECT 1 FROM managed_oauth_clients WHERE id=? AND generation=? AND revision=? AND enabled=1 AND deleted=0 AND json_extract(metadata_json,'$.user_table_id')=? AND force_mfa=?)`
		clientArgs = []any{managed.ID, managed.Generation, managed.Revision, tableID, managed.ForceMFA}
	}
	assurance, revision, force, err := s.sourceTableAssurance(ctx, client, tableID, userID, sourceSessionDigest, purpose)
	if err != nil {
		return "", err
	}
	var proofDigest, proofPurpose any
	proofSQL := ""
	var proofArgs []any
	if assurance.ProofDigest != "" {
		proofDigest, proofPurpose = assurance.ProofDigest, assurance.Purpose
		guard, args := storage.UserTableMFAEvidenceGuard(tableID, userID, sourceSessionDigest, client.GetID(), purpose, revision, s.store.now().UTC().UnixMilli(), assurance.ProofDigest)
		proofSQL = " AND (" + guard + ")"
		proofArgs = args
		if assurance.ReusedOIDCSessionID != "" {
			proofSQL, proofArgs = userTableSessionGuard(subject, assurance.ReusedOIDCSessionID, client.GetID(), s.store.now().UTC().UnixMilli())
			proofSQL += " AND EXISTS(SELECT 1 FROM user_table_oidc_sessions WHERE sid=? AND mfa_proof_digest=?)"
			proofArgs = append(proofArgs, assurance.ReusedOIDCSessionID, assurance.ProofDigest)
		}
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	sid := base64.RawURLEncoding.EncodeToString(raw[:])
	now := s.store.now().UTC().UnixMilli()
	one := int64(1)
	_, err = storage.Execute(ctx, s.store.db, rhiza.ExecuteRequest{
		RequestID: "table-oidc-session-" + sid,
		Statements: []rhiza.SQLStatement{
			{SQL: "DELETE FROM user_table_oidc_sessions WHERE expires_at_unix_ms<=?", Args: []any{now}},
			{SQL: `INSERT INTO user_table_oidc_sessions(sid,client_id,table_id,user_id,source_session_digest,expires_at_unix_ms,mfa_proof_digest,mfa_purpose,authenticated_at_unix_ms)
				SELECT ?,?,u.collection_id,u.id,ls.token_digest,?,?,?,?
				FROM login_collection_sessions ls JOIN login_collection_users u ON u.collection_id=ls.collection_id AND u.id=ls.user_id
				JOIN login_collection_definitions d ON d.id=u.collection_id
				WHERE ls.token_digest=? AND ls.collection_id=? AND ls.user_id=? AND ls.revoked_at_unix_ms IS NULL
				AND ls.expires_at_unix_ms>? AND u.disabled=0 AND d.enabled=1 AND d.revision=? AND d.force_mfa=?
				AND NOT EXISTS(SELECT 1 FROM identity_users WHERE subject=?)` + clientGuard + proofSQL,
				Args: append(append([]any{sid, client.GetID(), assurance.ExpiresAt.UnixMilli(), proofDigest, proofPurpose, assurance.AuthTime.UnixMilli(), sourceSessionDigest, tableID, userID, now, revision, force, subject}, clientArgs...), proofArgs...), ExpectedRowsAffected: &one},
		},
	})
	return sid, err
}
