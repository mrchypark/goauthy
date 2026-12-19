package logincollection

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/mrchypark/goauthy/internal/credential"
	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

// adminPasswordSentinel marks an account without a local password. It cannot
// satisfy password verification, so provider-only and admin-created accounts
// behave the same as registration without the password method.
const adminPasswordSentinel = "!admin-created"

type AdminUserInput struct {
	Identifier    string         `json:"identifier"`
	Password      string         `json:"password,omitempty"`
	Fields        map[string]any `json:"fields"`
	Disabled      bool           `json:"disabled"`
	EmailVerified bool           `json:"email_verified"`
}

type AdminUserUpdate struct {
	Identifier    *string         `json:"identifier,omitempty"`
	Fields        *map[string]any `json:"fields,omitempty"`
	Disabled      *bool           `json:"disabled,omitempty"`
	EmailVerified *bool           `json:"email_verified,omitempty"`
}

type SessionInfo struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Method    string    `json:"method"`
	Current   bool      `json:"current,omitempty"`
}

// CreateUser adds an account without the public registration policy. The
// administrator supplies the identifier and optional password, and every
// supplied field must match the table schema.
func (s *Store) CreateUser(ctx context.Context, collectionID string, in AdminUserInput, guard func() (string, []any)) (AdminUserView, error) {
	if !collectionIDPattern.MatchString(collectionID) {
		return AdminUserView{}, ErrInvalid
	}
	d, err := s.GetDefinition(ctx, collectionID, guard)
	if err != nil {
		return AdminUserView{}, err
	}
	identifier, err := normalizeIdentifier(d.Identifier, in.Identifier)
	if err != nil {
		return AdminUserView{}, err
	}
	values, err := validateFieldValues(d.Fields, in.Fields)
	if err != nil {
		return AdminUserView{}, err
	}
	phc := adminPasswordSentinel
	if in.Password != "" {
		if !slices.Contains(d.AuthMethods, "password") {
			return AdminUserView{}, ErrInvalid
		}
		if err := credential.ValidatePasswordStrength(in.Password, credential.DefaultPasswordPolicy()); err != nil {
			return AdminUserView{}, ErrInvalid
		}
		phc, err = credential.Hash([]byte(in.Password))
		if err != nil {
			return AdminUserView{}, err
		}
	}
	rawFields, err := json.Marshal(values)
	if err != nil {
		return AdminUserView{}, ErrInvalid
	}
	id := newRecordID()
	now := s.now().UTC().UnixMilli()
	g, guardArgs := collectionGuard(guard)
	snapshot, snapshotArgs := definitionSnapshotGuard(d)
	args := []any{id, collectionID, identifier, phc, string(rawFields), boolInt(in.EmailVerified), boolInt(in.Disabled), now, now, collectionID}
	args = append(args, snapshotArgs...)
	args = append(args, guardArgs...)
	args = append(args, collectionID, identifier)
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: "login-collection-user-admin-create-" + id,
		SQL: "INSERT INTO login_collection_users(id,collection_id,identifier,password_phc,api_key_digest,fields_json,email_verified,disabled,created_at_unix_ms,updated_at_unix_ms) " +
			"SELECT ?,?,?,?,NULL,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM login_collection_definitions WHERE id=? AND enabled=1 AND " + snapshot + ") " +
			"AND (" + g + ") AND NOT EXISTS(SELECT 1 FROM login_collection_users WHERE collection_id=? AND identifier=?)",
		Args: args,
	})
	if err != nil {
		return AdminUserView{}, err
	}
	if result.RowsAffected != 1 {
		return AdminUserView{}, ErrConflict
	}
	return AdminUserView{User: User{ID: id, CollectionID: collectionID, Identifier: identifier, Fields: values, Disabled: in.Disabled, CreatedAt: time.UnixMilli(now).UTC()}, EmailVerified: in.EmailVerified}, nil
}

// UpdateUser changes the identifier, fields, verification state, or disabled
// state. Disabling an account revokes its table and OIDC sessions.
func (s *Store) UpdateUser(ctx context.Context, collectionID, userID string, in AdminUserUpdate, guard func() (string, []any)) (AdminUserView, error) {
	d, err := s.GetDefinition(ctx, collectionID, guard)
	if err != nil {
		return AdminUserView{}, err
	}
	current, err := s.adminUser(ctx, collectionID, userID)
	if err != nil {
		return AdminUserView{}, err
	}
	identifier := current.Identifier
	if in.Identifier != nil {
		identifier, err = normalizeIdentifier(d.Identifier, *in.Identifier)
		if err != nil {
			return AdminUserView{}, err
		}
	}
	fields := current.Fields
	if in.Fields != nil {
		fields, err = validateFieldValues(d.Fields, *in.Fields)
		if err != nil {
			return AdminUserView{}, err
		}
	}
	disabled := current.Disabled
	if in.Disabled != nil {
		disabled = *in.Disabled
	}
	emailVerified := current.EmailVerified
	if d.Identifier == "email" && identifier != current.Identifier {
		// A verification belongs to the normalized email address, not the user ID.
		emailVerified = false
	} else if in.EmailVerified != nil {
		// An administrator may explicitly assert verification for an unchanged address.
		emailVerified = *in.EmailVerified
	}
	rawFields, err := json.Marshal(fields)
	if err != nil {
		return AdminUserView{}, ErrInvalid
	}
	now := s.now().UTC().UnixMilli()
	one := int64(1)
	g, guardArgs := collectionGuard(guard)
	args := []any{identifier, string(rawFields), boolInt(emailVerified), boolInt(disabled), now, userID, collectionID, collectionID}
	args = append(args, guardArgs...)
	args = append(args, identifier, current.Identifier, collectionID, identifier, userID)
	args = append(args, current.Identifier, boolInt(current.Disabled), boolInt(current.EmailVerified), current.FieldsJSON)
	statements := []rhiza.SQLStatement{
		{SQL: "UPDATE login_collection_users SET identifier=?,fields_json=?,email_verified=?,disabled=?,updated_at_unix_ms=? " +
			"WHERE id=? AND collection_id=? AND EXISTS(SELECT 1 FROM login_collection_definitions WHERE id=?) " +
			"AND (" + g + ") AND (?=? OR NOT EXISTS(SELECT 1 FROM login_collection_users WHERE collection_id=? AND identifier=? AND id<>?)) " +
			"AND identifier=? AND disabled=? AND email_verified=? AND COALESCE(fields_json,'{}')=?",
			Args:                 args,
			ExpectedRowsAffected: &one},
	}
	if disabled {
		statements = append(statements, rhiza.SQLStatement{SQL: "UPDATE login_collection_sessions SET revoked_at_unix_ms=? WHERE collection_id=? AND user_id=? AND revoked_at_unix_ms IS NULL", Args: []any{now, collectionID, userID}})
		revocations, err := oauth.UserTableSessionRevocationStatements(collectionID, userID, "", "", time.UnixMilli(now))
		if err != nil {
			return AdminUserView{}, err
		}
		statements = append(statements, revocations...)
	}
	if identifier != current.Identifier || current.EmailVerified && !emailVerified {
		statements = append(statements, rhiza.SQLStatement{SQL: "UPDATE login_collection_sessions SET reauth_until_unix_ms=0 WHERE collection_id=? AND user_id=?", Args: []any{collectionID, userID}})
	}
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "login-collection-user-admin-update-" + randomID(), Statements: statements})
	if err != nil {
		if _, lookupErr := s.adminUser(ctx, collectionID, userID); lookupErr != nil {
			return AdminUserView{}, lookupErr
		}
		return AdminUserView{}, ErrConflict
	}
	return AdminUserView{User: User{ID: userID, CollectionID: collectionID, Identifier: identifier, Fields: fields, Disabled: disabled, CreatedAt: current.CreatedAt}, EmailVerified: emailVerified}, nil
}

// DeleteUser removes the account and its credentials, links, sessions, and
// OIDC sessions. Deleting an account is irreversible.
func (s *Store) DeleteUser(ctx context.Context, collectionID, userID string, guard func() (string, []any)) error {
	if _, err := s.GetDefinition(ctx, collectionID, guard); err != nil {
		return err
	}
	if _, err := s.adminUser(ctx, collectionID, userID); err != nil {
		return err
	}
	one := int64(1)
	g, guardArgs := collectionGuard(guard)
	args := []any{userID, collectionID, collectionID}
	args = append(args, guardArgs...)
	revocations, err := oauth.UserTableSessionRevocationStatements(collectionID, userID, "", "", s.now().UTC())
	if err != nil {
		return err
	}
	statements := append(revocations, []rhiza.SQLStatement{
		{SQL: "DELETE FROM login_collection_webauthn_credentials WHERE collection_id=? AND user_id=?", Args: []any{collectionID, userID}},
		{SQL: "DELETE FROM login_collection_mfa_evidence WHERE collection_id=? AND user_id=?", Args: []any{collectionID, userID}},
		{SQL: "DELETE FROM login_collection_webauthn_ceremonies WHERE collection_id=? AND user_id=?", Args: []any{collectionID, userID}},
		{SQL: "DELETE FROM login_collection_webauthn_users WHERE collection_id=? AND user_id=?", Args: []any{collectionID, userID}},
		{SQL: "DELETE FROM login_collection_external_links WHERE collection_id=? AND user_id=?", Args: []any{collectionID, userID}},
		{SQL: "DELETE FROM login_collection_sessions WHERE collection_id=? AND user_id=?", Args: []any{collectionID, userID}},
		{SQL: "DELETE FROM login_collection_users WHERE id=? AND collection_id=? AND EXISTS(SELECT 1 FROM login_collection_definitions WHERE id=?) AND (" + g + ")", Args: args, ExpectedRowsAffected: &one},
	}...)
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID:  "login-collection-user-admin-delete-" + randomID(),
		Statements: statements,
	})
	if err != nil {
		return err
	}
	return nil
}

// ResetPassword sets a password without the previous one and revokes every
// table session for the account.
func (s *Store) ResetPassword(ctx context.Context, collectionID, userID, password string, guard func() (string, []any)) error {
	if _, err := s.GetDefinition(ctx, collectionID, guard); err != nil {
		return err
	}
	if _, err := s.adminUser(ctx, collectionID, userID); err != nil {
		return err
	}
	if err := credential.ValidatePasswordStrength(password, credential.DefaultPasswordPolicy()); err != nil {
		return ErrInvalid
	}
	phc, err := credential.Hash([]byte(password))
	if err != nil {
		return err
	}
	now := s.now().UTC().UnixMilli()
	one := int64(1)
	g, guardArgs := collectionGuard(guard)
	args := []any{phc, now, userID, collectionID, collectionID}
	args = append(args, guardArgs...)
	revocations, err := oauth.UserTableSessionRevocationStatements(collectionID, userID, "", "", time.UnixMilli(now))
	if err != nil {
		return err
	}
	statements := []rhiza.SQLStatement{
		{SQL: "UPDATE login_collection_users SET password_phc=?,updated_at_unix_ms=? WHERE id=? AND collection_id=? AND EXISTS(SELECT 1 FROM login_collection_definitions WHERE id=?) AND (" + g + ")", Args: args, ExpectedRowsAffected: &one},
		{SQL: "UPDATE login_collection_sessions SET revoked_at_unix_ms=? WHERE collection_id=? AND user_id=? AND revoked_at_unix_ms IS NULL", Args: []any{now, collectionID, userID}},
	}
	statements = append(statements, revocations...)
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID:  "login-collection-user-password-reset-" + randomID(),
		Statements: statements,
	})
	if err != nil {
		return err
	}
	return nil
}

// ChangePassword lets the session owner rotate a password. An account with a
// password must prove it. An account without one must have a fresh
// reauthentication proof, which is how provider-only accounts gain a password.
func (s *Store) ChangePassword(ctx context.Context, collectionID, userID, sessionDigest, currentPassword, newPassword string) error {
	if err := credential.ValidatePasswordStrength(newPassword, credential.DefaultPasswordPolicy()); err != nil {
		return ErrInvalid
	}
	now := s.now().UTC()
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: "SELECT u.password_phc,s.reauth_until_unix_ms FROM login_collection_sessions s " +
			"JOIN login_collection_users u ON u.id=s.user_id AND u.collection_id=s.collection_id " +
			"JOIN login_collection_definitions d ON d.id=s.collection_id " +
			"WHERE s.token_digest=? AND s.collection_id=? AND s.user_id=? AND s.revoked_at_unix_ms IS NULL " +
			"AND s.expires_at_unix_ms>? AND u.disabled=0 AND d.enabled=1 AND " + freshAccountManagementMFAGuard(),
		Args:        []any{sessionDigest, collectionID, userID, now.UnixMilli(), now.UnixMilli()},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 2 {
		return ErrUnauthorized
	}
	phc, okPHC := result.Rows[0][0].(string)
	reauthUntil, okReauth := result.Rows[0][1].(int64)
	if !okPHC || !okReauth {
		return ErrInvalid
	}
	needsReauth := phc == adminPasswordSentinel || phc == "!api-key-only" || phc == "!provider-only"
	if !needsReauth {
		valid, _, err := credential.VerifyOrDummyContext(ctx, []byte(currentPassword), phc)
		if err != nil || !valid {
			return ErrUnauthorized
		}
	} else if reauthUntil <= now.UnixMilli() {
		return ErrUnauthorized
	}
	hashed, err := credential.Hash([]byte(newPassword))
	if err != nil {
		return err
	}
	commitNow := s.now().UTC().UnixMilli()
	one := int64(1)
	statements := []rhiza.SQLStatement{
		{SQL: `UPDATE login_collection_users SET password_phc=?,updated_at_unix_ms=?
				WHERE id=? AND collection_id=? AND password_phc=? AND disabled=0 AND EXISTS (
				SELECT 1 FROM login_collection_sessions s JOIN login_collection_definitions d ON d.id=s.collection_id
				WHERE s.token_digest=? AND s.collection_id=? AND s.user_id=? AND s.revoked_at_unix_ms IS NULL
				AND s.expires_at_unix_ms>? AND d.enabled=1 AND (?=0 OR s.reauth_until_unix_ms>?) AND ` + freshAccountManagementMFAGuard() + `)`,
			Args: []any{hashed, commitNow, userID, collectionID, phc, sessionDigest, collectionID, userID, commitNow, boolInt(needsReauth), commitNow, commitNow}, ExpectedRowsAffected: &one},
		{SQL: "UPDATE login_collection_sessions SET revoked_at_unix_ms=? WHERE collection_id=? AND user_id=? AND token_digest<>? AND revoked_at_unix_ms IS NULL", Args: []any{commitNow, collectionID, userID, sessionDigest}},
		{SQL: "UPDATE login_collection_sessions SET reauth_until_unix_ms=0 WHERE token_digest=? AND collection_id=? AND user_id=? AND revoked_at_unix_ms IS NULL", Args: []any{sessionDigest, collectionID, userID}, ExpectedRowsAffected: &one},
		{SQL: "DELETE FROM login_collection_mfa_evidence WHERE collection_id=? AND user_id=?", Args: []any{collectionID, userID}},
	}
	revocations, err := oauth.UserTableSessionRevocationStatements(collectionID, userID, "", sessionDigest, time.UnixMilli(commitNow))
	if err != nil {
		return err
	}
	statements = append(statements, revocations...)
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "login-collection-user-password-change-" + randomID(), Statements: statements})
	return err
}

// ListUserSessions returns active sessions for one account without tokens.
func (s *Store) ListUserSessions(ctx context.Context, collectionID, userID string, guard func() (string, []any)) ([]SessionInfo, error) {
	if _, err := s.GetDefinition(ctx, collectionID, guard); err != nil {
		return nil, err
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: "SELECT token_digest,created_at_unix_ms,expires_at_unix_ms,auth_method FROM login_collection_sessions " +
			"WHERE collection_id=? AND user_id=? AND revoked_at_unix_ms IS NULL AND expires_at_unix_ms>? " +
			"ORDER BY created_at_unix_ms DESC, token_digest LIMIT 100",
		Args: []any{collectionID, userID, s.now().UTC().UnixMilli()}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return nil, err
	}
	out := make([]SessionInfo, 0, len(result.Rows))
	for _, row := range result.Rows {
		if len(row) != 4 {
			return nil, ErrInvalid
		}
		id, okID := row[0].(string)
		created, okCreated := row[1].(int64)
		expires, okExpires := row[2].(int64)
		method, okMethod := row[3].(string)
		if !okID || !okCreated || !okExpires || !okMethod {
			return nil, ErrInvalid
		}
		out = append(out, SessionInfo{ID: id, CreatedAt: time.UnixMilli(created).UTC(), ExpiresAt: time.UnixMilli(expires).UTC(), Method: method})
	}
	return out, nil
}

// RevokeUserSession revokes one active session. The identifier is the session
// digest returned by ListUserSessions, never a bearer token.
func (s *Store) RevokeUserSession(ctx context.Context, collectionID, userID, sessionID string, guard func() (string, []any)) error {
	if _, err := s.GetDefinition(ctx, collectionID, guard); err != nil {
		return err
	}
	if len(sessionID) != 43 {
		return ErrInvalid
	}
	g, guardArgs := collectionGuard(guard)
	now := s.now().UTC()
	one := int64(1)
	revocations, err := oauth.UserTableSessionRevocationStatements(collectionID, userID, sessionID, "", now)
	if err != nil {
		return ErrInvalid
	}
	statements := []rhiza.SQLStatement{
		{SQL: "UPDATE login_collection_definitions SET revision=revision WHERE id=? AND (" + g + ")", Args: append([]any{collectionID}, guardArgs...), ExpectedRowsAffected: &one},
		{SQL: "UPDATE login_collection_sessions SET revoked_at_unix_ms=? WHERE token_digest=? AND collection_id=? AND user_id=? AND revoked_at_unix_ms IS NULL RETURNING token_digest", Args: []any{now.UnixMilli(), sessionID, collectionID, userID}, WantRows: true},
	}
	statements = append(statements, revocations...)
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID:  "login-collection-session-admin-revoke-" + randomID(),
		Statements: statements,
	})
	if err != nil {
		return err
	}
	if len(result.Statements) != len(statements) || len(result.Statements[1].Rows) != 1 {
		return ErrNotFound
	}
	return nil
}

// RevokeUserSessions revokes every active session for one account except the
// supplied digest. It returns the number of revoked sessions.
func (s *Store) RevokeUserSessions(ctx context.Context, collectionID, userID, exceptDigest string, guard func() (string, []any)) (int64, error) {
	if _, err := s.GetDefinition(ctx, collectionID, guard); err != nil {
		return 0, err
	}
	g, guardArgs := collectionGuard(guard)
	now := s.now().UTC()
	one := int64(1)
	revocations, err := oauth.UserTableSessionRevocationStatements(collectionID, userID, "", exceptDigest, now)
	if err != nil {
		return 0, ErrInvalid
	}
	statements := []rhiza.SQLStatement{
		{SQL: "UPDATE login_collection_definitions SET revision=revision WHERE id=? AND (" + g + ")", Args: append([]any{collectionID}, guardArgs...), ExpectedRowsAffected: &one},
		{SQL: "UPDATE login_collection_sessions SET revoked_at_unix_ms=? WHERE collection_id=? AND user_id=? AND revoked_at_unix_ms IS NULL AND (?='' OR token_digest<>?) RETURNING token_digest", Args: []any{now.UnixMilli(), collectionID, userID, exceptDigest, exceptDigest}, WantRows: true},
	}
	statements = append(statements, revocations...)
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID:  "login-collection-session-admin-revoke-all-" + randomID(),
		Statements: statements,
	})
	if err != nil {
		return 0, err
	}
	if len(result.Statements) != len(statements) {
		return 0, ErrInvalid
	}
	return int64(len(result.Statements[1].Rows)), nil
}

type adminUserRecord struct {
	User
	EmailVerified bool
	FieldsJSON    string
}

// AdminUserView is the administrator-facing account record. It keeps the
// public account fields and adds the email verification state.
type AdminUserView struct {
	User
	EmailVerified bool `json:"email_verified"`
}

// AdminUser reads one account inside an authorized table.
func (s *Store) AdminUser(ctx context.Context, collectionID, userID string, guard func() (string, []any)) (AdminUserView, error) {
	if _, err := s.GetDefinition(ctx, collectionID, guard); err != nil {
		return AdminUserView{}, err
	}
	record, err := s.adminUser(ctx, collectionID, userID)
	if err != nil {
		return AdminUserView{}, err
	}
	return AdminUserView{User: record.User, EmailVerified: record.EmailVerified}, nil
}

func (s *Store) adminUser(ctx context.Context, collectionID, userID string) (adminUserRecord, error) {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: "SELECT id,collection_id,identifier,'',COALESCE(fields_json,'{}'),disabled,created_at_unix_ms,email_verified " +
			"FROM login_collection_users WHERE collection_id=? AND id=?",
		Args: []any{collectionID, userID}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return adminUserRecord{}, err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 8 {
		return adminUserRecord{}, ErrNotFound
	}
	row := result.Rows[0]
	verified, okVerified := row[7].(int64)
	if !okVerified {
		return adminUserRecord{}, ErrInvalid
	}
	user, _, err := decodeUser(row[:7])
	if err != nil {
		return adminUserRecord{}, err
	}
	return adminUserRecord{User: user, EmailVerified: verified == 1, FieldsJSON: row[4].(string)}, nil
}
