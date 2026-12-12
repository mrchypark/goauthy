package logincollection

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

const emailOTPTTL = 5 * time.Minute

// emailOTPSender is the narrow recovery boundary a user table needs. The
// subject keys the one-time code so codes issued for another table or for the
// global identity store cannot be verified here.
type emailOTPSender interface {
	SendOTPForSubject(ctx context.Context, subject, email, lang string, expiresAt time.Time) error
	VerifyOTPCode(ctx context.Context, subject, code string) (bool, error)
}

// ConfigureEmailOTP enables table-scoped email OTP. Passing nil disables the
// method for new and updated definitions.
func (s *Store) ConfigureEmailOTP(sender emailOTPSender) {
	if s == nil {
		return
	}
	s.emailOTP = sender
}

func (s *Store) EmailOTPEnabled() bool {
	return s != nil && s.emailOTP != nil
}

func (s *Store) validateAuthMethodCapabilities(in DefinitionInput) error {
	if slices.Contains(in.AuthMethods, "passkey") && (s == nil || s.webauthn == nil) {
		return ErrInvalid
	}
	if slices.Contains(in.AuthMethods, "email_otp") {
		if s == nil || s.emailOTP == nil || in.Identifier != "email" {
			return ErrInvalid
		}
	}
	return nil
}

func emailOTPSubject(collectionID, userID, identifier string) string {
	return "user-table:" + collectionID + ":" + userID + ":" + identifier
}

func signupEmailOTPSubject(collectionID, email string) string {
	return "user-table:signup:" + collectionID + ":" + email
}

func emailVerificationOTPSubject(collectionID, userID, sessionDigest, identifier string) string {
	return "user-table:email-verify:" + collectionID + ":" + userID + ":" + sessionDigest + ":" + identifier
}

func (s *Store) emailOTPDefinition(ctx context.Context, collectionID string) (Definition, error) {
	d, err := s.PublicDefinition(ctx, collectionID)
	if err != nil {
		return Definition{}, ErrUnauthorized
	}
	if !slices.Contains(d.AuthMethods, "email_otp") || d.Identifier != "email" || s.emailOTP == nil {
		return Definition{}, ErrUnauthorized
	}
	return d, nil
}

// RequestEmailOTP sends a one-time code when the identifier belongs to an
// active account. Callers must return the same neutral response when the
// account is absent, disabled, rate limited, or the sender fails.
func (s *Store) RequestEmailOTP(ctx context.Context, collectionID, identifier, lang string) error {
	d, err := s.emailOTPDefinition(ctx, collectionID)
	if err != nil {
		return err
	}
	identifier, err = normalizeIdentifier(d.Identifier, identifier)
	if err != nil {
		return nil
	}
	user, err := s.verifiedEmailUserByIdentifier(ctx, collectionID, identifier)
	if err == nil {
		_ = s.emailOTP.SendOTPForSubject(ctx, emailOTPSubject(collectionID, user.ID, user.Identifier), user.Identifier, lang, s.now().UTC().Add(emailOTPTTL))
	}
	return nil
}

func (s *Store) AuthenticateEmailOTP(ctx context.Context, collectionID, identifier, code string) (LoginSession, error) {
	d, err := s.emailOTPDefinition(ctx, collectionID)
	if err != nil {
		return LoginSession{}, ErrUnauthorized
	}
	identifier, err = normalizeIdentifier(d.Identifier, identifier)
	code = strings.TrimSpace(code)
	if err != nil || code == "" {
		return LoginSession{}, ErrUnauthorized
	}
	user, err := s.verifiedEmailUserByIdentifier(ctx, collectionID, identifier)
	if err != nil {
		return LoginSession{}, ErrUnauthorized
	}
	ok, err := s.emailOTP.VerifyOTPCode(ctx, emailOTPSubject(collectionID, user.ID, user.Identifier), code)
	if err != nil || !ok {
		return LoginSession{}, ErrUnauthorized
	}
	return s.newEmailOTPSession(ctx, collectionID, user)
}

func (s *Store) newEmailOTPSession(ctx context.Context, collectionID string, user User) (LoginSession, error) {
	token, digest, err := newToken()
	if err != nil {
		return LoginSession{}, err
	}
	now := s.now().UTC()
	expires := now.Add(24 * time.Hour)
	one := int64(1)
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "login-collection-email-otp-session-create-" + randomID(), Statements: []rhiza.SQLStatement{
		{SQL: `DELETE FROM login_collection_sessions WHERE expires_at_unix_ms<=? OR (revoked_at_unix_ms IS NOT NULL AND revoked_at_unix_ms<=?)`, Args: []any{now.UnixMilli(), now.Add(-24 * time.Hour).UnixMilli()}},
		{SQL: `INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method)
			SELECT ?,?,?,?,?,? WHERE EXISTS(
				SELECT 1 FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id
				WHERE u.id=? AND u.collection_id=? AND u.identifier=? AND u.email_verified=1 AND u.disabled=0
				AND d.enabled=1 AND d.identifier='email' AND EXISTS(SELECT 1 FROM json_each(d.auth_methods_json) m WHERE m.value='email_otp')
			)`, Args: []any{digest, collectionID, user.ID, now.UnixMilli(), expires.UnixMilli(), "email_otp", user.ID, collectionID, user.Identifier}, ExpectedRowsAffected: &one},
	}})
	if result.ErrorCode == rhiza.MutationErrorCodePreconditionFailed {
		return LoginSession{}, ErrUnauthorized
	}
	if err != nil {
		return LoginSession{}, err
	}
	return LoginSession{Token: token, TokenType: "Bearer", ExpiresAt: expires, Method: "email_otp", User: user}, nil
}

// RequestSignupEmailOTP sends a signup code scoped to a normalized email and
// collection. It does not disclose whether that email already has an account.
func (s *Store) RequestSignupEmailOTP(ctx context.Context, collectionID, identifier, lang string) error {
	d, err := s.emailOTPDefinition(ctx, collectionID)
	if err != nil || !d.RegistrationEnabled {
		return err
	}
	identifier, err = normalizeIdentifier(d.Identifier, identifier)
	if err != nil {
		return nil
	}
	_ = s.emailOTP.SendOTPForSubject(ctx, signupEmailOTPSubject(collectionID, identifier), identifier, lang, s.now().UTC().Add(emailOTPTTL))
	return nil
}

// RequestEmailVerificationOTP sends a code that only a current table session
// can later consume.
func (s *Store) RequestEmailVerificationOTP(ctx context.Context, collectionID string, user User, sessionDigest, lang string) error {
	if sessionDigest == "" {
		return ErrUnauthorized
	}
	if _, err := s.emailOTPDefinition(ctx, collectionID); err != nil {
		return err
	}
	_ = s.emailOTP.SendOTPForSubject(ctx, emailVerificationOTPSubject(collectionID, user.ID, sessionDigest, user.Identifier), user.Identifier, lang, s.now().UTC().Add(emailOTPTTL))
	return nil
}

// VerifyEmailOwnership consumes a code issued to the active session and marks
// the account email verified without creating another session.
func (s *Store) VerifyEmailOwnership(ctx context.Context, collectionID string, user User, sessionDigest, code string) (User, error) {
	if sessionDigest == "" || strings.TrimSpace(code) == "" {
		return User{}, ErrUnauthorized
	}
	d, err := s.emailOTPDefinition(ctx, collectionID)
	if err != nil {
		return User{}, err
	}
	ok, err := s.emailOTP.VerifyOTPCode(ctx, emailVerificationOTPSubject(collectionID, user.ID, sessionDigest, user.Identifier), strings.TrimSpace(code))
	if err != nil || !ok {
		return User{}, ErrUnauthorized
	}
	now := s.now().UTC().UnixMilli()
	one := int64(1)
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "login-collection-email-verify-" + randomID(), Statements: []rhiza.SQLStatement{{
		SQL: `UPDATE login_collection_users SET email_verified=1,updated_at_unix_ms=? WHERE id=? AND collection_id=? AND identifier=?
			AND EXISTS(SELECT 1 FROM login_collection_sessions s WHERE s.token_digest=? AND s.collection_id=? AND s.user_id=? AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>?)
			AND EXISTS(SELECT 1 FROM login_collection_definitions d WHERE d.id=? AND d.enabled=1 AND d.identifier='email' AND d.revision=? AND EXISTS(SELECT 1 FROM json_each(d.auth_methods_json) m WHERE m.value='email_otp'))`,
		Args: []any{now, user.ID, collectionID, user.Identifier, sessionDigest, collectionID, user.ID, now, collectionID, d.Revision}, ExpectedRowsAffected: &one,
	}}})
	if err != nil {
		return User{}, err
	}
	return s.UserByID(ctx, collectionID, user.ID)
}

// VerifiedEmailUser returns only an active account with an owned email. It is
// for flows that require email ownership but must not create a login session.
func (s *Store) VerifiedEmailUser(ctx context.Context, collectionID, userID string) (User, error) {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: `SELECT u.id,u.collection_id,u.identifier,'',COALESCE(u.fields_json,'{}'),u.disabled,u.created_at_unix_ms
			FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id
			WHERE u.collection_id=? AND u.id=? AND u.email_verified=1 AND u.disabled=0 AND d.enabled=1 AND d.identifier='email'`,
		Args: []any{collectionID, userID}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return User{}, err
	}
	if len(result.Rows) != 1 {
		return User{}, ErrUnauthorized
	}
	verified, _, err := decodeUser(result.Rows[0])
	return verified, err
}

func (s *Store) verifiedEmailUserByIdentifier(ctx context.Context, collectionID, identifier string) (User, error) {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: `SELECT u.id,u.collection_id,u.identifier,'',COALESCE(u.fields_json,'{}'),u.disabled,u.created_at_unix_ms
			FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id
			WHERE u.collection_id=? AND u.identifier=? AND u.email_verified=1 AND u.disabled=0 AND d.enabled=1`,
		Args: []any{collectionID, identifier}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return User{}, err
	}
	if len(result.Rows) != 1 {
		return User{}, ErrUnauthorized
	}
	user, _, err := decodeUser(result.Rows[0])
	return user, err
}
