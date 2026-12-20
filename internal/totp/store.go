package totp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

var (
	// ErrNotFound indicates no matching TOTP credential exists.
	ErrNotFound = errors.New("totp: credential not found")
	// ErrAlreadyEnabled indicates an enabled TOTP credential must be disabled before re-enrolling.
	ErrAlreadyEnabled = errors.New("totp: credential already enabled")
	// ErrInvalidCodeOrReplay indicates the code was invalid, outside skew, or already consumed.
	ErrInvalidCodeOrReplay = errors.New("totp: invalid or replayed code")
	// ErrInvalidScope indicates an invalid admin or user-table scope.
	ErrInvalidScope = errors.New("totp: invalid scope")
)

// Scope identifies whether a TOTP credential belongs to _admin or a service user table.
type Scope struct {
	TableID string // Empty or "_admin" for global admin accounts.
}

// AdminScope selects the global _admin account namespace.
var AdminScope = Scope{TableID: "_admin"}

// TableScope selects a service user table namespace.
func TableScope(tableID string) Scope {
	return Scope{TableID: strings.TrimSpace(tableID)}
}

func (sc Scope) isAdmin() bool {
	return sc.TableID == "" || sc.TableID == "_admin"
}

func (sc Scope) envelopePurpose() string {
	if sc.isAdmin() {
		return "totp/admin/v1"
	}
	return "totp/table/v1"
}

func (sc Scope) bindingPrefix(userID string) string {
	if sc.isAdmin() {
		return "_admin\x00" + userID + "\x00"
	}
	return sc.TableID + "\x00" + userID + "\x00"
}

func (sc Scope) bindPlaintext(userID string, secret []byte) []byte {
	prefix := sc.bindingPrefix(userID)
	out := make([]byte, 0, len(prefix)+len(secret))
	out = append(out, prefix...)
	return append(out, secret...)
}

func (sc Scope) unbindPlaintext(userID string, plaintext []byte) ([]byte, error) {
	prefix := sc.bindingPrefix(userID)
	if len(plaintext) <= len(prefix) || string(plaintext[:len(prefix)]) != prefix {
		return nil, ErrInvalidSecret
	}
	return plaintext[len(prefix):], nil
}

// Enrollment describes a newly initiated pending TOTP enrollment.
type Enrollment struct {
	SecretBase32 string
	URI          string
	Revision     int64
}

// CredentialStatus exposes non-secret TOTP enrollment metadata.
type CredentialStatus struct {
	Enrolled   bool
	Pending    bool
	Revision   int64
	VerifiedAt time.Time
	UpdatedAt  time.Time
}

// Store persists envelope-encrypted RFC 6238 TOTP credentials in *rhiza.DB.
type Store struct {
	db      storage.Database
	keyring *oidc.Keyring
	now     func() time.Time
}

// NewStore constructs a TOTP store backed by db and keyring.
func NewStore(db storage.Database, keyring *oidc.Keyring) *Store {
	return &Store{db: db, keyring: keyring, now: time.Now}
}

func (s *Store) validate(sc Scope, userID string) error {
	if s == nil || s.db == nil || s.keyring == nil {
		return errors.New("totp: store not configured")
	}
	if userID == "" || len(userID) > 255 {
		return ErrInvalidScope
	}
	if !sc.isAdmin() && (len(sc.TableID) < 2 || len(sc.TableID) > 64 || len(userID) > 64) {
		return ErrInvalidScope
	}
	return nil
}

func reqID(prefix string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + base64.RawURLEncoding.EncodeToString(b[:])
}

// StartEnrollment creates or replaces a pending (enabled=0) TOTP credential.
// It refuses to overwrite an already enabled credential.
func (s *Store) StartEnrollment(ctx context.Context, sc Scope, userID, issuer, account string) (Enrollment, error) {
	if err := s.validate(sc, userID); err != nil {
		return Enrollment{}, err
	}
	secret, err := GenerateSecret()
	if err != nil {
		return Enrollment{}, err
	}
	envelope, err := s.keyring.SealEnvelope(sc.envelopePurpose(), sc.bindPlaintext(userID, secret))
	if err != nil {
		return Enrollment{}, fmt.Errorf("totp: seal secret: %w", err)
	}
	nowMs := s.now().UTC().UnixMilli()
	one := int64(1)
	var stmt rhiza.SQLStatement
	if sc.isAdmin() {
		stmt = rhiza.SQLStatement{
			SQL: `INSERT INTO identity_totp_credentials(subject,secret_envelope,enabled,last_used_step,revision,created_at_unix_ms,verified_at_unix_ms,updated_at_unix_ms)
				VALUES(?,?,0,-1,1,?,NULL,?)
				ON CONFLICT(subject) DO UPDATE SET
					secret_envelope=excluded.secret_envelope,
					last_used_step=-1,
					revision=identity_totp_credentials.revision+1,
					updated_at_unix_ms=excluded.updated_at_unix_ms
				WHERE identity_totp_credentials.enabled=0`,
			Args:                 []any{userID, envelope, nowMs, nowMs},
			ExpectedRowsAffected: &one,
		}
	} else {
		stmt = rhiza.SQLStatement{
			SQL: `INSERT INTO login_collection_totp_credentials(collection_id,user_id,secret_envelope,enabled,last_used_step,revision,created_at_unix_ms,verified_at_unix_ms,updated_at_unix_ms)
				VALUES(?,?,?,0,-1,1,?,NULL,?)
				ON CONFLICT(collection_id,user_id) DO UPDATE SET
					secret_envelope=excluded.secret_envelope,
					last_used_step=-1,
					revision=login_collection_totp_credentials.revision+1,
					updated_at_unix_ms=excluded.updated_at_unix_ms
				WHERE login_collection_totp_credentials.enabled=0`,
			Args:                 []any{sc.TableID, userID, envelope, nowMs, nowMs},
			ExpectedRowsAffected: &one,
		}
	}
	res, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: reqID("totp-enroll"), Statements: []rhiza.SQLStatement{stmt}})
	if err != nil {
		// Distinguish already-enabled conflict from genuine storage errors.
		if st, stErr := s.Status(ctx, sc, userID); stErr == nil && st.Enrolled {
			return Enrollment{}, ErrAlreadyEnabled
		}
		return Enrollment{}, err
	}
	if res.RowsAffected != 1 {
		return Enrollment{}, ErrAlreadyEnabled
	}
	st, err := s.Status(ctx, sc, userID)
	if err != nil {
		return Enrollment{}, err
	}
	return Enrollment{
		SecretBase32: EncodeSecretBase32(secret),
		URI:          ProvisioningURI(issuer, account, secret),
		Revision:     st.Revision,
	}, nil
}

type storedRow struct {
	envelope     []byte
	enabled      int64
	lastUsedStep int64
	revision     int64
	verifiedAt   int64
	updatedAt    int64
}

func (s *Store) load(ctx context.Context, sc Scope, userID string) (storedRow, bool, error) {
	var q rhiza.QueryRequest
	if sc.isAdmin() {
		q = rhiza.QueryRequest{
			SQL:         `SELECT secret_envelope,enabled,last_used_step,revision,COALESCE(verified_at_unix_ms,0),updated_at_unix_ms FROM identity_totp_credentials WHERE subject=?`,
			Args:        []any{userID},
			Consistency: rhiza.ConsistencyLinearizable,
		}
	} else {
		q = rhiza.QueryRequest{
			SQL:         `SELECT secret_envelope,enabled,last_used_step,revision,COALESCE(verified_at_unix_ms,0),updated_at_unix_ms FROM login_collection_totp_credentials WHERE collection_id=? AND user_id=?`,
			Args:        []any{sc.TableID, userID},
			Consistency: rhiza.ConsistencyLinearizable,
		}
	}
	res, err := s.db.Query(ctx, q)
	if err != nil {
		return storedRow{}, false, err
	}
	if len(res.Rows) == 0 {
		return storedRow{}, false, nil
	}
	r := res.Rows[0]
	env, ok0 := r[0].([]byte)
	en, ok1 := r[1].(int64)
	step, ok2 := r[2].(int64)
	rev, ok3 := r[3].(int64)
	ver, ok4 := r[4].(int64)
	upd, ok5 := r[5].(int64)
	if !ok0 || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return storedRow{}, false, errors.New("totp: invalid stored row")
	}
	return storedRow{envelope: env, enabled: en, lastUsedStep: step, revision: rev, verifiedAt: ver, updatedAt: upd}, true, nil
}

// ConfirmEnrollment verifies code against a pending credential and atomically activates it.
func (s *Store) ConfirmEnrollment(ctx context.Context, sc Scope, userID, code string) (int64, error) {
	if err := s.validate(sc, userID); err != nil {
		return 0, err
	}
	row, found, err := s.load(ctx, sc, userID)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, ErrNotFound
	}
	if row.enabled == 1 {
		return 0, ErrAlreadyEnabled
	}
	raw, err := s.keyring.OpenEnvelope(sc.envelopePurpose(), row.envelope)
	if err != nil {
		return 0, fmt.Errorf("totp: open secret: %w", err)
	}
	secret, err := sc.unbindPlaintext(userID, raw)
	if err != nil {
		return 0, err
	}
	now := s.now().UTC()
	step, ok := Verify(secret, code, now, row.lastUsedStep)
	if !ok {
		return 0, ErrInvalidCodeOrReplay
	}
	nowMs := now.UnixMilli()
	one := int64(1)
	var stmt rhiza.SQLStatement
	if sc.isAdmin() {
		stmt = rhiza.SQLStatement{
			SQL:                  `UPDATE identity_totp_credentials SET enabled=1,last_used_step=?,revision=revision+1,verified_at_unix_ms=?,updated_at_unix_ms=? WHERE subject=? AND enabled=0 AND revision=?`,
			Args:                 []any{step, nowMs, nowMs, userID, row.revision},
			ExpectedRowsAffected: &one,
		}
	} else {
		stmt = rhiza.SQLStatement{
			SQL:                  `UPDATE login_collection_totp_credentials SET enabled=1,last_used_step=?,revision=revision+1,verified_at_unix_ms=?,updated_at_unix_ms=? WHERE collection_id=? AND user_id=? AND enabled=0 AND revision=?`,
			Args:                 []any{step, nowMs, nowMs, sc.TableID, userID, row.revision},
			ExpectedRowsAffected: &one,
		}
	}
	res, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: reqID("totp-confirm"), Statements: []rhiza.SQLStatement{stmt}})
	if err != nil {
		return 0, err
	}
	if res.RowsAffected != 1 {
		return 0, ErrInvalidCodeOrReplay
	}
	return step, nil
}

// VerifyCode validates code against an enabled TOTP credential and atomically
// advances last_used_step so concurrent or repeated submissions are rejected.
func (s *Store) VerifyCode(ctx context.Context, sc Scope, userID, code string) (int64, error) {
	if err := s.validate(sc, userID); err != nil {
		return 0, err
	}
	row, found, err := s.load(ctx, sc, userID)
	if err != nil {
		return 0, err
	}
	if !found || row.enabled != 1 {
		return 0, ErrNotFound
	}
	raw, err := s.keyring.OpenEnvelope(sc.envelopePurpose(), row.envelope)
	if err != nil {
		return 0, fmt.Errorf("totp: open secret: %w", err)
	}
	secret, err := sc.unbindPlaintext(userID, raw)
	if err != nil {
		return 0, err
	}
	now := s.now().UTC()
	step, ok := Verify(secret, code, now, row.lastUsedStep)
	if !ok {
		return 0, ErrInvalidCodeOrReplay
	}
	nowMs := now.UnixMilli()
	one := int64(1)
	var stmt rhiza.SQLStatement
	if sc.isAdmin() {
		stmt = rhiza.SQLStatement{
			SQL:                  `UPDATE identity_totp_credentials SET last_used_step=?,verified_at_unix_ms=?,updated_at_unix_ms=? WHERE subject=? AND enabled=1 AND revision=? AND last_used_step<?`,
			Args:                 []any{step, nowMs, nowMs, userID, row.revision, step},
			ExpectedRowsAffected: &one,
		}
	} else {
		stmt = rhiza.SQLStatement{
			SQL:                  `UPDATE login_collection_totp_credentials SET last_used_step=?,verified_at_unix_ms=?,updated_at_unix_ms=? WHERE collection_id=? AND user_id=? AND enabled=1 AND revision=? AND last_used_step<?`,
			Args:                 []any{step, nowMs, nowMs, sc.TableID, userID, row.revision, step},
			ExpectedRowsAffected: &one,
		}
	}
	res, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: reqID("totp-verify"), Statements: []rhiza.SQLStatement{stmt}})
	if err != nil {
		return 0, err
	}
	if res.RowsAffected != 1 {
		return 0, ErrInvalidCodeOrReplay
	}
	return step, nil
}

// Status returns non-secret metadata for the user's TOTP credential.
func (s *Store) Status(ctx context.Context, sc Scope, userID string) (CredentialStatus, error) {
	if err := s.validate(sc, userID); err != nil {
		return CredentialStatus{}, err
	}
	row, found, err := s.load(ctx, sc, userID)
	if err != nil {
		return CredentialStatus{}, err
	}
	if !found {
		return CredentialStatus{}, nil
	}
	st := CredentialStatus{
		Enrolled:  row.enabled == 1,
		Pending:   row.enabled == 0,
		Revision:  row.revision,
		UpdatedAt: time.UnixMilli(row.updatedAt).UTC(),
	}
	if row.verifiedAt > 0 {
		st.VerifiedAt = time.UnixMilli(row.verifiedAt).UTC()
	}
	return st, nil
}

// Disable removes the user's TOTP credential (pending or enabled).
// For service user tables, it atomically bumps mfa_epoch, removes unconsumed
// TOTP MFA evidence, and revokes active TOTP-verified sessions so disabled TOTP
// can no longer satisfy force_mfa=1.
func (s *Store) Disable(ctx context.Context, sc Scope, userID string) (bool, error) {
	if err := s.validate(sc, userID); err != nil {
		return false, err
	}
	if sc.isAdmin() {
		stmt := rhiza.SQLStatement{
			SQL:  `DELETE FROM identity_totp_credentials WHERE subject=?`,
			Args: []any{userID},
		}
		res, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: reqID("totp-disable"), Statements: []rhiza.SQLStatement{stmt}})
		if err != nil {
			return false, err
		}
		return res.RowsAffected > 0, nil
	}
	_, found, err := s.load(ctx, sc, userID)
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	nowMs := s.now().UTC().UnixMilli()
	stmts := []rhiza.SQLStatement{
		{
			SQL:  `DELETE FROM login_collection_totp_credentials WHERE collection_id=? AND user_id=?`,
			Args: []any{sc.TableID, userID},
		},
		{
			SQL: `INSERT INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,updated_at_unix_ms)
				VALUES(?,?,2,1,?)
				ON CONFLICT(collection_id,user_id) DO UPDATE SET
					epoch=login_collection_mfa_lifecycle.epoch+1,
					ever_enrolled=1,
					updated_at_unix_ms=excluded.updated_at_unix_ms`,
			Args: []any{sc.TableID, userID, nowMs},
		},
		{
			SQL:  `DELETE FROM login_collection_mfa_evidence WHERE collection_id=? AND user_id=? AND source='totp' AND consumed_attempt IS NULL`,
			Args: []any{sc.TableID, userID},
		},
		{
			SQL:  `UPDATE login_collection_sessions SET revoked_at_unix_ms=? WHERE collection_id=? AND user_id=? AND revoked_at_unix_ms IS NULL AND mfa_source='totp'`,
			Args: []any{nowMs, sc.TableID, userID},
		},
	}
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: reqID("totp-disable"), Statements: stmts}); err != nil {
		return false, err
	}
	return true, nil
}
