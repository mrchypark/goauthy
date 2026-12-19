package logincollection

import (
	"context"
	"time"

	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

const tableMFARecoveryTTL = 15 * time.Minute

// AdminMFAStatus is account-management state. It is not authentication proof.
type AdminMFAStatus struct {
	Factors       []WebAuthnCredential `json:"factors"`
	EverEnrolled  bool                 `json:"ever_enrolled"`
	RecoveryUntil time.Time            `json:"recovery_until,omitempty"`
}

// ListUserMFAFactors reads factor state only after applying the caller's
// authority predicate.
func (s *Store) ListUserMFAFactors(ctx context.Context, collectionID, userID string, guard func() (string, []any)) (AdminMFAStatus, error) {
	if _, err := s.GetDefinition(ctx, collectionID, guard); err != nil {
		return AdminMFAStatus{}, err
	}
	if _, err := s.adminUser(ctx, collectionID, userID); err != nil {
		return AdminMFAStatus{}, err
	}
	g, guardArgs := collectionGuard(guard)
	rows, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT c.name,c.registered_at_unix_ms,c.last_used_at_unix_ms,c.user_verified
		FROM login_collection_webauthn_credentials c JOIN login_collection_definitions d ON d.id=c.collection_id
		WHERE c.collection_id=? AND c.user_id=? AND (` + g + `) ORDER BY c.registered_at_unix_ms,c.name`, Args: append([]any{collectionID, userID}, guardArgs...), Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return AdminMFAStatus{}, err
	}
	factors := make([]WebAuthnCredential, 0, len(rows.Rows))
	for _, row := range rows.Rows {
		if len(row) != 4 {
			return AdminMFAStatus{}, ErrInvalid
		}
		name, ok1 := row[0].(string)
		registered, ok2 := row[1].(int64)
		lastUsed, ok3 := row[2].(int64)
		verified, ok4 := row[3].(int64)
		if !ok1 || !ok2 || !ok3 || !ok4 {
			return AdminMFAStatus{}, ErrInvalid
		}
		factors = append(factors, WebAuthnCredential{Name: name, Registered: time.UnixMilli(registered).UTC(), LastUsed: time.UnixMilli(lastUsed).UTC(), UserVerified: verified == 1})
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT ever_enrolled,recovery_pending,recovery_until_unix_ms FROM login_collection_mfa_lifecycle WHERE collection_id=? AND user_id=? AND EXISTS(SELECT 1 FROM login_collection_definitions d WHERE d.id=? AND (" + g + "))", Args: append([]any{collectionID, userID, collectionID}, guardArgs...), Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return AdminMFAStatus{}, err
	}
	status := AdminMFAStatus{Factors: factors}
	if len(result.Rows) == 0 {
		return status, nil
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 3 {
		return AdminMFAStatus{}, ErrInvalid
	}
	ever, ok1 := result.Rows[0][0].(int64)
	pending, ok2 := result.Rows[0][1].(int64)
	until, ok3 := result.Rows[0][2].(int64)
	if !ok1 || !ok2 || !ok3 || (ever != 0 && ever != 1) || (pending != 0 && pending != 1) {
		return AdminMFAStatus{}, ErrInvalid
	}
	status.EverEnrolled = ever == 1
	if pending == 1 && until > s.now().UTC().UnixMilli() {
		status.RecoveryUntil = time.UnixMilli(until).UTC()
	}
	return status, nil
}

// AdminResetUserMFA removes all WebAuthn factors and all sessions. It leaves
// an irreversible, short recovery window. A subsequent fresh primary reauth
// can complete exactly one enrollment; reset itself never becomes MFA proof.
func (s *Store) AdminResetUserMFA(ctx context.Context, collectionID, userID string, guard func() (string, []any)) (AdminMFAStatus, error) {
	if _, err := s.GetDefinition(ctx, collectionID, guard); err != nil {
		return AdminMFAStatus{}, err
	}
	if _, err := s.adminUser(ctx, collectionID, userID); err != nil {
		return AdminMFAStatus{}, err
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	until := now.Add(tableMFARecoveryTTL)
	g, guardArgs := collectionGuard(guard)
	one := int64(1)
	revocations, err := oauth.UserTableSessionRevocationStatements(collectionID, userID, "", "", now)
	if err != nil {
		return AdminMFAStatus{}, err
	}
	statements := []rhiza.SQLStatement{
		{SQL: "UPDATE login_collection_definitions SET revision=revision WHERE id=? AND (" + g + ")", Args: append([]any{collectionID}, guardArgs...), ExpectedRowsAffected: &one},
		{SQL: `INSERT INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,recovery_pending,recovery_until_unix_ms,updated_at_unix_ms)
			SELECT ?,?,2,1,1,?,? WHERE EXISTS(SELECT 1 FROM login_collection_users WHERE collection_id=? AND id=? AND disabled=0)
			ON CONFLICT(collection_id,user_id) DO UPDATE SET epoch=epoch+1,ever_enrolled=1,recovery_pending=1,recovery_until_unix_ms=excluded.recovery_until_unix_ms,updated_at_unix_ms=excluded.updated_at_unix_ms`, Args: []any{collectionID, userID, until.UnixMilli(), now.UnixMilli(), collectionID, userID}, ExpectedRowsAffected: &one},
		{SQL: "DELETE FROM login_collection_mfa_evidence WHERE collection_id=? AND user_id=?", Args: []any{collectionID, userID}},
		{SQL: "DELETE FROM login_collection_webauthn_mfa_ceremonies WHERE collection_id=? AND user_id=?", Args: []any{collectionID, userID}},
		{SQL: "DELETE FROM login_collection_webauthn_credentials WHERE collection_id=? AND user_id=?", Args: []any{collectionID, userID}},
		{SQL: "UPDATE login_collection_sessions SET revoked_at_unix_ms=? WHERE collection_id=? AND user_id=? AND revoked_at_unix_ms IS NULL", Args: []any{now.UnixMilli(), collectionID, userID}},
	}
	statements = append(statements, revocations...)
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "login-collection-mfa-admin-reset-" + randomID(), Statements: statements}); err != nil {
		return AdminMFAStatus{}, err
	}
	return AdminMFAStatus{Factors: []WebAuthnCredential{}, EverEnrolled: true, RecoveryUntil: until}, nil
}
