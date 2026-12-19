package logincollection

import (
	"context"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

const directSessionMFAClientID = "direct_session"
const directSessionMFAPurpose = "direct_session"

// ActivateDirectSessionMFA captures one fresh, exact proof on its source
// table session. It does not extend the session or proof lifetime.
func (s *Store) ActivateDirectSessionMFA(ctx context.Context, tableID, userID, sessionDigest, proof string, revision int64) error {
	proofDigest, err := tokenDigest(proof)
	if err != nil || revision < 1 || len(sessionDigest) != 43 {
		return ErrInvalid
	}
	now := s.now().UTC().UnixMilli()
	one := int64(1)
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "table-direct-mfa-" + randomID(), Statements: []rhiza.SQLStatement{{SQL: `UPDATE login_collection_sessions AS s SET
		mfa_proof_digest=?,mfa_epoch=(SELECT e.mfa_epoch FROM login_collection_mfa_evidence e WHERE e.proof_digest=?),mfa_policy_revision=?,mfa_authenticated_at_unix_ms=(SELECT e.verified_at_unix_ms FROM login_collection_mfa_evidence e WHERE e.proof_digest=?),mfa_source=(SELECT e.source FROM login_collection_mfa_evidence e WHERE e.proof_digest=?)
		WHERE s.token_digest=? AND s.collection_id=? AND s.user_id=? AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>?
		AND EXISTS(SELECT 1 FROM login_collection_mfa_evidence e JOIN login_collection_definitions d ON d.id=e.collection_id JOIN login_collection_mfa_lifecycle l ON l.collection_id=e.collection_id AND l.user_id=e.user_id AND l.epoch=e.mfa_epoch
		WHERE e.proof_digest=? AND e.collection_id=s.collection_id AND e.user_id=s.user_id AND e.session_digest=s.token_digest AND e.client_id=? AND e.purpose=? AND e.policy_revision=? AND e.consumed_attempt IS NULL AND e.expires_at_unix_ms>? AND d.revision=? AND (` + storage.UserTableMFASourceGuard() + `))`, Args: []any{proofDigest, proofDigest, revision, proofDigest, proofDigest, sessionDigest, tableID, userID, now, proofDigest, directSessionMFAClientID, directSessionMFAPurpose, revision, now, revision}, ExpectedRowsAffected: &one}}})
	if err != nil || result.RowsAffected != 1 {
		return ErrUnauthorized
	}
	return nil
}

// ActivateDirectSessionMFAFromBinding activates a direct session from an
// already server-created binding. It never accepts an external proof digest.
func (s *Store) ActivateDirectSessionMFAFromBinding(ctx context.Context, tableID, userID, sessionDigest, clientID, purpose string, revision int64) error {
	if !validMFABinding(clientID, purpose) || len(sessionDigest) != 43 || revision < 1 {
		return ErrInvalid
	}
	now := s.now().UTC().UnixMilli()
	one := int64(1)
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "table-direct-bind-" + randomID(), Statements: []rhiza.SQLStatement{{SQL: `UPDATE login_collection_sessions AS s SET
		mfa_proof_digest=(SELECT e.proof_digest FROM login_collection_mfa_evidence e WHERE e.collection_id=s.collection_id AND e.user_id=s.user_id AND e.session_digest=s.token_digest AND e.client_id=? AND e.purpose=? AND e.policy_revision=? ORDER BY e.verified_at_unix_ms DESC LIMIT 1),
		mfa_epoch=(SELECT e.mfa_epoch FROM login_collection_mfa_evidence e WHERE e.collection_id=s.collection_id AND e.user_id=s.user_id AND e.session_digest=s.token_digest AND e.client_id=? AND e.purpose=? AND e.policy_revision=? ORDER BY e.verified_at_unix_ms DESC LIMIT 1),
		mfa_policy_revision=?,mfa_authenticated_at_unix_ms=(SELECT e.verified_at_unix_ms FROM login_collection_mfa_evidence e WHERE e.collection_id=s.collection_id AND e.user_id=s.user_id AND e.session_digest=s.token_digest AND e.client_id=? AND e.purpose=? AND e.policy_revision=? ORDER BY e.verified_at_unix_ms DESC LIMIT 1),
		mfa_source=(SELECT e.source FROM login_collection_mfa_evidence e WHERE e.collection_id=s.collection_id AND e.user_id=s.user_id AND e.session_digest=s.token_digest AND e.client_id=? AND e.purpose=? AND e.policy_revision=? ORDER BY e.verified_at_unix_ms DESC LIMIT 1)
		WHERE s.token_digest=? AND s.collection_id=? AND s.user_id=? AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>?
		AND EXISTS(SELECT 1 FROM login_collection_mfa_evidence e JOIN login_collection_definitions d ON d.id=e.collection_id JOIN login_collection_mfa_lifecycle l ON l.collection_id=e.collection_id AND l.user_id=e.user_id AND l.epoch=e.mfa_epoch WHERE e.collection_id=s.collection_id AND e.user_id=s.user_id AND e.session_digest=s.token_digest AND e.client_id=? AND e.purpose=? AND e.policy_revision=? AND e.consumed_attempt IS NULL AND e.expires_at_unix_ms>? AND d.revision=? AND (` + storage.UserTableMFASourceGuard() + `))`, Args: []any{clientID, purpose, revision, clientID, purpose, revision, revision, clientID, purpose, revision, clientID, purpose, revision, sessionDigest, tableID, userID, now, clientID, purpose, revision, now, revision}, ExpectedRowsAffected: &one}}})
	if err != nil || result.RowsAffected != 1 {
		return ErrUnauthorized
	}
	return nil
}

func (s *Store) DirectSessionMFAAuthentication(ctx context.Context, tableID, userID, sessionDigest string) (MFAEvidence, error) {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT s.mfa_authenticated_at_unix_ms,s.expires_at_unix_ms FROM login_collection_sessions s JOIN login_collection_users u ON u.id=s.user_id AND u.collection_id=s.collection_id JOIN login_collection_definitions d ON d.id=s.collection_id
		WHERE s.collection_id=? AND s.user_id=? AND s.token_digest=? AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>? AND u.disabled=0 AND d.enabled=1 AND d.revision=s.mfa_policy_revision
		AND EXISTS(SELECT 1 FROM login_collection_mfa_evidence e JOIN login_collection_mfa_lifecycle l ON l.collection_id=e.collection_id AND l.user_id=e.user_id AND l.epoch=e.mfa_epoch
		WHERE e.proof_digest=s.mfa_proof_digest AND e.collection_id=s.collection_id AND e.user_id=s.user_id AND e.session_digest=s.token_digest AND e.client_id='direct_session' AND e.purpose='direct_session' AND e.mfa_epoch=s.mfa_epoch AND e.source=s.mfa_source AND e.policy_revision=s.mfa_policy_revision AND e.verified_at_unix_ms=s.mfa_authenticated_at_unix_ms AND e.consumed_attempt IS NULL AND e.expires_at_unix_ms>s.mfa_authenticated_at_unix_ms AND (` + storage.UserTableMFASourceGuard() + `))`, Args: []any{tableID, userID, sessionDigest, s.now().UTC().UnixMilli()}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 2 {
		return MFAEvidence{}, ErrUnauthorized
	}
	verified, ok1 := result.Rows[0][0].(int64)
	expires, ok2 := result.Rows[0][1].(int64)
	if !ok1 || !ok2 {
		return MFAEvidence{}, ErrInvalid
	}
	return MFAEvidence{VerifiedAt: time.UnixMilli(verified).UTC(), ExpiresAt: time.UnixMilli(expires).UTC()}, nil
}
