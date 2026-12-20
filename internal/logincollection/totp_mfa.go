package logincollection

import (
	"context"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

// RecordTOTPMFAEvidence records a verified RFC 6238 TOTP MFA event for a
// service user table session. Callers must first verify and atomically advance
// last_used_step via internal/totp.Store.VerifyCode (or ConfirmEnrollment).
// Evidence is bound strictly to (collectionID, userID, sessionDigest, clientID,
// purpose, revision, mfa_epoch) and expires after the standard 5-minute TTL.
func (s *Store) RecordTOTPMFAEvidence(ctx context.Context, collectionID, userID, sessionDigest, clientID, purpose string, revision int64) (MFAEvidence, error) {
	if len(sessionDigest) != 43 || !validMFABinding(clientID, purpose) || revision < 1 {
		return MFAEvidence{}, ErrInvalid
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "table-mfa-totp-lifecycle-" + randomID(), SQL: `INSERT OR IGNORE INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,updated_at_unix_ms) VALUES(?,?,1,0,?)`, Args: []any{collectionID, userID, now.UnixMilli()}}); err != nil {
		return MFAEvidence{}, err
	}
	state, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT epoch FROM login_collection_mfa_lifecycle WHERE collection_id=? AND user_id=?", Args: []any{collectionID, userID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(state.Rows) != 1 || len(state.Rows[0]) != 1 {
		return MFAEvidence{}, ErrUnauthorized
	}
	epoch, ok := state.Rows[0][0].(int64)
	if !ok || epoch < 1 {
		return MFAEvidence{}, ErrInvalid
	}
	proof, proofDigest, err := newToken()
	if err != nil {
		return MFAEvidence{}, ErrInvalid
	}
	expires := now.Add(tableMFAEvidenceTTL)
	one := int64(1)
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "table-mfa-totp-" + randomID(), Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch,source)
			SELECT ?,?,?,?,?,?,?,?,?,?,'totp'
			WHERE EXISTS(SELECT 1 FROM login_collection_definitions d WHERE d.id=? AND d.enabled=1 AND d.revision=? AND EXISTS(SELECT 1 FROM json_each(d.auth_methods_json) m WHERE m.value='totp'))
			AND EXISTS(SELECT 1 FROM login_collection_totp_credentials c WHERE c.collection_id=? AND c.user_id=? AND c.enabled=1)
			AND EXISTS(SELECT 1 FROM login_collection_mfa_lifecycle l WHERE l.collection_id=? AND l.user_id=? AND l.epoch=?)
			AND EXISTS(SELECT 1 FROM login_collection_sessions s WHERE s.token_digest=? AND s.collection_id=? AND s.user_id=? AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>?)`,
			Args: []any{
				proofDigest, collectionID, userID, sessionDigest, clientID, purpose, revision, now.UnixMilli(), expires.UnixMilli(), epoch,
				collectionID, revision,
				collectionID, userID,
				collectionID, userID, epoch,
				sessionDigest, collectionID, userID, now.UnixMilli(),
			},
			ExpectedRowsAffected: &one,
		},
		{SQL: `UPDATE login_collection_mfa_lifecycle SET ever_enrolled=1,updated_at_unix_ms=? WHERE collection_id=? AND user_id=? AND epoch=?
			AND EXISTS(SELECT 1 FROM login_collection_mfa_evidence e JOIN login_collection_definitions d ON d.id=e.collection_id JOIN login_collection_users u ON u.collection_id=e.collection_id AND u.id=e.user_id
			WHERE e.proof_digest=? AND e.collection_id=login_collection_mfa_lifecycle.collection_id AND e.user_id=login_collection_mfa_lifecycle.user_id AND e.mfa_epoch=login_collection_mfa_lifecycle.epoch AND e.policy_revision=d.revision AND d.enabled=1 AND u.disabled=0 AND (` + storage.UserTableMFASourceGuard() + `))`,
			Args:                 []any{now.UnixMilli(), collectionID, userID, epoch, proofDigest},
			ExpectedRowsAffected: &one,
		},
	}})
	if err != nil {
		return MFAEvidence{}, err
	}
	if result.RowsAffected < 2 {
		return MFAEvidence{}, ErrConflict
	}
	return MFAEvidence{Proof: proof, VerifiedAt: now, ExpiresAt: expires}, nil
}
