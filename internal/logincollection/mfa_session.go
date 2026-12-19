package logincollection

import (
	"context"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

// CurrentMFAAuthentication reuses established authentication without renewing
// the original factor-verification time. Sensitive changes still use fresh evidence.
func (s *Store) CurrentMFAAuthentication(ctx context.Context, tableID, userID, source, clientID, purpose string, revision int64) (MFAEvidence, error) {
	fresh, err := s.CurrentMFAEvidence(ctx, tableID, userID, source, clientID, purpose, revision)
	if err == nil {
		return fresh, nil
	}
	if bound, bindErr := s.BindTrustedProviderMFAEvidence(ctx, tableID, userID, source, clientID, purpose, revision); bindErr == nil {
		return bound, nil
	}
	now := s.now().UTC().UnixMilli()
	guard, args := storage.UserTableOIDCMFAEvidenceGuard(now)
	result, queryErr := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT os.authenticated_at_unix_ms,os.expires_at_unix_ms FROM user_table_oidc_sessions os JOIN login_collection_definitions current_definition ON current_definition.id=os.table_id
 WHERE os.table_id=? AND os.user_id=? AND os.source_session_digest=? AND os.client_id=? AND os.mfa_purpose=? AND os.mfa_proof_digest IS NOT NULL
 AND os.revoked_at_unix_ms IS NULL AND os.expires_at_unix_ms>? AND current_definition.revision=? AND ` + guard + ` ORDER BY os.authenticated_at_unix_ms DESC LIMIT 1`, Args: append([]any{tableID, userID, source, clientID, purpose, now, revision}, args...), Consistency: rhiza.ConsistencyLinearizable})
	if queryErr != nil {
		return MFAEvidence{}, queryErr
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 2 {
		return MFAEvidence{}, err
	}
	verified, ok1 := result.Rows[0][0].(int64)
	expires, ok2 := result.Rows[0][1].(int64)
	if !ok1 || !ok2 {
		return MFAEvidence{}, ErrInvalid
	}
	return MFAEvidence{VerifiedAt: time.UnixMilli(verified).UTC(), ExpiresAt: time.UnixMilli(expires).UTC()}, nil
}
