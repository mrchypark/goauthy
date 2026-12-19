package oauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"

	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/ory/fosite"
)

// createExchangedUserTableOIDCSession transfers an explicitly authorized
// same-table source into the target client's namespace. It copies the exact
// captured authentication event, including its epoch and original time. The
// caller retains the source token as a live dependency of the resulting token.
func (s *Server) createExchangedUserTableOIDCSession(ctx context.Context, target fosite.Client, subject, sourceSID, sourceClientID string) (string, error) {
	client, ok := target.(*clients.Client)
	tableID, userID, valid := parseUserTableSubject(subject)
	if !ok || !valid || client.UserTableID != tableID || client.Generation == "" || client.Revision < 1 {
		return "", fosite.ErrInvalidGrant
	}
	source, err := s.userTableSessionAssurance(ctx, subject, sourceSID, sourceClientID)
	if err != nil || client.ForceMFA && source.ProofDigest == "" {
		return "", fosite.ErrInvalidGrant
	}
	now := s.store.now().UTC().UnixMilli()
	guard, args := userTableSessionGuard(subject, sourceSID, sourceClientID, now)
	result, err := s.store.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT os.source_session_digest FROM user_table_oidc_sessions os WHERE os.sid=?` + guard, Args: append([]any{sourceSID}, args...), Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
		return "", fosite.ErrInvalidGrant
	}
	direct, ok := result.Rows[0][0].(string)
	if !ok || !validOIDCSessionID(direct) {
		return "", fosite.ErrInvalidGrant
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	sid := base64.RawURLEncoding.EncodeToString(raw[:])
	targetGuard := `EXISTS(SELECT 1 FROM managed_oauth_clients c WHERE c.id=? AND c.generation=? AND c.revision=? AND c.enabled=1 AND c.deleted=0 AND c.force_mfa=? AND json_extract(c.metadata_json,'$.user_table_id')=?)`
	force := 0
	if client.ForceMFA {
		force = 1
	}
	targetArgs := []any{client.ID, client.Generation, client.Revision, force, tableID}
	finalGuard := guard + ` AND ` + targetGuard
	finalArgs := append(append([]any{}, args...), targetArgs...)
	one := int64(1)
	statements := []rhiza.SQLStatement{}
	var proof, purpose any
	if source.ProofDigest != "" {
		if _, err := rand.Read(raw[:]); err != nil {
			return "", err
		}
		derived := base64.RawURLEncoding.EncodeToString(raw[:])
		proof, purpose = derived, "token_exchange"
		statements = append(statements, rhiza.SQLStatement{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch,source,provider_id,provider_snapshot_json)
   SELECT ?,previous.collection_id,previous.user_id,previous.session_digest,?,'token_exchange',previous.policy_revision,previous.verified_at_unix_ms,previous.expires_at_unix_ms,previous.mfa_epoch,previous.source,previous.provider_id,previous.provider_snapshot_json
   FROM login_collection_mfa_evidence previous WHERE previous.proof_digest=? AND previous.collection_id=? AND previous.user_id=? AND previous.session_digest=? AND previous.client_id=? AND previous.verified_at_unix_ms=?` + finalGuard,
			Args: append([]any{derived, client.ID, source.ProofDigest, tableID, userID, direct, sourceClientID, source.AuthTime.UnixMilli()}, finalArgs...), ExpectedRowsAffected: &one})
	}
	statements = append(statements, rhiza.SQLStatement{SQL: `INSERT INTO user_table_oidc_sessions(sid,client_id,table_id,user_id,source_session_digest,expires_at_unix_ms,mfa_proof_digest,mfa_purpose,authenticated_at_unix_ms)
 SELECT ?,?,?,?,?,?,?,?,? WHERE 1=1` + finalGuard,
		Args: append([]any{sid, client.ID, tableID, userID, direct, source.ExpiresAt.UnixMilli(), proof, purpose, source.AuthTime.UnixMilli()}, finalArgs...), ExpectedRowsAffected: &one})
	if _, err := storage.Execute(ctx, s.store.db, rhiza.ExecuteRequest{RequestID: "table-exchange-" + sid, Statements: statements}); err != nil {
		return "", fosite.ErrInvalidGrant
	}
	return sid, nil
}
