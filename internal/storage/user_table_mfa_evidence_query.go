package storage

const tableMFAEvidenceFrom = ` FROM login_collection_mfa_evidence e
 JOIN login_collection_sessions s ON s.token_digest=e.session_digest AND s.collection_id=e.collection_id AND s.user_id=e.user_id
 JOIN login_collection_users u ON u.id=e.user_id AND u.collection_id=e.collection_id
 JOIN login_collection_definitions d ON d.id=e.collection_id
 JOIN login_collection_mfa_lifecycle l ON l.collection_id=e.collection_id AND l.user_id=e.user_id AND l.epoch=e.mfa_epoch `

func UserTableMFAEvidenceQuery(tableID, userID, sessionDigest, clientID, purpose string, revision int64, now any, proofDigest ...string) (string, []any) {
	query := `SELECT e.proof_digest,e.verified_at_unix_ms,e.expires_at_unix_ms` + tableMFAEvidenceFrom + `
 WHERE e.collection_id=? AND e.user_id=? AND e.session_digest=? AND e.client_id=? AND e.purpose=? AND e.policy_revision=?
 AND e.consumed_attempt IS NULL AND e.verified_at_unix_ms<=? AND e.expires_at_unix_ms>? AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>?
 AND u.disabled=0 AND d.enabled=1 AND d.revision=? AND (` + UserTableMFASourceGuard() + `)`
	args := []any{tableID, userID, sessionDigest, clientID, purpose, revision, now, now, now, revision}
	if len(proofDigest) == 1 {
		query += " AND e.proof_digest=?"
		args = append(args, proofDigest[0])
	} else if len(proofDigest) > 1 {
		return "SELECT 1 WHERE 0", nil
	}
	return query, args
}

// UserTableOIDCMFAEvidenceGuard requires the exact proof captured when the OIDC
// session was created. A fresh proof cannot revive an invalidated source grant.
func UserTableOIDCMFAEvidenceGuard(now any) (string, []any) {
	return `EXISTS(SELECT 1` + tableMFAEvidenceFrom + ` WHERE e.proof_digest=os.mfa_proof_digest
 AND e.collection_id=os.table_id AND e.user_id=os.user_id AND e.session_digest=os.source_session_digest
 AND e.client_id=os.client_id AND e.purpose=os.mfa_purpose AND e.policy_revision=d.revision AND e.verified_at_unix_ms=os.authenticated_at_unix_ms
 AND e.consumed_attempt IS NULL AND e.expires_at_unix_ms>os.authenticated_at_unix_ms AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>?
 AND u.disabled=0 AND d.enabled=1 AND (` + UserTableMFASourceGuard() + `))`, []any{now}
}

// UserTableMFAAuthenticationGuard accepts a fresh verification event or an
// authenticated OIDC session that captured it while it was fresh.
func UserTableMFAAuthenticationGuard(tableID, userID, source, clientID, purpose string, revision int64, now any) (string, []any) {
	fresh, args := UserTableMFAEvidenceGuard(tableID, userID, source, clientID, purpose, revision, now)
	captured, capturedArgs := UserTableOIDCMFAEvidenceGuard(now)
	sql := `(` + fresh + ` OR EXISTS(SELECT 1 FROM user_table_oidc_sessions os JOIN login_collection_definitions current_definition ON current_definition.id=os.table_id
 WHERE os.table_id=? AND os.user_id=? AND os.source_session_digest=? AND os.client_id=? AND os.mfa_purpose=?
 AND os.mfa_proof_digest IS NOT NULL AND os.revoked_at_unix_ms IS NULL AND os.expires_at_unix_ms>?
 AND current_definition.revision=? AND ` + captured + `))`
	args = append(args, tableID, userID, source, clientID, purpose, now, revision)
	return sql, append(args, capturedArgs...)
}
