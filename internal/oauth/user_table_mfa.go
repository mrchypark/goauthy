package oauth

import (
	"context"
	"time"

	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/ory/fosite"
)

type tableSessionAssurance struct {
	AuthTime            time.Time
	ExpiresAt           time.Time
	Method              string
	ProofDigest         string
	Purpose             string
	ReusedOIDCSessionID string
}

func tableAuthenticationMethod(method string) string {
	return map[string]string{"password": oidcAuthMethodPwd, "webauthn": oidcAuthMethodWebAuthn, "provider": oidcAuthMethodExternal, "email_otp": "otp", "api_key": "api_key"}[method]
}

func (s *Server) sourceTableAssurance(ctx context.Context, client *clients.Client, tableID, userID, source, purpose string) (tableSessionAssurance, int64, int64, error) {
	now := s.store.now().UTC().UnixMilli()
	result, err := s.store.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT ls.created_at_unix_ms,ls.expires_at_unix_ms,ls.auth_method,d.revision,d.force_mfa FROM login_collection_sessions ls JOIN login_collection_users u ON u.collection_id=ls.collection_id AND u.id=ls.user_id JOIN login_collection_definitions d ON d.id=ls.collection_id WHERE ls.token_digest=? AND ls.collection_id=? AND ls.user_id=? AND ls.revoked_at_unix_ms IS NULL AND ls.expires_at_unix_ms>? AND u.disabled=0 AND d.enabled=1`, Args: []any{source, tableID, userID, now}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return tableSessionAssurance{}, 0, 0, err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 5 {
		return tableSessionAssurance{}, 0, 0, fosite.ErrInvalidGrant
	}
	row := result.Rows[0]
	created, a := row[0].(int64)
	expires, b := row[1].(int64)
	method, c := row[2].(string)
	revision, d := row[3].(int64)
	force, e := row[4].(int64)
	if !a || !b || !c || !d || !e || revision < 1 || created < 0 || expires <= now || (force != 0 && force != 1) {
		return tableSessionAssurance{}, 0, 0, fosite.ErrInvalidGrant
	}
	assurance := tableSessionAssurance{AuthTime: time.UnixMilli(created).UTC(), ExpiresAt: time.UnixMilli(expires).UTC(), Method: tableAuthenticationMethod(method)}
	if !validOIDCAuthMethod(assurance.Method) {
		return tableSessionAssurance{}, 0, 0, fosite.ErrInvalidGrant
	}
	required := client.ForceMFA || force == 1
	if purpose == "password" {
		if required {
			return tableSessionAssurance{}, 0, 0, fosite.ErrInvalidGrant
		}
		return assurance, revision, force, nil
	}
	query, args := storage.UserTableMFAEvidenceQuery(tableID, userID, source, client.ID, purpose, revision, now)
	proof, err := s.store.db.Query(ctx, rhiza.QueryRequest{SQL: query + " ORDER BY e.verified_at_unix_ms DESC,e.proof_digest LIMIT 1", Args: args, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return tableSessionAssurance{}, 0, 0, err
	}
	if len(proof.Rows) == 0 {
		captured, capturedArgs := storage.UserTableOIDCMFAEvidenceGuard(now)
		prior, err := s.store.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT os.sid FROM user_table_oidc_sessions os WHERE os.table_id=? AND os.user_id=? AND os.source_session_digest=? AND os.client_id=? AND os.mfa_purpose=? AND os.mfa_proof_digest IS NOT NULL AND os.revoked_at_unix_ms IS NULL AND os.expires_at_unix_ms>? AND ` + captured + ` ORDER BY os.authenticated_at_unix_ms DESC LIMIT 1`, Args: append([]any{tableID, userID, source, client.ID, purpose, now}, capturedArgs...), Consistency: rhiza.ConsistencyLinearizable})
		if err != nil {
			return tableSessionAssurance{}, 0, 0, err
		}
		if len(prior.Rows) == 1 {
			priorSID, ok := prior.Rows[0][0].(string)
			if !ok {
				return tableSessionAssurance{}, 0, 0, fosite.ErrInvalidGrant
			}
			reused, err := s.userTableSessionAssurance(ctx, UserTableSubject(tableID, userID), priorSID, client.ID)
			if err != nil {
				return tableSessionAssurance{}, 0, 0, err
			}
			reused.ReusedOIDCSessionID = priorSID
			return reused, revision, force, nil
		}
		if required {
			return tableSessionAssurance{}, 0, 0, fosite.ErrInvalidGrant
		}
		return assurance, revision, force, nil
	}

	digest, ok1 := proof.Rows[0][0].(string)
	verified, ok2 := proof.Rows[0][1].(int64)
	deadline, ok3 := proof.Rows[0][2].(int64)
	if !ok1 || !ok2 || !ok3 || len(digest) != 43 || deadline <= now || verified < 0 {
		return tableSessionAssurance{}, 0, 0, fosite.ErrInvalidGrant
	}
	assurance.AuthTime = time.UnixMilli(verified).UTC()
	assurance.Method = oidcAuthMethodMFA
	assurance.ProofDigest = digest
	assurance.Purpose = purpose

	return assurance, revision, force, nil
}

func (s *Server) userTableSessionAssurance(ctx context.Context, subject, sid, clientID string) (tableSessionAssurance, error) {
	guard, args := userTableSessionGuard(subject, sid, clientID, s.store.now().UTC().UnixMilli())
	result, err := s.store.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT COALESCE(os.authenticated_at_unix_ms,ls.created_at_unix_ms),os.expires_at_unix_ms,ls.auth_method,os.mfa_proof_digest,os.mfa_purpose FROM user_table_oidc_sessions os JOIN login_collection_sessions ls ON ls.token_digest=os.source_session_digest AND ls.collection_id=os.table_id AND ls.user_id=os.user_id WHERE os.sid=?` + guard, Args: append([]any{sid}, args...), Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return tableSessionAssurance{}, err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 5 {
		return tableSessionAssurance{}, fosite.ErrInvalidGrant
	}
	row := result.Rows[0]
	authTime, a := row[0].(int64)
	expires, b := row[1].(int64)
	method, c := row[2].(string)
	if !a || !b || !c || authTime < 0 {
		return tableSessionAssurance{}, fosite.ErrInvalidGrant
	}
	assurance := tableSessionAssurance{AuthTime: time.UnixMilli(authTime).UTC(), ExpiresAt: time.UnixMilli(expires).UTC(), Method: tableAuthenticationMethod(method)}
	if row[3] != nil {
		digest, ok := row[3].(string)
		purpose, ok2 := row[4].(string)
		if !ok || !ok2 || len(digest) != 43 {
			return tableSessionAssurance{}, fosite.ErrInvalidGrant
		}
		assurance.ProofDigest = digest
		assurance.Purpose = purpose
		assurance.Method = oidcAuthMethodMFA
	}
	if !validOIDCAuthMethod(assurance.Method) {
		return tableSessionAssurance{}, fosite.ErrInvalidGrant
	}
	return assurance, nil
}
