package logincollection

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	wa "github.com/go-webauthn/webauthn/webauthn"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/goauthy/internal/upstreamprovider"
	"github.com/mrchypark/rhiza"
)

const tableMFAEvidenceTTL = 5 * time.Minute

const providerMFASourceClientID = "provider_mfa_event"
const providerMFASourcePurpose = "provider_mfa_event"

// freshAccountManagementMFAGuard is used with definition alias d and session
// alias s. It preserves the ordinary primary-reauth requirement while adding
// actual, session-bound MFA for accounts that already enrolled a factor or
// whose table mandates MFA.
func freshAccountManagementMFAGuard() string {
	return `(NOT (d.force_mfa=1 OR EXISTS(SELECT 1 FROM login_collection_mfa_lifecycle lifecycle WHERE lifecycle.collection_id=s.collection_id AND lifecycle.user_id=s.user_id AND lifecycle.ever_enrolled=1))
		OR EXISTS(SELECT 1 FROM login_collection_mfa_evidence e JOIN login_collection_mfa_lifecycle lifecycle ON lifecycle.collection_id=e.collection_id AND lifecycle.user_id=e.user_id AND lifecycle.epoch=e.mfa_epoch
		WHERE e.collection_id=s.collection_id AND e.user_id=s.user_id AND e.session_digest=s.token_digest AND e.client_id='account_management' AND e.purpose='account_management'
		AND e.policy_revision=d.revision AND e.consumed_attempt IS NULL AND e.expires_at_unix_ms>` + "?" + ` AND (` + storage.UserTableMFASourceGuard() + `)))`
}

// MFAEvidence binds a successfully verified WebAuthn assertion to one table
// session and one relying client. It is intentionally not inferred from a
// credential enrollment or a session authentication-method string.
type MFAEvidence struct {
	Proof      string    `json:"proof"`
	VerifiedAt time.Time `json:"verified_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func validMFABinding(clientID, purpose string) bool {
	return clientID != "" && len(clientID) <= 256 && len(purpose) >= 1 && len(purpose) <= 64 && strings.TrimSpace(purpose) == purpose
}

func mfaCeremonyAAD(collectionID, userID, digest string) []byte {
	return []byte("goauthy/login-collection/mfa/ceremony/" + collectionID + "\x00" + userID + "\x00" + digest)
}

// BeginWebAuthnMFAStepUp starts a UV-required assertion for an already
// authenticated table user. clientID and purpose are persisted with the
// challenge, so an assertion cannot be finished for another authorization.
func (s *Store) BeginWebAuthnMFAStepUp(ctx context.Context, collectionID string, user User, sessionDigest, clientID, purpose string) (*protocol.CredentialAssertion, string, time.Time, error) {
	if s.webauthn == nil || len(sessionDigest) != 43 || !validMFABinding(clientID, purpose) || user.ID == "" {
		return nil, "", time.Time{}, ErrInvalid
	}
	d, err := s.webauthnDefinition(ctx, collectionID)
	if err != nil || user.CollectionID != collectionID || user.Disabled {
		return nil, "", time.Time{}, ErrUnauthorized
	}
	if !s.activeSession(ctx, collectionID, user.ID, sessionDigest) {
		return nil, "", time.Time{}, ErrUnauthorized
	}
	account, err := s.webAuthnAccount(ctx, collectionID, user.ID, user.Identifier, false)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "table-mfa-lifecycle-" + randomID(), SQL: `INSERT OR IGNORE INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,updated_at_unix_ms) VALUES(?,?,1,1,?)`, Args: []any{collectionID, user.ID, s.now().UTC().UnixMilli()}}); err != nil {
		return nil, "", time.Time{}, err
	}
	lifecycle, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT epoch FROM login_collection_mfa_lifecycle WHERE collection_id=? AND user_id=?", Args: []any{collectionID, user.ID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(lifecycle.Rows) != 1 || len(lifecycle.Rows[0]) != 1 {
		return nil, "", time.Time{}, ErrUnauthorized
	}
	epoch, ok := lifecycle.Rows[0][0].(int64)
	if !ok || epoch < 1 {
		return nil, "", time.Time{}, ErrInvalid
	}
	options, state, err := s.webauthn.rp.BeginLogin(account, wa.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", time.Time{}, ErrUnauthorized
	}
	code, _, err := newToken()
	if err != nil {
		return nil, "", time.Time{}, ErrInvalid
	}
	digest, err := tokenDigest(code)
	if err != nil {
		return nil, "", time.Time{}, ErrInvalid
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return nil, "", time.Time{}, ErrInvalid
	}
	sealed, err := s.sealWebAuthnValue(raw, mfaCeremonyAAD(collectionID, user.ID, digest))
	if err != nil {
		return nil, "", time.Time{}, ErrInvalid
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	expires := now.Add(s.webauthn.ttl)
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "table-mfa-start-" + digest, Statements: []rhiza.SQLStatement{
		{SQL: "DELETE FROM login_collection_webauthn_mfa_ceremonies WHERE expires_at_unix_ms<=?", Args: []any{now.UnixMilli()}},
		{SQL: `INSERT INTO login_collection_webauthn_mfa_ceremonies(code_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,session_json,expires_at_unix_ms,mfa_epoch)
			VALUES(?,?,?,?,?,?,?,?,?,?)`, Args: []any{digest, collectionID, user.ID, sessionDigest, clientID, purpose, d.Revision, base64.RawURLEncoding.EncodeToString(sealed), expires.UnixMilli(), epoch}},
	}})
	if err != nil {
		return nil, "", time.Time{}, err
	}
	return options, code, expires, nil
}

// FinishWebAuthnMFAStepUp verifies the assertion, advances the credential
// counter, and creates one opaque proof in the same transaction.
func (s *Store) FinishWebAuthnMFAStepUp(ctx context.Context, collectionID, userID, sessionDigest, clientID, purpose, code string, r *http.Request) (MFAEvidence, error) {
	if s.webauthn == nil || len(sessionDigest) != 43 || !validMFABinding(clientID, purpose) {
		return MFAEvidence{}, ErrInvalid
	}
	digest, err := tokenDigest(code)
	if err != nil {
		return MFAEvidence{}, ErrInvalid
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	row, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT policy_revision,session_json,expires_at_unix_ms,consumed_attempt,mfa_epoch FROM login_collection_webauthn_mfa_ceremonies
		WHERE code_digest=? AND collection_id=? AND user_id=? AND session_digest=? AND client_id=? AND purpose=?`, Args: []any{digest, collectionID, userID, sessionDigest, clientID, purpose}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(row.Rows) != 1 || len(row.Rows[0]) != 5 {
		return MFAEvidence{}, ErrUnauthorized
	}
	policyRevision, ok1 := row.Rows[0][0].(int64)
	encoded, ok2 := row.Rows[0][1].(string)
	expiresUnix, ok3 := row.Rows[0][2].(int64)
	epoch, ok4 := row.Rows[0][4].(int64)
	if !ok1 || !ok2 || !ok3 || !ok4 || epoch < 1 || row.Rows[0][3] != nil || expiresUnix <= now.UnixMilli() {
		return MFAEvidence{}, ErrUnauthorized
	}
	sealed, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return MFAEvidence{}, ErrInvalid
	}
	plain, err := s.openWebAuthnValue(sealed, mfaCeremonyAAD(collectionID, userID, digest))
	if err != nil {
		return MFAEvidence{}, ErrInvalid
	}
	var state wa.SessionData
	if json.Unmarshal(plain, &state) != nil {
		return MFAEvidence{}, ErrInvalid
	}
	d, err := s.webauthnDefinition(ctx, collectionID)
	if err != nil || d.Revision != policyRevision || !s.activeSession(ctx, collectionID, userID, sessionDigest) {
		return MFAEvidence{}, ErrUnauthorized
	}
	user, err := s.UserByID(ctx, collectionID, userID)
	if err != nil {
		return MFAEvidence{}, ErrUnauthorized
	}
	account, err := s.webAuthnAccount(ctx, collectionID, userID, user.Identifier, false)
	if err != nil {
		return MFAEvidence{}, err
	}
	credential, err := s.webauthn.rp.FinishLogin(account, state, r)
	if err != nil {
		return MFAEvidence{}, ErrUnauthorized
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	old, oldOK := account.signCountByID[credentialID]
	version, versionOK := account.versionByID[credentialID]
	if !oldOK || !versionOK || (old > 0 && int64(credential.Authenticator.SignCount) <= old) {
		return MFAEvidence{}, ErrInvalid
	}
	rawCredential, err := json.Marshal(credential)
	if err != nil {
		return MFAEvidence{}, ErrInvalid
	}
	storedCredential, err := s.sealWebAuthnValue(rawCredential, credentialAAD(collectionID, userID))
	if err != nil {
		return MFAEvidence{}, ErrInvalid
	}
	proof, proofDigest, err := newToken()
	if err != nil {
		return MFAEvidence{}, ErrInvalid
	}
	attempt, err := randomToken(16)
	if err != nil {
		return MFAEvidence{}, ErrInvalid
	}
	proofExpires := now.Add(tableMFAEvidenceTTL)
	one := int64(1)
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "table-mfa-finish-" + attempt, Statements: []rhiza.SQLStatement{
		{SQL: `UPDATE login_collection_webauthn_mfa_ceremonies SET consumed_attempt=?,consumed_at_unix_ms=? WHERE code_digest=? AND collection_id=? AND user_id=? AND session_digest=? AND client_id=? AND purpose=? AND policy_revision=? AND mfa_epoch=? AND consumed_attempt IS NULL AND expires_at_unix_ms>?
			AND EXISTS(SELECT 1 FROM login_collection_definitions d WHERE d.id=? AND d.enabled=1 AND d.revision=?)
			AND EXISTS(SELECT 1 FROM login_collection_mfa_lifecycle l WHERE l.collection_id=? AND l.user_id=? AND l.epoch=?)
			AND EXISTS(SELECT 1 FROM login_collection_sessions s WHERE s.token_digest=? AND s.collection_id=? AND s.user_id=? AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>?)`, Args: []any{attempt, now.UnixMilli(), digest, collectionID, userID, sessionDigest, clientID, purpose, policyRevision, epoch, now.UnixMilli(), collectionID, policyRevision, collectionID, userID, epoch, sessionDigest, collectionID, userID, now.UnixMilli()}, ExpectedRowsAffected: &one},
		{SQL: `UPDATE login_collection_webauthn_credentials SET credential_json=?,sign_count=?,credential_version=credential_version+1,last_used_at_unix_ms=? WHERE collection_id=? AND user_id=? AND credential_id=? AND sign_count=? AND credential_version=?
			AND EXISTS(SELECT 1 FROM login_collection_webauthn_mfa_ceremonies WHERE code_digest=? AND consumed_attempt=?)`, Args: []any{base64.RawURLEncoding.EncodeToString(storedCredential), int64(credential.Authenticator.SignCount), now.UnixMilli(), collectionID, userID, credentialID, old, version, digest, attempt}, ExpectedRowsAffected: &one},
		{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch)
			SELECT ?,?,?,?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM login_collection_webauthn_mfa_ceremonies WHERE code_digest=? AND consumed_attempt=?)`, Args: []any{proofDigest, collectionID, userID, sessionDigest, clientID, purpose, policyRevision, now.UnixMilli(), proofExpires.UnixMilli(), epoch, digest, attempt}, ExpectedRowsAffected: &one},
	}})
	if err != nil || result.RowsAffected < 3 {
		return MFAEvidence{}, ErrConflict
	}
	return MFAEvidence{Proof: proof, VerifiedAt: now, ExpiresAt: proofExpires}, nil
}

// CurrentMFAEvidence returns the authenticated event for OIDC claim creation.
// Its verified time is immutable and never replaced by a refresh or redirect.
func (s *Store) CurrentMFAEvidence(ctx context.Context, collectionID, userID, sessionDigest, clientID, purpose string, revision int64) (MFAEvidence, error) {
	if len(sessionDigest) != 43 || !validMFABinding(clientID, purpose) || revision < 1 {
		return MFAEvidence{}, ErrInvalid
	}
	now := s.now().UTC().UnixMilli()
	query, args := storage.UserTableMFAEvidenceQuery(collectionID, userID, sessionDigest, clientID, purpose, revision, now)
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: query + " ORDER BY verified_at_unix_ms DESC LIMIT 1", Args: args, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return MFAEvidence{}, err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 3 {
		return MFAEvidence{}, ErrUnauthorized
	}
	_, ok1 := result.Rows[0][0].(string)
	verified, ok2 := result.Rows[0][1].(int64)
	expires, ok3 := result.Rows[0][2].(int64)
	if !ok1 || !ok2 || !ok3 {
		return MFAEvidence{}, ErrInvalid
	}
	return MFAEvidence{VerifiedAt: time.UnixMilli(verified).UTC(), ExpiresAt: time.UnixMilli(expires).UTC()}, nil
}

func (s *Store) activeSession(ctx context.Context, collectionID, userID, sessionDigest string) bool {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT 1 FROM login_collection_sessions WHERE " + activeTableSession, Args: []any{sessionDigest, collectionID, userID, s.now().UTC().UnixMilli()}, Consistency: rhiza.ConsistencyLinearizable})
	return err == nil && len(result.Rows) == 1
}

// MFAEvidenceValid is the OAuth admission predicate. It does not consume the
// evidence, so authorization-code exchange can recheck it at final commit.
func (s *Store) MFAEvidenceValid(ctx context.Context, collectionID, userID, sessionDigest, clientID, purpose string, revision int64) (bool, error) {
	if len(sessionDigest) != 43 || !validMFABinding(clientID, purpose) || revision < 1 {
		return false, ErrInvalid
	}
	now := s.now().UTC().UnixMilli()
	guard, args := storage.UserTableMFAEvidenceGuard(collectionID, userID, sessionDigest, clientID, purpose, revision, now)
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT 1 WHERE " + guard, Args: args, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return false, err
	}
	return len(result.Rows) == 1, nil
}

// TrustedProviderMFASnapshot returns a non-secret snapshot only when this
// table explicitly trusts the provider and its signature-verified ID token
// matches the provider's configured MFA claim mapping.
func TrustedProviderMFASnapshot(d Definition, provider OIDCProviderConfig, claims *upstreamprovider.IDTokenClaims) (string, bool, error) {
	if !slices.Contains(d.TrustedMFAProviderIDs, provider.Info.ID) || provider.Config.NormalizedKind() != upstreamprovider.ProviderKindOIDC || claims == nil || provider.Config.MFAClaimPath == nil {
		return "", false, nil
	}
	raw := claims.RawClaims()
	if len(raw) == 0 {
		return "", false, nil
	}
	matched, err := upstreamprovider.EvaluateClaimMapping(raw, provider.Config.MFAClaimPath, provider.Config.MFAClaimValue)
	if err != nil {
		return "", false, err
	}
	if matched == nil || !*matched {
		return "", false, nil
	}
	snapshot, err := json.Marshal(struct {
		ProviderID     string `json:"provider_id"`
		ProviderSource string `json:"provider_source"`
		RuntimeVersion string `json:"runtime_version"`
		Issuer         string `json:"issuer"`
		ClientID       string `json:"client_id"`
		MFAClaimPath   string `json:"mfa_claim_path"`
		MFAClaimValue  string `json:"mfa_claim_value"`
	}{provider.Info.ID, provider.Config.ProviderSource, provider.Config.RuntimeVersion, provider.Config.Issuer, provider.Config.ClientID, *provider.Config.MFAClaimPath, optionalString(provider.Config.MFAClaimValue)})
	if err != nil {
		return "", false, err
	}
	return string(snapshot), true, nil
}

func optionalString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

// RecordTrustedProviderMFAEvidence stores an upstream assertion only after the
// caller has validated its signed MFA claim with TrustedProviderMFASnapshot.
// The proof is still bound to one table session, client, purpose, policy
// revision, and MFA epoch.
func (s *Store) RecordTrustedProviderMFAEvidence(ctx context.Context, collectionID, userID, sessionDigest, clientID, purpose, providerID, snapshot string, verifiedAt time.Time, revision int64) (MFAEvidence, error) {
	if len(sessionDigest) != 43 || !validMFABinding(clientID, purpose) || !providerIDPattern.MatchString(providerID) || snapshot == "" || revision < 1 {
		return MFAEvidence{}, ErrInvalid
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	verifiedAt = verifiedAt.UTC().Truncate(time.Millisecond)
	if verifiedAt.IsZero() || verifiedAt.After(now) || !verifiedAt.Add(tableMFAEvidenceTTL).After(now) {
		return MFAEvidence{}, ErrUnauthorized
	}
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "table-mfa-provider-lifecycle-" + randomID(), SQL: `INSERT OR IGNORE INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,updated_at_unix_ms) VALUES(?,?,1,0,?)`, Args: []any{collectionID, userID, now.UnixMilli()}}); err != nil {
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
	_, proofDigest, err := newToken()
	if err != nil {
		return MFAEvidence{}, ErrInvalid
	}
	expires := verifiedAt.Add(tableMFAEvidenceTTL)
	one := int64(1)
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "table-mfa-provider-" + randomID(), Statements: []rhiza.SQLStatement{{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch,source,provider_id,provider_snapshot_json)
		SELECT ?,?,?,?,?,?,?,?,?,?,'upstream_provider',?,? WHERE EXISTS(SELECT 1 FROM login_collection_definitions d JOIN json_each(d.trusted_mfa_provider_ids_json) t WHERE d.id=? AND d.enabled=1 AND d.revision=? AND t.value=?)
		AND EXISTS(SELECT 1 FROM login_collection_mfa_lifecycle l WHERE l.collection_id=? AND l.user_id=? AND l.epoch=?)
		AND EXISTS(SELECT 1 FROM login_collection_sessions s WHERE s.token_digest=? AND s.collection_id=? AND s.user_id=? AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>?)`, Args: []any{proofDigest, collectionID, userID, sessionDigest, clientID, purpose, revision, verifiedAt.UnixMilli(), expires.UnixMilli(), epoch, providerID, snapshot, collectionID, revision, providerID, collectionID, userID, epoch, sessionDigest, collectionID, userID, now.UnixMilli()}, ExpectedRowsAffected: &one},
		{SQL: `UPDATE login_collection_mfa_lifecycle SET ever_enrolled=1,updated_at_unix_ms=? WHERE collection_id=? AND user_id=? AND epoch=?
 AND EXISTS(SELECT 1 FROM login_collection_mfa_evidence e JOIN login_collection_definitions d ON d.id=e.collection_id JOIN login_collection_users u ON u.collection_id=e.collection_id AND u.id=e.user_id
 WHERE e.proof_digest=? AND e.collection_id=login_collection_mfa_lifecycle.collection_id AND e.user_id=login_collection_mfa_lifecycle.user_id AND e.mfa_epoch=login_collection_mfa_lifecycle.epoch AND e.policy_revision=d.revision AND d.enabled=1 AND u.disabled=0 AND (` + storage.UserTableMFASourceGuard() + `))`, Args: []any{now.UnixMilli(), collectionID, userID, epoch, proofDigest}, ExpectedRowsAffected: &one},
	}})
	if err != nil {
		return MFAEvidence{}, err
	}
	return MFAEvidence{VerifiedAt: verifiedAt, ExpiresAt: expires}, nil
}

// RecordTrustedProviderMFASourceEvent retains a verified upstream assertion in
// an internal-only binding. It cannot satisfy a relying client until
// BindTrustedProviderMFAEvidence creates a precise client/purpose binding.
func (s *Store) RecordTrustedProviderMFASourceEvent(ctx context.Context, collectionID, userID, sessionDigest, providerID, snapshot string, verifiedAt time.Time, revision int64) (MFAEvidence, error) {
	return s.RecordTrustedProviderMFAEvidence(ctx, collectionID, userID, sessionDigest, providerMFASourceClientID, providerMFASourcePurpose, providerID, snapshot, verifiedAt, revision)
}

// BindTrustedProviderMFAEvidence derives a client-bound proof from the
// callback's internal upstream event. It preserves the original verification
// timestamp, expiry, epoch, and provider snapshot; binding never extends TTL.
func (s *Store) BindTrustedProviderMFAEvidence(ctx context.Context, collectionID, userID, sessionDigest, clientID, purpose string, revision int64) (MFAEvidence, error) {
	if len(sessionDigest) != 43 || !validMFABinding(clientID, purpose) || revision < 1 {
		return MFAEvidence{}, ErrInvalid
	}
	_, targetDigest, err := newToken()
	if err != nil {
		return MFAEvidence{}, ErrInvalid
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	one := int64(1)
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "table-mfa-bind-" + randomID(), Statements: []rhiza.SQLStatement{{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch,source,provider_id,provider_snapshot_json)
		SELECT ?,e.collection_id,e.user_id,e.session_digest,?,?,e.policy_revision,e.verified_at_unix_ms,e.expires_at_unix_ms,e.mfa_epoch,e.source,e.provider_id,e.provider_snapshot_json
		FROM login_collection_mfa_evidence e
		JOIN login_collection_sessions s ON s.token_digest=e.session_digest AND s.collection_id=e.collection_id AND s.user_id=e.user_id
		JOIN login_collection_users u ON u.id=e.user_id AND u.collection_id=e.collection_id
		JOIN login_collection_definitions d ON d.id=e.collection_id
		JOIN login_collection_mfa_lifecycle l ON l.collection_id=e.collection_id AND l.user_id=e.user_id AND l.epoch=e.mfa_epoch
		WHERE e.collection_id=? AND e.user_id=? AND e.session_digest=? AND e.client_id=? AND e.purpose=? AND e.policy_revision=?
		AND e.source='upstream_provider' AND e.consumed_attempt IS NULL AND e.expires_at_unix_ms>? AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>?
		AND u.disabled=0 AND d.enabled=1 AND d.revision=? AND (` + storage.UserTableMFASourceGuard() + `) ORDER BY e.verified_at_unix_ms DESC,e.proof_digest LIMIT 1`, Args: []any{targetDigest, clientID, purpose, collectionID, userID, sessionDigest, providerMFASourceClientID, providerMFASourcePurpose, revision, now.UnixMilli(), now.UnixMilli(), revision}, ExpectedRowsAffected: &one}}})
	if err != nil || result.RowsAffected != 1 {
		return MFAEvidence{}, ErrUnauthorized
	}
	return s.CurrentMFAEvidence(ctx, collectionID, userID, sessionDigest, clientID, purpose, revision)
}
