// Package device stores RFC 8628 device authorization state in Rhiza.
package device

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

const (
	DefaultExpiry   = 10 * time.Minute
	DefaultInterval = 5 * time.Second
	claimLease      = 30 * time.Second
	StatusPending   = "pending"
	StatusSlowDown  = "slow_down"
	StatusDenied    = "denied"
	StatusExpired   = "expired"
	StatusClaimed   = "claimed"
)

var ErrInvalid = errors.New("invalid device grant")
var ErrInvalidTarget = errors.New("invalid resource target")

type Grant struct {
	DeviceCode, UserCode string
	ExpiresAt            time.Time
	Interval             time.Duration
	UserTableID          string
}
type PollResult struct {
	MFAVerified                                          bool
	Status, ClaimToken, Subject, ManagedClientGeneration string
	UserTableID, SourceSessionDigest, TableOIDCSessionID string
	Resource                                             string
	Scopes                                               []string
}
type database interface {
	storage.Executor
	Query(context.Context, rhiza.QueryRequest) (rhiza.QueryResponse, error)
}

type Store struct {
	db  database
	now func() time.Time
}

func NewStore(db database) *Store {
	if embedded, ok := db.(*rhiza.DB); ok && embedded == nil {
		db = nil
	}
	return &Store{db: db, now: time.Now}
}

// User codes follow RFC 8628 Section 6.1: 8 uppercase consonants from the
// 20-character alphabet (BCDFGHJKLMNPQRSTVWXZ), grouped as XXXX-XXXX.
// Input normalization ignores ASCII spaces and hyphens and folds ASCII letters
// to uppercase before hashing, so users can type the displayed code naturally.
func NormalizeUserCode(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "", "\t", "", "\n", "", "\r", "").Replace(code))
}

// FormatUserCode formats a normalized 8-character RFC 8628 user code as
// XXXX-XXXX for display and redirect URLs. Non-8-character inputs (such as
// empty or legacy codes) are returned in normalized uppercase form.
func FormatUserCode(code string) string {
	normalized := NormalizeUserCode(code)
	if len(normalized) == 8 {
		return normalized[:4] + "-" + normalized[4:]
	}
	return normalized
}

func (s *Store) Create(ctx context.Context, clientID string, scopes []string, now time.Time) (Grant, error) {
	return s.create(ctx, clientID, scopes, ClientBinding{}, now)
}

// CreateWithBinding persists only the exact managed policy authenticated by
// the HTTP request. Bootstrap and DCR clients use the zero binding.
func (s *Store) CreateWithBinding(ctx context.Context, clientID string, scopes []string, binding ClientBinding, now time.Time) (Grant, error) {
	return s.create(ctx, clientID, scopes, binding, now)
}

func (s *Store) create(ctx context.Context, clientID string, scopes []string, binding ClientBinding, now time.Time) (Grant, error) {
	managed := binding.ID != "" || binding.Generation != "" || binding.Revision != 0 || binding.UserTableID != ""
	if s == nil || s.db == nil || clientID == "" || len(scopes) > 32 || managed && (binding.ID != clientID || binding.Generation == "" || binding.Revision < 1) {
		return Grant{}, ErrInvalid
	}
	if !validResourceOrEmpty(binding.Resource) {
		return Grant{}, ErrInvalidTarget
	}
	encodedScopes, err := json.Marshal(scopes)
	if err != nil {
		return Grant{}, err
	}
	// Admin grants use the existing global-session path. Only service tables
	// need a captured table OIDC session. Keep the managed binding fence below.
	storedTableID := binding.UserTableID
	if storedTableID == "_admin" {
		storedTableID = ""
	}
	now = now.UTC().Truncate(time.Millisecond)
	for i := 0; i < 4; i++ {
		deviceCode, err := randomCode(32)
		if err != nil {
			return Grant{}, err
		}
		userCode, err := randomUserCode()
		if err != nil {
			return Grant{}, err
		}
		deviceDigest, userDigest := digest(deviceCode), digest(NormalizeUserCode(userCode))
		grant := Grant{DeviceCode: deviceCode, UserCode: userCode, ExpiresAt: now.Add(DefaultExpiry), Interval: DefaultInterval, UserTableID: storedTableID}
		id := "device-create/" + deviceDigest[:24]
		generation := nilIfEmpty(binding.Generation)
		statement := rhiza.SQLStatement{SQL: `INSERT INTO oauth_device_grants
			(device_code_digest,user_code_digest,client_id,managed_client_generation,table_id,resource,scopes_json,state,expires_at_unix_ms,interval_seconds,next_poll_at_unix_ms,created_at_unix_ms)
			SELECT ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ? WHERE
			((? IS NULL AND NOT EXISTS (SELECT 1 FROM managed_oauth_clients WHERE id=?)) OR
			 (? IS NOT NULL AND EXISTS (SELECT 1 FROM managed_oauth_clients WHERE id=? AND generation=? AND revision=? AND enabled=1 AND deleted=0
				AND (?='' OR COALESCE(json_extract(metadata_json,'$.user_table_id'),'_admin')=?))))`, Args: []any{deviceDigest, userDigest, clientID, generation, nilIfEmpty(storedTableID), nilIfEmpty(binding.Resource), string(encodedScopes), grant.ExpiresAt.UnixMilli(), int64(DefaultInterval / time.Second), now.UnixMilli(), now.UnixMilli(), generation, clientID, generation, clientID, binding.Generation, binding.Revision, binding.UserTableID, binding.UserTableID}}
		if binding.UserTableID == "" {
			statement = rhiza.SQLStatement{SQL: `INSERT INTO oauth_device_grants
				(device_code_digest,user_code_digest,client_id,managed_client_generation,resource,scopes_json,state,expires_at_unix_ms,interval_seconds,next_poll_at_unix_ms,created_at_unix_ms)
				SELECT ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ? WHERE
				((? IS NULL AND NOT EXISTS (SELECT 1 FROM managed_oauth_clients WHERE id=?)) OR
				 (? IS NOT NULL AND EXISTS (SELECT 1 FROM managed_oauth_clients WHERE id=? AND generation=? AND revision=? AND enabled=1 AND deleted=0)))`, Args: []any{deviceDigest, userDigest, clientID, generation, nilIfEmpty(binding.Resource), string(encodedScopes), grant.ExpiresAt.UnixMilli(), int64(DefaultInterval / time.Second), now.UnixMilli(), now.UnixMilli(), generation, clientID, generation, clientID, binding.Generation, binding.Revision}}
		}
		response, execErr := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: id, SQL: statement.SQL, Args: statement.Args})
		err = execErr
		if err == nil && response.RowsAffected != 1 {
			err = ErrInvalid
		}
		if err == nil {
			return grant, nil
		}
		recovered, collision, reconcileErr := s.recoverCreateBound(ctx, deviceDigest, userDigest, clientID, binding.Generation, binding.UserTableID, binding.Resource, string(encodedScopes), grant)
		if reconcileErr != nil {
			return Grant{}, err
		}
		if recovered {
			return grant, nil
		}
		if !collision {
			return Grant{}, err
		}
	}
	return Grant{}, fmt.Errorf("%w: code collision", ErrInvalid)
}

// recoverCreate distinguishes a replicated commit whose response was lost from
// an actual digest collision. It never turns infrastructure failures into an
// apparently harmless collision.
func (s *Store) recoverCreate(ctx context.Context, deviceDigest, userDigest, clientID, generation, resource, scopes string, grant Grant) (recovered, collision bool, err error) {
	return s.recoverCreateBound(ctx, deviceDigest, userDigest, clientID, generation, "", resource, scopes, grant)
}

func (s *Store) recoverCreateBound(ctx context.Context, deviceDigest, userDigest, clientID, generation, tableID, resource, scopes string, grant Grant) (recovered, collision bool, err error) {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT device_code_digest,user_code_digest,client_id,managed_client_generation,table_id,resource,scopes_json,expires_at_unix_ms,interval_seconds
		FROM oauth_device_grants WHERE device_code_digest = ? OR user_code_digest = ?`, Args: []any{deviceDigest, userDigest}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return false, false, err
	}
	if len(result.Rows) == 0 {
		return false, false, nil
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 9 {
		return false, true, nil
	}
	row := result.Rows[0]
	storedDevice, deviceOK := row[0].(string)
	storedUser, userOK := row[1].(string)
	storedClient, clientOK := row[2].(string)
	storedGeneration, generationOK := row[3].(string)
	storedTable, tableOK := row[4].(string)
	if row[4] == nil {
		storedTable, tableOK = "", true
	}
	storedResource, resourceOK := row[5].(string)
	if row[5] == nil {
		storedResource, resourceOK = "", true
	}
	storedScopes, scopesOK := row[6].(string)
	expires, expiresOK := row[7].(int64)
	interval, intervalOK := row[8].(int64)
	if (generationOK || row[3] == nil) && deviceOK && userOK && clientOK && tableOK && resourceOK && scopesOK && expiresOK && intervalOK && storedDevice == deviceDigest && storedUser == userDigest && storedClient == clientID && (storedGeneration == generation || row[3] == nil && generation == "") && storedTable == tableID && storedResource == resource && storedScopes == scopes && expires == grant.ExpiresAt.UnixMilli() && interval == int64(DefaultInterval/time.Second) {
		return true, false, nil
	}
	return false, true, nil
}

func (s *Store) Approve(ctx context.Context, userCode, subject string, now time.Time) error {
	return s.ApproveWithMFA(ctx, userCode, subject, false, now)
}

// ApproveWithMFA accepts evidence only from the server's authenticated browser session.
func (s *Store) ApproveWithMFA(ctx context.Context, userCode, subject string, mfa bool, now time.Time) error {
	return s.decide(ctx, userCode, subject, "approved", mfa, "", nil, now)
}

// ApproveWithMFAAndSessionGuard commits approval only while the authenticating
// browser session remains valid. The guard is built at mutation time so session
// revocation and grant decision are ordered by the same storage write.
func (s *Store) ApproveWithMFAAndSessionGuard(ctx context.Context, userCode, subject, sessionID string, mfa bool, guard func() (string, []any), now time.Time) error {
	if guard == nil || sessionID == "" {
		return ErrInvalid
	}
	return s.decide(ctx, userCode, subject, "approved", mfa, sessionID, guard, now)
}

// ApproveUserTableWithMFAAndSessionGuard ties a service-table approval to the
// direct table session that authenticated it. The stored digest is later used
// to create the OAuth session and to reject revocation races at token issue.
func (s *Store) ApproveUserTableWithMFAAndSessionGuard(ctx context.Context, userCode, subject, tableID, sessionID string, mfa bool, guard func() (string, []any), now time.Time) error {
	if tableID == "" || sessionID == "" || guard == nil {
		return ErrInvalid
	}
	return s.decideTable(ctx, userCode, subject, tableID, sessionID, mfa, guard, now)
}

func (s *Store) Deny(ctx context.Context, userCode string, now time.Time) error {
	return s.decide(ctx, userCode, "", "denied", false, "", nil, now)
}

// DenyWithSessionGuard applies the same commit-time browser-session fence to
// denial decisions as approval decisions.
func (s *Store) DenyWithSessionGuard(ctx context.Context, userCode, sessionID string, guard func() (string, []any), now time.Time) error {
	if guard == nil || sessionID == "" {
		return ErrInvalid
	}
	return s.decide(ctx, userCode, "", "denied", false, sessionID, guard, now)
}

func (s *Store) decide(ctx context.Context, userCode, subject, state string, mfa bool, sessionID string, sessionGuard func() (string, []any), now time.Time) error {
	if s == nil || s.db == nil || NormalizeUserCode(userCode) == "" || (state == "approved" && subject == "") {
		return ErrInvalid
	}
	d := digest(NormalizeUserCode(userCode))
	now = now.UTC().Truncate(time.Millisecond)
	id := "device-decide/" + digest(fmt.Sprint(d, "/", state, "/", now.UnixMilli(), "/", mfa, "/", subject, "/", sessionID))
	sql := `UPDATE oauth_device_grants SET state = ?, subject = ?, decision_attempt = ?, mfa_verified = ?, claim_token_digest = NULL, claim_until_unix_ms = NULL
		WHERE user_code_digest = ? AND state = 'pending' AND expires_at_unix_ms > ?
	 AND (? = 'denied' OR ? = 1 OR NOT EXISTS (SELECT 1 FROM managed_oauth_clients c WHERE c.id=oauth_device_grants.client_id AND c.force_mfa=1))`
	args := []any{state, nilIfEmpty(subject), id, mfa, d, now.UnixMilli(), state, mfa}
	if sessionGuard != nil {
		guardSQL, guardArgs := sessionGuard()
		if strings.TrimSpace(guardSQL) == "" {
			return ErrInvalid
		}
		sql += " AND (" + guardSQL + ")"
		args = append(args, guardArgs...)
	}
	response, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: id, SQL: sql, Args: args})
	if err != nil {
		if s.decisionApplied(ctx, d, state, subject, id, now) {
			return nil
		}
		return err
	}
	if response.RowsAffected != 0 {
		return nil
	}
	return ErrInvalid
}

func (s *Store) decideTable(ctx context.Context, userCode, subject, tableID, sessionID string, mfa bool, sessionGuard func() (string, []any), now time.Time) error {
	if s == nil || s.db == nil || NormalizeUserCode(userCode) == "" || subject == "" || tableID == "" || len(sessionID) != 43 {
		return ErrInvalid
	}
	d := digest(NormalizeUserCode(userCode))
	now = now.UTC().Truncate(time.Millisecond)
	capture, err := s.tableApprovalCapture(ctx, d, subject, tableID, sessionID, mfa, now)
	if err != nil {
		return err
	}
	sid, err := randomCode(32)
	if err != nil {
		return err
	}
	id := "device-decide-table/" + digest(fmt.Sprint(d, "/", tableID, "/", subject, "/", sessionID, "/", now.UnixMilli(), "/", mfa))
	guardSQL, guardArgs := sessionGuard()
	if strings.TrimSpace(guardSQL) == "" {
		return ErrInvalid
	}
	one := int64(1)
	proofSQL, proofArgs := "", []any(nil)
	if capture.reusedSID != "" {
		capturedSQL, capturedArgs := storage.UserTableOIDCMFAEvidenceGuard(now.UnixMilli())
		proofSQL = ` AND EXISTS(SELECT 1 FROM user_table_oidc_sessions os WHERE os.sid=? AND os.table_id=? AND os.user_id=? AND os.source_session_digest=? AND os.client_id=? AND os.mfa_purpose='device_approve' AND os.mfa_proof_digest=? AND os.authenticated_at_unix_ms=? AND ` + capturedSQL + `)`
		proofArgs = append([]any{capture.reusedSID, tableID, capture.userID, sessionID, capture.clientID, capture.proof, capture.authenticatedAt}, capturedArgs...)
	} else if capture.proof != "" {
		proofSQL, proofArgs = storage.UserTableDeviceApprovalEvidenceGuard(tableID, capture.userID, sessionID, capture.clientID, "device_approve", capture.revision, now.UnixMilli(), capture.proof, capture.authenticatedAt)
		proofSQL = " AND (" + proofSQL + ")"
	}
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: id, Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO user_table_oidc_sessions(sid,client_id,table_id,user_id,source_session_digest,expires_at_unix_ms,mfa_proof_digest,mfa_purpose,authenticated_at_unix_ms)
			SELECT ?,?,?,?,?,?,?,?,?
			WHERE EXISTS (SELECT 1 FROM login_collection_sessions ls JOIN login_collection_users u ON u.collection_id=ls.collection_id AND u.id=ls.user_id JOIN login_collection_definitions d ON d.id=ls.collection_id
				WHERE ls.token_digest=? AND ls.collection_id=? AND ls.user_id=? AND ls.revoked_at_unix_ms IS NULL AND ls.expires_at_unix_ms>? AND u.disabled=0 AND d.enabled=1 AND d.revision=? AND d.force_mfa=? AND ?='ut:' || u.collection_id || ':' || u.id)
			AND EXISTS (SELECT 1 FROM managed_oauth_clients c WHERE c.id=? AND c.generation=? AND c.revision=? AND c.enabled=1 AND c.deleted=0 AND json_extract(c.metadata_json,'$.user_table_id')=? AND c.force_mfa=?)
			AND (` + guardSQL + `)` + proofSQL,
			Args: append([]any{sid, capture.clientID, tableID, capture.userID, sessionID, capture.expires, nilIfEmpty(capture.proof), nilIfEmpty(capture.purpose), nilIfNoProof(capture.proof, capture.authenticatedAt), sessionID, tableID, capture.userID, now.UnixMilli(), capture.revision, capture.tableForce, subject, capture.clientID, capture.generation, capture.clientRevision, tableID, capture.clientForce}, append(guardArgs, proofArgs...)...), ExpectedRowsAffected: &one},
		{SQL: `UPDATE oauth_device_grants SET state='approved',subject=?,source_session_digest=?,table_oidc_session_id=?,decision_attempt=?,mfa_verified=?,claim_token_digest=NULL,claim_until_unix_ms=NULL
			WHERE user_code_digest=? AND state='pending' AND expires_at_unix_ms>? AND table_id=?
			AND EXISTS (SELECT 1 FROM managed_oauth_clients c WHERE c.id=oauth_device_grants.client_id AND c.generation=oauth_device_grants.managed_client_generation AND c.generation=? AND c.revision=? AND c.enabled=1 AND c.deleted=0 AND json_extract(c.metadata_json,'$.user_table_id')=oauth_device_grants.table_id AND c.force_mfa=?)
			AND EXISTS (SELECT 1 FROM user_table_oidc_sessions os WHERE os.sid=? AND os.client_id=oauth_device_grants.client_id AND os.table_id=oauth_device_grants.table_id AND os.user_id=? AND os.source_session_digest=? AND os.expires_at_unix_ms=?)`,
			Args: []any{subject, sessionID, sid, id, mfa, d, now.UnixMilli(), tableID, capture.generation, capture.clientRevision, capture.clientForce, sid, capture.userID, sessionID, capture.expires}, ExpectedRowsAffected: &one},
	}})
	if err != nil {
		return err
	}
	return nil
}

type tableApprovalCapture struct {
	clientID, generation, userID, proof, purpose, reusedSID string
	expires, revision, authenticatedAt, clientRevision      int64
	tableForce, clientForce                                 int64
}

func (s *Store) tableApprovalCapture(ctx context.Context, userDigest, subject, tableID, sessionID string, mfa bool, now time.Time) (tableApprovalCapture, error) {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT g.client_id,g.managed_client_generation,c.revision,u.id,ls.expires_at_unix_ms,d.revision,d.force_mfa,c.force_mfa
		FROM oauth_device_grants g JOIN managed_oauth_clients c ON c.id=g.client_id AND c.generation=g.managed_client_generation
		JOIN login_collection_sessions ls ON ls.token_digest=? AND ls.collection_id=g.table_id
		JOIN login_collection_users u ON u.collection_id=ls.collection_id AND u.id=ls.user_id
		JOIN login_collection_definitions d ON d.id=ls.collection_id
		WHERE g.user_code_digest=? AND g.state='pending' AND g.expires_at_unix_ms>? AND g.table_id=? AND c.enabled=1 AND c.deleted=0
		AND json_extract(c.metadata_json,'$.user_table_id')=g.table_id AND ls.revoked_at_unix_ms IS NULL AND ls.expires_at_unix_ms>? AND u.disabled=0 AND d.enabled=1`, Args: []any{sessionID, userDigest, now.UnixMilli(), tableID, now.UnixMilli()}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 8 {
		return tableApprovalCapture{}, ErrInvalid
	}
	v := result.Rows[0]
	out := tableApprovalCapture{}
	var ok bool
	if out.clientID, ok = v[0].(string); !ok || out.clientID == "" {
		return tableApprovalCapture{}, ErrInvalid
	}
	if out.generation, ok = v[1].(string); !ok || out.generation == "" {
		return tableApprovalCapture{}, ErrInvalid
	}
	if out.clientRevision, ok = v[2].(int64); !ok || out.clientRevision < 1 {
		return tableApprovalCapture{}, ErrInvalid
	}
	if out.userID, ok = v[3].(string); !ok || subject != "ut:"+tableID+":"+out.userID {
		return tableApprovalCapture{}, ErrInvalid
	}
	for i, target := range []*int64{&out.expires, &out.revision, &out.tableForce, &out.clientForce} {
		if *target, ok = v[i+4].(int64); !ok {
			return tableApprovalCapture{}, ErrInvalid
		}
	}
	if out.expires <= now.UnixMilli() || out.revision < 1 || (out.tableForce != 0 && out.tableForce != 1) || (out.clientForce != 0 && out.clientForce != 1) || (out.tableForce == 1 || out.clientForce == 1) && !mfa {
		return tableApprovalCapture{}, ErrInvalid
	}
	if !mfa {
		return out, nil
	}
	query, args := storage.UserTableMFAEvidenceQuery(tableID, out.userID, sessionID, out.clientID, "device_approve", out.revision, now.UnixMilli())
	proof, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: query + " ORDER BY e.verified_at_unix_ms DESC,e.proof_digest LIMIT 1", Args: args, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return tableApprovalCapture{}, err
	}
	if len(proof.Rows) == 1 && len(proof.Rows[0]) == 3 {
		if out.proof, ok = proof.Rows[0][0].(string); !ok || len(out.proof) != 43 {
			return tableApprovalCapture{}, ErrInvalid
		}
		if out.authenticatedAt, ok = proof.Rows[0][1].(int64); !ok || out.authenticatedAt < 0 {
			return tableApprovalCapture{}, ErrInvalid
		}
		out.purpose = "device_approve"
		return out, nil
	}
	capturedSQL, capturedArgs := storage.UserTableOIDCMFAEvidenceGuard(now.UnixMilli())
	captured, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT os.sid,os.mfa_proof_digest,os.authenticated_at_unix_ms FROM user_table_oidc_sessions os
		WHERE os.table_id=? AND os.user_id=? AND os.source_session_digest=? AND os.client_id=? AND os.mfa_purpose='device_approve' AND os.mfa_proof_digest IS NOT NULL AND os.revoked_at_unix_ms IS NULL AND os.expires_at_unix_ms>? AND ` + capturedSQL + ` ORDER BY os.authenticated_at_unix_ms DESC,os.sid LIMIT 1`, Args: append([]any{tableID, out.userID, sessionID, out.clientID, now.UnixMilli()}, capturedArgs...), Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(captured.Rows) != 1 || len(captured.Rows[0]) != 3 {
		return tableApprovalCapture{}, ErrInvalid
	}
	if out.reusedSID, ok = captured.Rows[0][0].(string); !ok || len(out.reusedSID) != 43 {
		return tableApprovalCapture{}, ErrInvalid
	}
	if out.proof, ok = captured.Rows[0][1].(string); !ok || len(out.proof) != 43 {
		return tableApprovalCapture{}, ErrInvalid
	}
	if out.authenticatedAt, ok = captured.Rows[0][2].(int64); !ok || out.authenticatedAt < 0 {
		return tableApprovalCapture{}, ErrInvalid
	}
	out.purpose = "device_approve"
	return out, nil
}

func (s *Store) validTableApproval(ctx context.Context, deviceDigest, clientID string, now time.Time) (bool, error) {
	evidenceSQL, evidenceArgs := storage.UserTableOIDCMFAEvidenceGuard(now.UnixMilli())
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT 1 FROM oauth_device_grants g
		JOIN managed_oauth_clients c ON c.id=g.client_id AND c.generation=g.managed_client_generation
		JOIN user_table_oidc_sessions os ON os.sid=g.table_oidc_session_id AND os.client_id=g.client_id AND os.table_id=g.table_id AND os.source_session_digest=g.source_session_digest
		JOIN login_collection_sessions ls ON ls.token_digest=os.source_session_digest AND ls.collection_id=os.table_id AND ls.user_id=os.user_id
		JOIN login_collection_users u ON u.collection_id=os.table_id AND u.id=os.user_id
		JOIN login_collection_definitions d ON d.id=os.table_id
		WHERE g.device_code_digest=? AND g.client_id=? AND g.table_id IS NOT NULL AND g.table_oidc_session_id IS NOT NULL
		AND g.subject='ut:' || os.table_id || ':' || os.user_id AND c.enabled=1 AND c.deleted=0 AND json_extract(c.metadata_json,'$.user_table_id')=g.table_id
		AND os.revoked_at_unix_ms IS NULL AND os.expires_at_unix_ms>? AND ls.revoked_at_unix_ms IS NULL AND ls.expires_at_unix_ms>?
		AND u.disabled=0 AND d.enabled=1 AND ((g.mfa_verified=0 AND os.mfa_proof_digest IS NULL AND d.force_mfa=0 AND c.force_mfa=0)
		OR (g.mfa_verified=1 AND os.mfa_proof_digest IS NOT NULL AND ` + evidenceSQL + `))`, Args: append([]any{deviceDigest, clientID, now.UnixMilli(), now.UnixMilli()}, evidenceArgs...), Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return false, err
	}
	return len(result.Rows) == 1 && len(result.Rows[0]) == 1, nil
}

func (s *Store) decisionApplied(ctx context.Context, userDigest, state, subject, attempt string, now time.Time) bool {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT state,subject,decision_attempt,expires_at_unix_ms FROM oauth_device_grants WHERE user_code_digest = ?`, Args: []any{userDigest}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 4 {
		return false
	}
	actual, ok := result.Rows[0][0].(string)
	if !ok {
		return false
	}
	if actual != state {
		return false
	}
	storedAttempt, ok := result.Rows[0][2].(string)
	if !ok || storedAttempt != attempt {
		return false
	}
	if state == "approved" {
		got, ok := result.Rows[0][1].(string)
		if !ok || got != subject {
			return false
		}
	}
	expires, ok := result.Rows[0][3].(int64)
	if !ok || expires <= now.UnixMilli() {
		return false
	}
	return true
}

// Allow applies a fixed-window, distributed quota. It hashes the caller key
// before it reaches Rhiza; callers must pass a stable composite key such as
// a direct peer address plus client ID, never an untrusted forwarding header.
func (s *Store) Allow(ctx context.Context, key string, now time.Time, window time.Duration, limit int) (bool, error) {
	if s == nil || s.db == nil || key == "" || window <= 0 || window.Milliseconds() <= 0 || limit <= 0 {
		return false, ErrInvalid
	}
	now = now.UTC().Truncate(time.Millisecond)
	windowMS := window.Milliseconds()
	windowStart := now.UnixMilli() / windowMS * windowMS
	expiresAt := windowStart + windowMS*2
	requestEntropy, err := randomCode(16)
	if err != nil {
		return false, err
	}
	response, err := storage.Execute(storage.WithAsyncWrite(ctx), s.db, rhiza.ExecuteRequest{RequestID: "device-rate/" + requestEntropy, SQL: `INSERT INTO oauth_rate_limits (key_digest,window_start_unix_ms,count,expires_at_unix_ms,last_window_at_unix_ms) VALUES (?, ?, 1, ?, ?)
		ON CONFLICT(key_digest) DO UPDATE SET window_start_unix_ms = excluded.window_start_unix_ms,
		count = CASE WHEN oauth_rate_limits.window_start_unix_ms = excluded.window_start_unix_ms THEN oauth_rate_limits.count + 1 ELSE 1 END,
		expires_at_unix_ms = excluded.expires_at_unix_ms,
		last_window_at_unix_ms = excluded.last_window_at_unix_ms
		WHERE oauth_rate_limits.window_start_unix_ms != excluded.window_start_unix_ms OR oauth_rate_limits.count < ?`, Args: []any{digest(key), windowStart, expiresAt, now.UnixMilli(), int64(limit)}})
	if err != nil {
		return false, err
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT window_start_unix_ms,count FROM oauth_rate_limits WHERE key_digest = ?`, Args: []any{digest(key)}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return false, err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 2 {
		return false, ErrInvalid
	}
	storedWindow, windowOK := result.Rows[0][0].(int64)
	count, countOK := result.Rows[0][1].(int64)
	if !windowOK || !countOK || storedWindow != windowStart || count < 1 || count > int64(limit) {
		return false, ErrInvalid
	}
	return response.RowsAffected != 0, nil
}

func (s *Store) Poll(ctx context.Context, deviceCode, clientID string, now time.Time) (PollResult, error) {
	if s == nil || s.db == nil || deviceCode == "" || clientID == "" {
		return PollResult{}, ErrInvalid
	}
	d := digest(deviceCode)
	now = now.UTC().Truncate(time.Millisecond)
	row, ok, err := s.load(ctx, d, clientID)
	if err != nil {
		return PollResult{}, err
	}
	if !ok || row.expires <= now.UnixMilli() {
		return PollResult{Status: StatusExpired}, nil
	}
	switch row.state {
	case "denied":
		return PollResult{Status: StatusDenied}, nil
	case "consumed":
		return PollResult{Status: StatusExpired}, nil
	case "pending":
		interval := row.interval
		status := StatusPending
		if now.UnixMilli() < row.nextPoll {
			interval += 5
			status = StatusSlowDown
		}
		next := now.Add(time.Duration(interval) * time.Second).UnixMilli()
		if next < row.nextPoll {
			next = row.nextPoll
		}
		id := "device-poll/" + d[:20] + "/" + fmt.Sprint(now.UnixMilli(), "/", row.nextPoll, "/", row.interval)
		response, err := storage.Execute(storage.WithAsyncWrite(ctx), s.db, rhiza.ExecuteRequest{RequestID: id, SQL: `UPDATE oauth_device_grants SET next_poll_at_unix_ms = ?, interval_seconds = ? WHERE device_code_digest = ? AND client_id = ? AND state = 'pending' AND expires_at_unix_ms > ? AND next_poll_at_unix_ms = ? AND interval_seconds = ?`, Args: []any{next, int64(interval), d, clientID, now.UnixMilli(), row.nextPoll, row.interval}})
		if err != nil {
			return PollResult{}, err
		}
		if response.RowsAffected == 0 {
			return PollResult{Status: StatusSlowDown}, nil
		}
		fresh, ok, err := s.load(ctx, d, clientID)
		if err != nil {
			return PollResult{}, err
		}
		if !ok || fresh.expires <= now.UnixMilli() || fresh.state == "consumed" {
			return PollResult{Status: StatusExpired}, nil
		}
		if fresh.state == "denied" {
			return PollResult{Status: StatusDenied}, nil
		}
		if fresh.state != "pending" {
			return PollResult{Status: StatusSlowDown}, nil
		}
		if fresh.nextPoll >= next && fresh.interval >= interval {
			return PollResult{Status: status}, nil
		}
		if now.UnixMilli() < fresh.nextPoll {
			return PollResult{Status: StatusSlowDown}, nil
		}
		return PollResult{Status: StatusPending}, nil
	case "approved":
		if row.tableID != "" {
			valid, err := s.validTableApproval(ctx, d, clientID, now)
			if err != nil {
				return PollResult{}, err
			}
			if !valid {
				return PollResult{Status: StatusExpired}, nil
			}
		}
		if row.claimUntil > now.UnixMilli() {
			return PollResult{Status: StatusSlowDown}, nil
		}
		token, err := randomCode(32)
		if err != nil {
			return PollResult{}, err
		}
		td := digest(token)
		until := now.Add(claimLease).UnixMilli()
		id := "device-claim/" + d[:20] + "/" + td[:16]
		_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: id, SQL: `UPDATE oauth_device_grants SET claim_token_digest = ?, claim_until_unix_ms = ? WHERE device_code_digest = ? AND client_id = ? AND state = 'approved' AND expires_at_unix_ms > ? AND (claim_until_unix_ms IS NULL OR claim_until_unix_ms <= ?)`, Args: []any{td, until, d, clientID, now.UnixMilli(), now.UnixMilli()}})
		if err != nil {
			return PollResult{}, err
		}
		// The predicate can lose a cross-pod race; only return a token after a
		// linearizable read proves that this exact claim owns the lease.
		fresh, ok, err := s.load(ctx, d, clientID)
		if err != nil {
			return PollResult{}, err
		}
		if !ok || fresh.claim != td {
			return PollResult{Status: StatusSlowDown}, nil
		}
		return PollResult{Status: StatusClaimed, ClaimToken: token, Subject: fresh.subject, MFAVerified: fresh.mfa, Scopes: fresh.scopes, ManagedClientGeneration: fresh.generation, UserTableID: fresh.tableID, SourceSessionDigest: fresh.sourceSession, TableOIDCSessionID: fresh.tableOIDCSession, Resource: fresh.resource}, nil
	}
	return PollResult{Status: StatusExpired}, nil
}

func (s *Store) Complete(ctx context.Context, claimToken string, success bool, now time.Time) error {
	if s == nil || s.db == nil || claimToken == "" {
		return ErrInvalid
	}
	d := digest(claimToken)
	now = now.UTC().Truncate(time.Millisecond)
	state := "approved"
	if success {
		state = "consumed"
	}
	id := "device-complete/" + d[:20] + "/" + state
	_, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: id, SQL: `UPDATE oauth_device_grants SET state = ?, claim_token_digest = NULL, claim_until_unix_ms = NULL WHERE claim_token_digest = ? AND claim_until_unix_ms > ? AND state = 'approved'`, Args: []any{state, d, now.UnixMilli()}})
	return err
}

type row struct {
	mfa                                                                                   bool
	state, subject, claim, generation, tableID, sourceSession, tableOIDCSession, resource string
	scopes                                                                                []string
	expires, nextPoll, claimUntil, interval                                               int64
}

func (s *Store) load(ctx context.Context, d, client string) (row, bool, error) {
	r, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT state,subject,managed_client_generation,table_id,source_session_digest,table_oidc_session_id,resource,scopes_json,expires_at_unix_ms,interval_seconds,next_poll_at_unix_ms,claim_token_digest,claim_until_unix_ms,mfa_verified FROM oauth_device_grants WHERE device_code_digest=? AND client_id=?`, Args: []any{d, client}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return row{}, false, err
	}
	if len(r.Rows) == 0 {
		return row{}, false, nil
	}
	if len(r.Rows) != 1 || len(r.Rows[0]) != 14 {
		return row{}, false, ErrInvalid
	}
	v := r.Rows[0]
	out := row{}
	mfa, validMFA := v[13].(int64)
	if !validMFA || (mfa != 0 && mfa != 1) {
		return out, false, ErrInvalid
	}
	out.mfa = mfa == 1
	var ok bool
	if out.state, ok = v[0].(string); !ok {
		return out, false, ErrInvalid
	}
	if v[1] != nil {
		out.subject, ok = v[1].(string)
		if !ok {
			return out, false, ErrInvalid
		}
	}
	if v[2] != nil {
		out.generation, ok = v[2].(string)
		if !ok {
			return out, false, ErrInvalid
		}
	}
	if v[3] != nil {
		out.tableID, ok = v[3].(string)
		if !ok || out.tableID == "" {
			return out, false, ErrInvalid
		}
	}
	if v[4] != nil {
		out.sourceSession, ok = v[4].(string)
		if !ok || len(out.sourceSession) != 43 {
			return out, false, ErrInvalid
		}
	}
	if v[5] != nil {
		out.tableOIDCSession, ok = v[5].(string)
		if !ok || len(out.tableOIDCSession) != 43 {
			return out, false, ErrInvalid
		}
	}
	if v[6] != nil {
		out.resource, ok = v[6].(string)
		if !ok || !validResource(out.resource) {
			return out, false, ErrInvalid
		}
	}
	raw, ok := v[7].(string)
	if !ok || json.Unmarshal([]byte(raw), &out.scopes) != nil {
		return out, false, ErrInvalid
	}
	for i, p := range [](*int64){&out.expires, &out.interval, &out.nextPoll} {
		x, ok := v[i+8].(int64)
		if !ok {
			return out, false, ErrInvalid
		}
		*p = x
	}
	if v[11] != nil {
		out.claim, ok = v[11].(string)
		if !ok {
			return out, false, ErrInvalid
		}
		out.claimUntil, ok = v[12].(int64)
		if !ok {
			return out, false, ErrInvalid
		}
	}
	return out, true, nil
}
func validResourceOrEmpty(value string) bool { return value == "" || validResource(value) }
func validResource(value string) bool {
	if value == "" || len(value) > 2048 || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\r\n\t") {
		return false
	}
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && u.Opaque == "" && u.Host != "" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && !strings.Contains(value, "#") && !strings.ContainsFunc(value, unicode.IsSpace)
}
func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
func randomCode(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func randomUserCode() (string, error) {
	// RFC 8628 Section 6.1 recommended 20-character consonant alphabet.
	const alphabet = "BCDFGHJKLMNPQRSTVWXZ"
	b := make([]byte, 8)
	for i := range b {
		for {
			var random [1]byte
			if _, err := rand.Read(random[:]); err != nil {
				return "", err
			}
			limit := 256 - 256%len(alphabet)
			if int(random[0]) < limit {
				b[i] = alphabet[int(random[0])%len(alphabet)]
				break
			}
		}
	}
	return string(b[:4]) + "-" + string(b[4:]), nil
}
func nilIfEmpty(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func nilIfNoProof(proof string, value int64) any {
	if proof == "" {
		return nil
	}
	return value
}
