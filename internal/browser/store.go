// Package browser persists the opaque, short-lived state used by the browser
// login and authorization UI. It deliberately has no account or HTML policy.
package browser

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

const (
	maxSubjectLength     = 512
	maxRequestIDLength   = 512
	maxPayloadLength     = 64 << 10
	maxIssuerLength      = 2048
	maxClientIDLength    = 256
	maxUpstreamSIDLength = 512
	DefaultIdleTimeout   = 90 * time.Minute
	touchInterval        = 10 * time.Second
	// Initialization sessions have no identity. Every authenticated session must
	// retain a live identity in the same snapshot as its authorization decision.
	activeSessionSubjectSQL = `(browser_sessions.subject='' OR EXISTS (SELECT 1 FROM identity_users u WHERE u.subject=browser_sessions.subject AND u.disabled=0 AND (u.user_expires_at_unix_ms IS NULL OR u.user_expires_at_unix_ms > ?)))`
)

var (
	ErrNotFound       = errors.New("browser state not found")
	ErrExpired        = errors.New("browser state expired")
	ErrRevoked        = errors.New("browser session revoked")
	ErrConsumed       = errors.New("browser authorization interaction consumed")
	ErrPeerIPMismatch = errors.New("browser session peer IP mismatch")
)

type peerIPKey struct{}

// ContextWithPeerIP returns a new context carrying the canonical peer IP
// resolved at the HTTP boundary by trusted-proxy middleware.
func ContextWithPeerIP(ctx context.Context, peerIP string) context.Context {
	return context.WithValue(ctx, peerIPKey{}, peerIP)
}

// PeerIPFromContext retrieves the canonical peer IP stored by middleware. An
// empty string means no middleware resolved a peer IP for this request.
func PeerIPFromContext(ctx context.Context) string {
	v, _ := ctx.Value(peerIPKey{}).(string)
	return v
}

// SchemaStatements is the table contract for the browser-state migration.
// Tokens are never persisted: token_digest is base64url(SHA-256(token)).
// request_id is the stable ID of the parsed authorization request. payload is
// application-owned serialized request state; it must not contain credentials.
func SchemaStatements() []rhiza.SQLStatement {
	return []rhiza.SQLStatement{
		{SQL: `CREATE TABLE IF NOT EXISTS browser_sessions (
			token_digest TEXT PRIMARY KEY NOT NULL,
			subject TEXT NOT NULL,
			auth_method TEXT NOT NULL DEFAULT '' CHECK (auth_method IN ('', 'pwd', 'webauthn', 'mfa', 'external')),
			created_at_unix_ms INTEGER NOT NULL,
			expires_at_unix_ms INTEGER NOT NULL,
			last_seen_at_unix_ms INTEGER NOT NULL,
			revoked_at_unix_ms INTEGER,
			peer_ip TEXT NOT NULL DEFAULT ''
		) STRICT`},
		{SQL: `CREATE INDEX IF NOT EXISTS browser_sessions_expiry ON browser_sessions(expires_at_unix_ms)`},
		{SQL: `CREATE TABLE IF NOT EXISTS browser_upstream_session_bindings (
			session_digest TEXT PRIMARY KEY NOT NULL,
			issuer TEXT NOT NULL CHECK(length(issuer) BETWEEN 1 AND 2048),
			client_id TEXT NOT NULL CHECK(length(client_id) BETWEEN 1 AND 256),
			upstream_subject TEXT NOT NULL CHECK(length(upstream_subject) BETWEEN 1 AND 512),
			upstream_sid TEXT CHECK(upstream_sid IS NULL OR length(upstream_sid) BETWEEN 1 AND 512),
			created_at_unix_ms INTEGER NOT NULL
		) STRICT`},
		{SQL: `CREATE INDEX IF NOT EXISTS browser_upstream_session_bindings_subject
			ON browser_upstream_session_bindings(issuer, client_id, upstream_subject)`},
		{SQL: `CREATE INDEX IF NOT EXISTS browser_upstream_session_bindings_sid
			ON browser_upstream_session_bindings(issuer, client_id, upstream_sid)
			WHERE upstream_sid IS NOT NULL`},
		{SQL: `CREATE TABLE IF NOT EXISTS browser_authorization_interactions (
			token_digest TEXT PRIMARY KEY NOT NULL,
			request_id TEXT NOT NULL UNIQUE,
			session_digest TEXT NOT NULL,
			payload TEXT NOT NULL,
			created_at_unix_ms INTEGER NOT NULL,
			expires_at_unix_ms INTEGER NOT NULL,
			consumed_attempt TEXT,
			consumed_at_unix_ms INTEGER
		) STRICT`},
		{SQL: `CREATE INDEX IF NOT EXISTS browser_authorization_interactions_expiry ON browser_authorization_interactions(expires_at_unix_ms)`},
		{SQL: `CREATE INDEX IF NOT EXISTS browser_authorization_interactions_session ON browser_authorization_interactions(session_digest)`},
	}
}

type Store struct {
	db          storage.Database
	idleTimeout time.Duration
	now         func() time.Time
}

// NewStore uses a 90 minute idle lifetime unless one explicit positive
// duration is supplied. The optional argument preserves the original call
// shape while allowing deployments to set a stricter policy.
func NewStore(db storage.Database, idleTimeout ...time.Duration) (*Store, error) {
	if storage.IsNilDatabase(db) {
		return nil, errors.New("browser store requires Rhiza DB")
	}
	if len(idleTimeout) > 1 || (len(idleTimeout) == 1 && idleTimeout[0] <= 0) {
		return nil, errors.New("browser store idle timeout must be positive")
	}
	idle := DefaultIdleTimeout
	if len(idleTimeout) == 1 {
		idle = idleTimeout[0]
	}
	return &Store{db: db, idleTimeout: idle, now: time.Now}, nil
}

type Session struct {
	// ID is the persisted token digest. It is stable for the session but cannot
	// be used as the HttpOnly cookie bearer token.
	ID                   string
	Subject              string
	AuthenticationMethod string
	CreatedAt            time.Time
	ExpiresAt            time.Time
	PeerIP               string
	lastSeenAt           time.Time
}

// SessionAuthorizationGuard returns a commit-time predicate for this exact
// session. It carries only the persisted digest and session metadata; the raw
// cookie bearer never crosses the package boundary.
func (s *Store) SessionAuthorizationGuard(session Session, peerIP string) (string, []any) {
	now := s.timeNow()
	return `EXISTS (SELECT 1 FROM browser_sessions WHERE token_digest=? AND subject=? AND auth_method=? AND revoked_at_unix_ms IS NULL AND expires_at_unix_ms > ? AND last_seen_at_unix_ms > ? AND (peer_ip='' OR peer_ip=?) AND ` + activeSessionSubjectSQL + `)`, []any{session.ID, session.Subject, session.AuthenticationMethod, now.UnixMilli(), now.Add(-s.idleTimeout).UnixMilli(), peerIP, now.UnixMilli()}
}

// Authenticated reports whether this is a post-login session. An empty subject
// is reserved exclusively for the short-lived authorization-init session.
func (s Session) Authenticated() bool {
	return s.Subject != "" && validAuthenticationMethod(s.AuthenticationMethod) && s.AuthenticationMethod != ""
}

// IssuedSession contains the one-time raw token. Callers must place it only in
// the HttpOnly cookie; subsequent reads return Session and never the token.
type IssuedSession struct {
	Session
	Token string
}

// UpstreamSessionBinding identifies the upstream OIDC session that established
// an external browser session. SessionID is the optional upstream `sid` claim.
// Identity fields are persisted exactly as verified by the upstream provider.
type UpstreamSessionBinding struct {
	Issuer    string
	ClientID  string
	Subject   string
	SessionID string
	MFAPassed bool
	// AuthenticationTime is signed OIDC auth_time, used only during completion, not persisted.
	AuthenticationTime int64
}

func (s *Store) CreateSession(ctx context.Context, subject, authMethod string, expiresAt time.Time, peerIP string) (IssuedSession, error) {
	if strings.TrimSpace(subject) == "" || len(subject) > maxSubjectLength {
		return IssuedSession{}, errors.New("invalid browser session subject")
	}
	if !validAuthenticationMethod(authMethod) || authMethod == "" {
		return IssuedSession{}, errors.New("invalid browser session authentication method")
	}
	return s.createSession(ctx, subject, authMethod, expiresAt, peerIP, nil)
}

// CreateUpstreamSession creates an external authenticated session and its
// verified upstream OIDC binding in one replicated transaction.
func (s *Store) CreateUpstreamSession(ctx context.Context, subject string, binding UpstreamSessionBinding, authMethod string, expiresAt time.Time, peerIP string) (IssuedSession, error) {
	if strings.TrimSpace(subject) == "" || len(subject) > maxSubjectLength {
		return IssuedSession{}, errors.New("invalid browser session subject")
	}
	if !validUpstreamSessionBinding(binding) {
		return IssuedSession{}, errors.New("invalid upstream browser session binding")
	}
	if !validAuthenticationMethod(authMethod) || authMethod == "" {
		return IssuedSession{}, errors.New("invalid browser session authentication method")
	}
	return s.createSession(ctx, subject, authMethod, expiresAt, peerIP, &binding)
}

// CompleteUpstreamLogin atomically replaces a peer-bound init session,
// persists the verified upstream binding and records the login.
func (s *Store) CompleteUpstreamLogin(ctx context.Context, subject string, binding UpstreamSessionBinding, authMethod string, expiresAt time.Time, peerIP, oldInitToken string) (IssuedSession, error) {
	if strings.TrimSpace(subject) == "" || len(subject) > maxSubjectLength || !validUpstreamSessionBinding(binding) || (authMethod != "external" && authMethod != "mfa") {
		return IssuedSession{}, errors.New("invalid upstream login")
	}
	oldDigest, err := tokenDigest(oldInitToken)
	if err != nil {
		return IssuedSession{}, ErrNotFound
	}
	return s.createSessionWithParentAndProof(ctx, subject, authMethod, expiresAt, peerIP, &binding, nil, nil, oldDigest, nil)
}

// CompleteUpstreamLoginWithInteraction atomically consumes the one-time
// authorization interaction, replaces the peer-bound init session, persists
// the verified upstream binding, and records the login in one durable batch.
func (s *Store) CompleteUpstreamLoginWithInteraction(ctx context.Context, subject string, binding UpstreamSessionBinding, authMethod string, expiresAt time.Time, peerIP, oldInitToken string, interaction PasswordInteraction) (IssuedSession, error) {
	if strings.TrimSpace(subject) == "" || len(subject) > maxSubjectLength || !validUpstreamSessionBinding(binding) || (authMethod != "external" && authMethod != "mfa") {
		return IssuedSession{}, errors.New("invalid upstream login")
	}
	if !validSessionID(interaction.Digest) || validateInteraction(interaction.RequestID, interaction.Payload) != nil {
		return IssuedSession{}, ErrNotFound
	}
	oldDigest, err := tokenDigest(oldInitToken)
	if err != nil {
		return IssuedSession{}, ErrNotFound
	}
	return s.createSessionWithParentAndProof(ctx, subject, authMethod, expiresAt, peerIP, &binding, nil, nil, oldDigest, &interaction)
}

// CreateInitSession creates short-lived pre-login state. It must be exchanged
// for a new authenticated session after credentials are verified.
func (s *Store) CreateInitSession(ctx context.Context, expiresAt time.Time, peerIP string) (IssuedSession, error) {
	return s.createSession(ctx, "", "", expiresAt, peerIP, nil)
}

const expiredSessionCleanupBatchSize = 32

// expiredSessionCleanupStatements is the bounded expiry sweep that precedes
// session inserts. Rhiza does not enforce SQLite foreign keys, so bindings are
// removed before their expired sessions. The selector caps rows mutated per
// statement; SQLite may still scan more candidates, so this is not a latency
// bound.
func expiredSessionCleanupStatements(now time.Time) []rhiza.SQLStatement {
	return []rhiza.SQLStatement{
		{SQL: `DELETE FROM browser_upstream_session_bindings WHERE session_digest IN (
			SELECT token_digest FROM browser_sessions WHERE expires_at_unix_ms <= ?
			ORDER BY expires_at_unix_ms, token_digest LIMIT ?
		)`, Args: []any{now.UnixMilli(), expiredSessionCleanupBatchSize}},
		{SQL: `DELETE FROM browser_sessions WHERE token_digest IN (
			SELECT token_digest FROM browser_sessions WHERE expires_at_unix_ms <= ?
			ORDER BY expires_at_unix_ms, token_digest LIMIT ?
		)`, Args: []any{now.UnixMilli(), expiredSessionCleanupBatchSize}},
	}
}

// initSessionInsert is the init-session row insert shared by CreateInitSession
// and CreateInitSessionWithAuthorizationInteraction so the durable shape of a
// new pre-login session cannot drift between them.
func initSessionInsert(digest string, now, expiresAt time.Time, peerIP string) rhiza.SQLStatement {
	return rhiza.SQLStatement{SQL: `INSERT INTO browser_sessions (token_digest, subject, auth_method, created_at_unix_ms, expires_at_unix_ms, last_seen_at_unix_ms, peer_ip) VALUES (?, ?, ?, ?, ?, ?, ?)`, Args: []any{digest, "", "", now.UnixMilli(), expiresAt.UnixMilli(), now.UnixMilli(), peerIP}}
}

// CreateInitSessionWithAuthorizationInteraction creates a new pre-login session
// and its first authorization interaction in one guarded durable batch of five
// statements: the two session expiry sweeps, the session insert, the interaction
// expiry sweep, and the guarded interaction insert. The interaction insert still
// requires the session to be live, idle-fresh, and subject-active in the same
// transaction, so neither row can commit without the other and a failed pair
// leaves no orphaned session behind. Expiry, request ID, payload, and
// token-derivation contracts are identical to the separate CreateInitSession
// then CreateAuthorizationInteraction sequence.
//
// Two different rejections can fail the batch, and they are not the same event.
// A guarded-insert precondition failure is a failed proof of insertion and maps
// to ErrNotFound, exactly as in CreateAuthorizationInteraction. An ordinary
// statement execution failure, such as the request_id UNIQUE constraint on an
// already-known authorization request, is not a precondition failure and
// surfaces unchanged so callers cannot mistake it for absence.
func (s *Store) CreateInitSessionWithAuthorizationInteraction(ctx context.Context, peerIP, requestID string, payload []byte, expiresAt time.Time) (IssuedSession, IssuedAuthorizationInteraction, error) {
	if err := validateInteraction(requestID, payload); err != nil {
		return IssuedSession{}, IssuedAuthorizationInteraction{}, err
	}
	now := s.timeNow()
	expiresAt = expiresAt.UTC()
	if !expiresAt.After(now) {
		return IssuedSession{}, IssuedAuthorizationInteraction{}, errors.New("browser session expiry must be in the future")
	}
	sessionToken, sessionDigest, err := newToken()
	if err != nil {
		return IssuedSession{}, IssuedAuthorizationInteraction{}, err
	}
	interactionToken, interactionDigest, err := newToken()
	if err != nil {
		return IssuedSession{}, IssuedAuthorizationInteraction{}, err
	}
	sessionInsert := initSessionInsert(sessionDigest, now, expiresAt, peerIP)
	one := int64(1)
	sessionInsert.ExpectedRowsAffected = &one
	statements := append(expiredSessionCleanupStatements(now),
		sessionInsert,
		expiredInteractionCleanup(now),
		s.authorizationInteractionInsert(interactionDigest, requestID, sessionDigest, payload, now, expiresAt),
	)
	response, err := storage.Execute(storage.WithAsyncWrite(ctx), s.db, rhiza.ExecuteRequest{
		RequestID:  mutationID("init-authorization-pair-create", sessionDigest, interactionDigest),
		Statements: statements,
	})
	if err != nil {
		// A rejected precondition rolls back every statement in the batch,
		// including the session insert, so one classification covers both rows.
		// Recovery can return a populated receipt without confirming the exact
		// request or ACK durability. Such errors must not become absence.
		if errors.Is(err, rhiza.ErrCommitUnknown) || errors.Is(err, rhiza.ErrRequestConflict) {
			return IssuedSession{}, IssuedAuthorizationInteraction{}, err
		}
		// Only a rejected guarded precondition means the pair was not proven
		// inserted. Every other execution failure, such as a statement
		// constraint violation, stays an error rather than becoming absence.
		// Do not infer insertion from the batch's aggregate RowsAffected.
		if response.Status == rhiza.MutationRejected && response.ErrorCode == rhiza.MutationErrorCodePreconditionFailed {
			return IssuedSession{}, IssuedAuthorizationInteraction{}, ErrNotFound
		}
		return IssuedSession{}, IssuedAuthorizationInteraction{}, err
	}
	// Init sessions have no subject and therefore no account-expiry cap;
	// ExpectedRowsAffected on both inserts already proved the row committed.
	nowTrunc := time.UnixMilli(now.UnixMilli()).UTC()
	expTrunc := time.UnixMilli(expiresAt.UnixMilli()).UTC()
	session := Session{ID: sessionDigest, CreatedAt: nowTrunc, ExpiresAt: expTrunc, PeerIP: peerIP, lastSeenAt: nowTrunc}
	return IssuedSession{Session: session, Token: sessionToken},
		IssuedAuthorizationInteraction{AuthorizationInteraction: AuthorizationInteraction{RequestID: requestID, Payload: append([]byte(nil), payload...), ExpiresAt: expiresAt}, Token: interactionToken}, nil
}

func (s *Store) createSession(ctx context.Context, subject, authMethod string, expiresAt time.Time, peerIP string, binding *UpstreamSessionBinding) (IssuedSession, error) {
	return s.createSessionWithParent(ctx, subject, authMethod, expiresAt, peerIP, binding, nil)
}

type passwordAuthenticationProof struct {
	passwordGeneration       int64
	authenticationGeneration int64
}

func (s *Store) createSessionWithParent(ctx context.Context, subject, authMethod string, expiresAt time.Time, peerIP string, binding *UpstreamSessionBinding, parent *Session) (IssuedSession, error) {
	return s.createSessionWithParentAndProof(ctx, subject, authMethod, expiresAt, peerIP, binding, parent, nil, "", nil)
}

func (s *Store) createSessionWithParentAndProof(ctx context.Context, subject, authMethod string, expiresAt time.Time, peerIP string, binding *UpstreamSessionBinding, parent *Session, proof *passwordAuthenticationProof, oldDigest string, interaction *PasswordInteraction) (IssuedSession, error) {
	now := s.timeNow()
	expiresAt = expiresAt.UTC()
	if !expiresAt.After(now) {
		return IssuedSession{}, errors.New("browser session expiry must be in the future")
	}
	token, digest, err := newToken()
	if err != nil {
		return IssuedSession{}, err
	}
	var insert rhiza.SQLStatement
	if subject != "" {
		insert = rhiza.SQLStatement{SQL: `INSERT INTO browser_sessions (token_digest, subject, auth_method, created_at_unix_ms, expires_at_unix_ms, last_seen_at_unix_ms, peer_ip)
			SELECT ?,subject,?,?,MIN(?,COALESCE(user_expires_at_unix_ms,?)),?,? FROM identity_users
			WHERE subject=? AND disabled=0 AND (user_expires_at_unix_ms IS NULL OR user_expires_at_unix_ms > ?)`,
			Args: []any{digest, authMethod, now.UnixMilli(), expiresAt.UnixMilli(), expiresAt.UnixMilli(), now.UnixMilli(), peerIP, subject, now.UnixMilli()}}
	} else {
		insert = initSessionInsert(digest, now, expiresAt, peerIP)
	}
	if proof != nil {
		if subject == "" || proof.passwordGeneration < 1 || proof.authenticationGeneration < 1 {
			return IssuedSession{}, errors.New("password MFA session requires authentication generations")
		}
		insert.SQL += ` AND password_generation=? AND EXISTS (SELECT 1 FROM identity_authentication_modes WHERE subject=? AND mode='password' AND generation=?)`
		insert.Args = append(insert.Args, proof.passwordGeneration, subject, proof.authenticationGeneration)
	}
	if parent != nil {
		guard, args := s.SessionAuthorizationGuard(*parent, peerIP)
		insert.SQL += " AND (" + guard + ")"
		insert.Args = append(insert.Args, args...)
		one := int64(1)
		insert.ExpectedRowsAffected = &one
	} else if proof != nil || oldDigest != "" {
		one := int64(1)
		insert.ExpectedRowsAffected = &one
	}
	statements := expiredSessionCleanupStatements(now)
	if interaction != nil {
		attempt, err := randomID(16)
		if err != nil {
			return IssuedSession{}, err
		}
		one := int64(1)
		statements = append(statements, rhiza.SQLStatement{SQL: `UPDATE browser_authorization_interactions
   SET consumed_attempt=?, consumed_at_unix_ms=?
   WHERE token_digest=? AND session_digest=? AND consumed_attempt IS NULL AND expires_at_unix_ms>?
   AND request_id=? AND payload=?
   AND EXISTS (SELECT 1 FROM browser_sessions WHERE token_digest=? AND last_seen_at_unix_ms>?)`,
			Args: []any{attempt, now.UnixMilli(), interaction.Digest, oldDigest, now.UnixMilli(), interaction.RequestID, base64.RawURLEncoding.EncodeToString(interaction.Payload), oldDigest, now.Add(-s.idleTimeout).UnixMilli()}, ExpectedRowsAffected: &one})
	}
	statements = append(statements, insert)
	if binding != nil {
		statements = append(statements, rhiza.SQLStatement{SQL: `INSERT INTO browser_upstream_session_bindings (session_digest, issuer, client_id, upstream_subject, upstream_sid, created_at_unix_ms)
			SELECT ?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM browser_sessions WHERE token_digest=? AND subject=? AND auth_method=? AND created_at_unix_ms=?)`,
			Args: []any{digest, binding.Issuer, binding.ClientID, binding.Subject, nullableUpstreamSessionID(binding.SessionID), now.UnixMilli(), digest, subject, authMethod, now.UnixMilli()}})
	}
	if oldDigest != "" {
		one := int64(1)
		statements[len(statements)-1].ExpectedRowsAffected = &one
		statements = appendLoginCompletion(statements, subject, digest, oldDigest, peerIP, now)
	}
	if parent != nil {
		if binding == nil {
			// Copy provenance in the same transaction as replacement and retirement.
			// An upstream logout either revokes the parent first or sees the new binding.
			statements = append(statements, rhiza.SQLStatement{SQL: `INSERT INTO browser_upstream_session_bindings(session_digest,issuer,client_id,upstream_subject,upstream_sid,created_at_unix_ms)
    SELECT ?,issuer,client_id,upstream_subject,upstream_sid,? FROM browser_upstream_session_bindings WHERE session_digest=?`, Args: []any{digest, now.UnixMilli(), parent.ID}})
		}
		one := int64(1)
		statements = append(statements, rhiza.SQLStatement{SQL: `UPDATE browser_sessions SET revoked_at_unix_ms=? WHERE token_digest=? AND revoked_at_unix_ms IS NULL`, Args: []any{now.UnixMilli(), parent.ID}, ExpectedRowsAffected: &one})
	}
	execCtx := ctx
	if subject == "" {
		// Unauthenticated init sessions are short-lived, retryable pre-login state.
		execCtx = storage.WithAsyncWrite(ctx)
	}
	response, err := storage.Execute(execCtx, s.db, rhiza.ExecuteRequest{
		RequestID:  mutationID("session-create", digest),
		Statements: statements,
	})
	if err != nil {
		if errors.Is(err, rhiza.ErrCommitUnknown) || errors.Is(err, rhiza.ErrRequestConflict) {
			return IssuedSession{}, err
		}
		if interaction != nil && response.Status == rhiza.MutationRejected && response.ErrorCode == rhiza.MutationErrorCodePreconditionFailed {
			return IssuedSession{}, ErrNotFound
		}
		return IssuedSession{}, err
	}
	// Read the stored cap and require that the guarded insert actually happened.
	session, _, err := s.loadSession(ctx, digest, now)
	if err != nil {
		return IssuedSession{}, err
	}
	return IssuedSession{Session: session, Token: token}, nil
}

// LoginRecordSQL is the shared durable login-bookkeeping statement. The identity
// package's RecordLoginForSession reuses it verbatim so the bookkeeping cannot
// drift from the combined password-session transaction.
const LoginRecordSQL = `UPDATE identity_users SET last_failed_login_at_unix_ms=NULL,failed_login_attempts=NULL,last_login_at_unix_ms = MAX(COALESCE(last_login_at_unix_ms, 0), login.created_at_unix_ms)
	FROM browser_sessions AS login
	WHERE identity_users.subject = ? AND identity_users.disabled = 0
	AND login.token_digest = ? AND login.subject = identity_users.subject
	AND login.auth_method IN ('pwd', 'mfa', 'webauthn', 'external')
	AND login.revoked_at_unix_ms IS NULL AND login.expires_at_unix_ms > ?
	AND (identity_users.user_expires_at_unix_ms IS NULL OR identity_users.user_expires_at_unix_ms > ?)`

// CreatePasswordSession creates the authenticated password session, records the
// durable login bookkeeping, and retires the old init session in one guarded
// Rhiza transaction. The old-token guard requires a canonical, current,
// unrevoked, unexpired init session bound to this peer; any guard failure rolls
// the whole transaction back so no usable replacement or bookkeeping survives.
func (s *Store) CreatePasswordSession(ctx context.Context, subject, authMethod string, passwordGeneration, authenticationGeneration int64, expiresAt time.Time, peerIP, oldInitToken string) (IssuedSession, error) {
	if authMethod != "pwd" {
		return IssuedSession{}, errors.New("password session requires pwd authentication method")
	}
	return s.createPasswordAuthenticationSession(ctx, subject, authMethod, passwordGeneration, authenticationGeneration, expiresAt, peerIP, oldInitToken, nil)
}

// CreatePasswordMFASession creates a session for password-plus-OTP proof. The
// session keeps the stronger mfa method while the insert remains fenced by the
// password and authentication-mode generations proved at the first factor.
func (s *Store) CreatePasswordMFASession(ctx context.Context, subject string, passwordGeneration, authenticationGeneration int64, expiresAt time.Time, peerIP, oldInitToken string) (IssuedSession, error) {
	return s.createPasswordAuthenticationSession(ctx, subject, "mfa", passwordGeneration, authenticationGeneration, expiresAt, peerIP, oldInitToken, nil)
}

// PasswordInteraction binds the one-time login to the exact request validated
// by the handler. A digest alone cannot prove the stored payload is unchanged.
type PasswordInteraction struct {
	Digest        string
	RequestID     string
	Payload       []byte
	SuccessMeanMs int64
}

// CompletePasswordLogin consumes the interaction and replaces its initialization
// session in the same durable transaction. No authenticated cookie may be issued
// before the transaction and the session readback both succeed.
func (s *Store) CompletePasswordLogin(ctx context.Context, subject string, passwordGeneration, authenticationGeneration int64, expiresAt time.Time, peerIP, oldInitToken string, interaction PasswordInteraction) (IssuedSession, error) {
	if !validSessionID(interaction.Digest) || validateInteraction(interaction.RequestID, interaction.Payload) != nil {
		return IssuedSession{}, ErrNotFound
	}
	return s.createPasswordAuthenticationSession(ctx, subject, "pwd", passwordGeneration, authenticationGeneration, expiresAt, peerIP, oldInitToken, &interaction)
}

func (s *Store) createPasswordAuthenticationSession(ctx context.Context, subject, authMethod string, passwordGeneration, authenticationGeneration int64, expiresAt time.Time, peerIP, oldInitToken string, interaction *PasswordInteraction) (IssuedSession, error) {
	if strings.TrimSpace(subject) == "" || len(subject) > maxSubjectLength {
		return IssuedSession{}, errors.New("invalid browser session subject")
	}
	if authMethod != "pwd" && authMethod != "mfa" {
		return IssuedSession{}, errors.New("password session requires pwd or mfa authentication method")
	}
	if passwordGeneration < 1 || authenticationGeneration < 1 {
		return IssuedSession{}, errors.New("password session requires authentication generations")
	}
	oldDigest, err := tokenDigest(oldInitToken)
	if err != nil {
		return IssuedSession{}, ErrNotFound
	}
	now := s.timeNow()
	expiresAt = expiresAt.UTC()
	if !expiresAt.After(now) {
		return IssuedSession{}, errors.New("browser session expiry must be in the future")
	}
	token, digest, err := newToken()
	if err != nil {
		return IssuedSession{}, err
	}
	insert := rhiza.SQLStatement{SQL: `INSERT INTO browser_sessions (token_digest, subject, auth_method, created_at_unix_ms, expires_at_unix_ms, last_seen_at_unix_ms, peer_ip)
		SELECT ?,subject,?,?,MIN(?,COALESCE(user_expires_at_unix_ms,?)),?,? FROM identity_users
		WHERE subject=? AND disabled=0 AND (user_expires_at_unix_ms IS NULL OR user_expires_at_unix_ms > ?)
		AND password_generation=?
		AND EXISTS (SELECT 1 FROM identity_authentication_modes WHERE subject=? AND mode='password' AND generation=?)`,
		Args: []any{digest, authMethod, now.UnixMilli(), expiresAt.UnixMilli(), expiresAt.UnixMilli(), now.UnixMilli(), peerIP, subject, now.UnixMilli(), passwordGeneration, subject, authenticationGeneration}}
	one := int64(1)
	insert.ExpectedRowsAffected = &one
	statements := expiredSessionCleanupStatements(now)
	if interaction != nil {
		attempt, err := randomID(16)
		if err != nil {
			return IssuedSession{}, err
		}
		// The revoke below additionally checks peer, expiry and init-only state.
		statements = append(statements, rhiza.SQLStatement{SQL: `UPDATE browser_authorization_interactions
   SET consumed_attempt=?, consumed_at_unix_ms=?
   WHERE token_digest=? AND session_digest=? AND consumed_attempt IS NULL AND expires_at_unix_ms>?
   AND request_id=? AND payload=?
   AND EXISTS (SELECT 1 FROM browser_sessions WHERE token_digest=? AND last_seen_at_unix_ms>?)`,
			Args: []any{attempt, now.UnixMilli(), interaction.Digest, oldDigest, now.UnixMilli(), interaction.RequestID, base64.RawURLEncoding.EncodeToString(interaction.Payload), oldDigest, now.Add(-s.idleTimeout).UnixMilli()}, ExpectedRowsAffected: &one})
	}
	statements = appendLoginCompletion(append(statements, insert), subject, digest, oldDigest, peerIP, now)
	if interaction != nil && interaction.SuccessMeanMs > 0 {
		mean := interaction.SuccessMeanMs
		if mean > 30000 {
			mean = 30000
		}
		statements = append(statements, rhiza.SQLStatement{
			SQL: `INSERT INTO login_timing (id,success_mean_unix_ms) VALUES (1, ?)
				ON CONFLICT(id) DO UPDATE SET success_mean_unix_ms = (login_timing.success_mean_unix_ms + excluded.success_mean_unix_ms) / 2`,
			Args: []any{mean},
		})
	}
	response, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID:  mutationID("password-session-create", digest),
		Statements: statements,
	})
	if err != nil {
		if errors.Is(err, rhiza.ErrCommitUnknown) || errors.Is(err, rhiza.ErrRequestConflict) {
			return IssuedSession{}, err
		}
		if interaction != nil && response.Status == rhiza.MutationRejected && response.ErrorCode == rhiza.MutationErrorCodePreconditionFailed {
			return IssuedSession{}, ErrNotFound
		}
		return IssuedSession{}, err
	}
	session, _, err := s.loadSession(ctx, digest, now)
	if err != nil {
		return IssuedSession{}, err
	}
	return IssuedSession{Session: session, Token: token}, nil
}

func appendLoginCompletion(statements []rhiza.SQLStatement, subject, digest, oldDigest, peerIP string, now time.Time) []rhiza.SQLStatement {
	one := int64(1)
	return append(statements,
		rhiza.SQLStatement{SQL: `UPDATE browser_sessions SET revoked_at_unix_ms = COALESCE(revoked_at_unix_ms, ?) WHERE token_digest = ? AND revoked_at_unix_ms IS NULL AND expires_at_unix_ms > ? AND subject = '' AND auth_method = '' AND peer_ip = ?`, Args: []any{now.UnixMilli(), oldDigest, now.UnixMilli(), peerIP}, ExpectedRowsAffected: &one},
		rhiza.SQLStatement{SQL: LoginRecordSQL, Args: []any{subject, digest, now.UnixMilli(), now.UnixMilli()}, ExpectedRowsAffected: &one},
	)
}

// LoadSession uses a linearizable read because a revoked or expired session is
// a security decision.
func (s *Store) LoadSession(ctx context.Context, token string) (Session, error) {
	return s.loadSessionAndTouch(ctx, token, nil)
}

func (s *Store) loadSessionAndTouch(ctx context.Context, token string, peerIP *string) (Session, error) {
	digest, err := tokenDigest(token)
	if err != nil {
		return Session{}, ErrNotFound
	}
	now := s.timeNow()
	session, lastSeen, err := s.loadSession(ctx, digest, now)
	if err != nil {
		return Session{}, err
	}
	if peerIP != nil {
		if err := CheckPeerIP(session, *peerIP); err != nil {
			return session, err
		}
	}
	touchEvery := s.sessionTouchInterval()
	if now.Sub(lastSeen) < touchEvery {
		return session, nil
	}
	idleCutoff := now.Add(-s.idleTimeout).UnixMilli()
	touchCutoff := now.Add(-touchEvery).UnixMilli()
	touchSQL := `UPDATE browser_sessions SET last_seen_at_unix_ms = ?
		WHERE token_digest = ? AND revoked_at_unix_ms IS NULL AND expires_at_unix_ms > ?
		AND last_seen_at_unix_ms > ? AND last_seen_at_unix_ms <= ? AND ` + activeSessionSubjectSQL + ` AND peer_ip=?`
	// Guard against changes since the read. Use the stored value so this
	// statement stays identical across callers and legacy peer addresses.
	touchArgs := []any{now.UnixMilli(), digest, now.UnixMilli(), idleCutoff, touchCutoff, now.UnixMilli(), session.PeerIP}
	response, err := storage.Execute(storage.WithAsyncWrite(ctx), s.db, rhiza.ExecuteRequest{
		RequestID: mutationID("session-touch-v2", digest, fmt.Sprint(now.UnixMilli())),
		SQL:       touchSQL,
		Args:      touchArgs,
	})
	if err != nil {
		return Session{}, err
	}
	if response.MutationReceipt.RowsAffected != 0 {
		session.lastSeenAt = now
		return session, nil
	}
	// A concurrent touch can make the guarded update a no-op. Re-read rather
	// than treating an ambiguous write as authorization.
	session, _, err = s.loadSession(ctx, digest, now)
	if err == nil && peerIP != nil {
		err = CheckPeerIP(session, *peerIP)
	}
	return session, err
}

// LoadSessionReadOnly applies the same linearizable validity checks without
// extending idle lifetime. It is for endpoints that must inspect a cookie
// before deciding whether a state-changing interaction is necessary.
func (s *Store) LoadSessionReadOnly(ctx context.Context, token string) (Session, error) {
	digest, err := tokenDigest(token)
	if err != nil {
		return Session{}, ErrNotFound
	}
	session, _, err := s.loadSession(ctx, digest, s.timeNow())
	return session, err
}

// LoadSessionForPeer loads a session and atomically verifies the peer IP
// in a single call. It is the mandatory entry point for HTTP handlers that
// resolve a browser session from a cookie. Callers must not call LoadSession
// followed by a separate CheckPeerIP, as reordering or early-return bugs
// can silently weaken the binding.
func (s *Store) LoadSessionForPeer(ctx context.Context, token string, peerIP string) (Session, error) {
	return s.loadSessionAndTouch(ctx, token, &peerIP)
}

// RefreshSessionForPeerIfTouchDue avoids a stable second read while retaining
// the normal peer-aware load/touch path when the snapshot's idle touch interval
// has elapsed. Callers that skip the read must still use a final guarded
// mutation for current session authority.
func (s *Store) RefreshSessionForPeerIfTouchDue(ctx context.Context, token, peerIP string, snapshot Session) (Session, error) {
	if err := CheckPeerIP(snapshot, peerIP); err != nil {
		return snapshot, err
	}
	now := s.timeNow()
	if !snapshot.lastSeenAt.IsZero() && now.Sub(snapshot.lastSeenAt) < s.sessionTouchInterval() {
		return snapshot, nil
	}
	return s.LoadSessionForPeer(ctx, token, peerIP)
}

// LoadSessionReadOnlyForPeer applies the same atomic load+check without
// extending idle lifetime. Use for read-only cookie inspection (e.g.
// logout) where no state mutation follows.
func (s *Store) LoadSessionReadOnlyForPeer(ctx context.Context, token string, peerIP string) (Session, error) {
	session, err := s.LoadSessionReadOnly(ctx, token)
	if err != nil {
		return session, err
	}
	return session, CheckPeerIP(session, peerIP)
}

const sessionFields = `SELECT browser_sessions.subject, browser_sessions.auth_method, browser_sessions.created_at_unix_ms,
			MIN(browser_sessions.expires_at_unix_ms,COALESCE((SELECT u.user_expires_at_unix_ms FROM identity_users u WHERE u.subject=browser_sessions.subject),browser_sessions.expires_at_unix_ms)),
			last_seen_at_unix_ms, revoked_at_unix_ms, peer_ip`

func (s *Store) loadSession(ctx context.Context, digest string, now time.Time) (Session, time.Time, error) {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  sessionFields + ` FROM browser_sessions WHERE token_digest = ? AND ` + activeSessionSubjectSQL,
		Args: []any{digest, now.UnixMilli()}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return Session{}, time.Time{}, err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 7 {
		return Session{}, time.Time{}, ErrNotFound
	}
	return s.decodeSession(digest, now, result.Rows[0])
}

func (s *Store) decodeSession(digest string, now time.Time, row []any) (Session, time.Time, error) {
	subject, subjectOK := row[0].(string)
	authMethod, authMethodOK := row[1].(string)
	createdAt, createdOK := row[2].(int64)
	expiresAt, expiresOK := row[3].(int64)
	lastSeen, lastSeenOK := row[4].(int64)
	if !subjectOK || !authMethodOK || !validSessionAuthentication(subject, authMethod) || !createdOK || !expiresOK || !lastSeenOK {
		return Session{}, time.Time{}, errors.New("invalid browser session row")
	}
	if expiresAt <= now.UnixMilli() || lastSeen <= now.Add(-s.idleTimeout).UnixMilli() {
		return Session{}, time.Time{}, ErrExpired
	}
	if row[5] != nil {
		if _, ok := row[5].(int64); !ok {
			return Session{}, time.Time{}, errors.New("invalid browser session revocation time")
		}
		return Session{}, time.Time{}, ErrRevoked
	}
	peerIP, _ := row[6].(string)
	lastSeenTime := time.UnixMilli(lastSeen).UTC()
	session := Session{ID: digest, Subject: subject, AuthenticationMethod: authMethod, CreatedAt: time.UnixMilli(createdAt).UTC(), ExpiresAt: time.UnixMilli(expiresAt).UTC(), PeerIP: peerIP, lastSeenAt: lastSeenTime}
	return session, lastSeenTime, nil
}

func (s *Store) RevokeSession(ctx context.Context, token string) error {
	digest, err := tokenDigest(token)
	if err != nil {
		return ErrNotFound
	}
	return s.RevokeSessionID(ctx, digest)
}

// PromoteSessionToMFA upgrades an active browser session for subject to auth_method='mfa'.
func (s *Store) PromoteSessionToMFA(ctx context.Context, sessionID, subject string) error {
	if !validSessionID(sessionID) || subject == "" {
		return ErrNotFound
	}
	now := s.timeNow().UnixMilli()
	one := int64(1)
	response, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: mutationID("session-promote-mfa", sessionID, fmt.Sprint(now)),
		Statements: []rhiza.SQLStatement{{
			SQL: `UPDATE browser_sessions SET auth_method = 'mfa', last_seen_at_unix_ms = ?
				WHERE token_digest = ? AND subject = ? AND revoked_at_unix_ms IS NULL AND expires_at_unix_ms > ? AND ` + activeSessionSubjectSQL,
			Args:                 []any{now, sessionID, subject, now, now},
			ExpectedRowsAffected: &one,
		}},
	})
	if err != nil {
		return err
	}
	if response.RowsAffected != 1 {
		return ErrNotFound
	}
	return nil
}

// RevokeMFASessionsForSubject revokes active MFA-authenticated browser sessions for subject
// (e.g. after TOTP is disabled so previously verified sessions cannot satisfy adminForceMFA).
func (s *Store) RevokeMFASessionsForSubject(ctx context.Context, subject string) error {
	if subject == "" {
		return ErrNotFound
	}
	now := s.timeNow().UnixMilli()
	_, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: mutationID("session-revoke-mfa-subject", subject, fmt.Sprint(now)),
		SQL:       `UPDATE browser_sessions SET revoked_at_unix_ms = ? WHERE subject = ? AND auth_method = 'mfa' AND revoked_at_unix_ms IS NULL`,
		Args:      []any{now, subject},
	})
	return err
}

// RevokeSessionID revokes the session identified by Session.ID. ID is the
// persisted SHA-256 digest, never the browser cookie bearer token.
func (s *Store) RevokeSessionID(ctx context.Context, id string) error {
	if !validSessionID(id) {
		return ErrNotFound
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:         `SELECT 1 FROM browser_sessions WHERE token_digest = ?`,
		Args:        []any{id},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
		return ErrNotFound
	}
	now := s.timeNow().UnixMilli()
	response, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: mutationID("session-revoke", id, fmt.Sprint(now)),
		SQL:       `UPDATE browser_sessions SET revoked_at_unix_ms = COALESCE(revoked_at_unix_ms, ?) WHERE token_digest = ?`,
		Args:      []any{now, id},
	})
	if err != nil {
		return err
	}
	if response.MutationReceipt.RowsAffected != 1 {
		return ErrNotFound
	}
	return nil
}

// AuthorizationInteraction is the state consumed exactly once after a user
// makes the login/consent decision.
type AuthorizationInteraction struct {
	RequestID string
	Payload   []byte
	Subject   string
	ExpiresAt time.Time
}

// IssuedAuthorizationInteraction contains the raw one-time browser token.
type IssuedAuthorizationInteraction struct {
	AuthorizationInteraction
	Token string
}

// expiredInteractionCleanup is the expiry sweep that precedes every
// authorization-interaction insert. Its selector caps physical deletions per
// request; SQLite may still scan more candidates, so this is not a latency
// bound.
const expiredInteractionCleanupBatchSize = 32

func expiredInteractionCleanup(now time.Time) rhiza.SQLStatement {
	return rhiza.SQLStatement{SQL: `DELETE FROM browser_authorization_interactions WHERE rowid IN (
		SELECT rowid FROM browser_authorization_interactions
		WHERE expires_at_unix_ms <= ?
		ORDER BY expires_at_unix_ms, token_digest
		LIMIT ?
	)`, Args: []any{now.UnixMilli(), expiredInteractionCleanupBatchSize}}
}

// authorizationInteractionInsert is the guarded interaction insert shared by
// CreateAuthorizationInteraction and the combined init-session pair path. The
// precondition requires the bound session to still be live, idle-fresh, and
// subject-active at this mutation's position in the order.
func (s *Store) authorizationInteractionInsert(digest, requestID, sessionDigest string, payload []byte, now, expiresAt time.Time) rhiza.SQLStatement {
	one := int64(1)
	return rhiza.SQLStatement{SQL: `INSERT INTO browser_authorization_interactions (token_digest, request_id, session_digest, payload, created_at_unix_ms, expires_at_unix_ms)
				SELECT ?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM browser_sessions WHERE token_digest=?
				AND revoked_at_unix_ms IS NULL AND expires_at_unix_ms > ? AND last_seen_at_unix_ms > ? AND ` + activeSessionSubjectSQL + `)`,
		Args: []any{digest, requestID, sessionDigest, base64.RawURLEncoding.EncodeToString(payload), now.UnixMilli(), expiresAt.UnixMilli(), sessionDigest, now.UnixMilli(), now.Add(-s.idleTimeout).UnixMilli(), now.UnixMilli()}, ExpectedRowsAffected: &one}
}

func (s *Store) initAuthorizationInteractionInsert(digest, requestID, sessionDigest string, payload []byte, peerIP string, now, expiresAt time.Time) rhiza.SQLStatement {
	one := int64(1)
	return rhiza.SQLStatement{SQL: `INSERT INTO browser_authorization_interactions (token_digest, request_id, session_digest, payload, created_at_unix_ms, expires_at_unix_ms)
				SELECT ?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM browser_sessions WHERE token_digest=?
				AND subject='' AND auth_method='' AND revoked_at_unix_ms IS NULL AND expires_at_unix_ms > ? AND last_seen_at_unix_ms > ?
				AND (peer_ip='' OR (?<>'' AND peer_ip=?)) AND ` + activeSessionSubjectSQL + `)`,
		Args: []any{digest, requestID, sessionDigest, base64.RawURLEncoding.EncodeToString(payload), now.UnixMilli(), expiresAt.UnixMilli(), sessionDigest, now.UnixMilli(), now.Add(-s.idleTimeout).UnixMilli(), peerIP, peerIP, now.UnixMilli()}, ExpectedRowsAffected: &one}
}

func (s *Store) CreateAuthorizationInteraction(ctx context.Context, sessionToken, requestID string, payload []byte, expiresAt time.Time) (IssuedAuthorizationInteraction, error) {
	if err := validateInteraction(requestID, payload); err != nil {
		return IssuedAuthorizationInteraction{}, err
	}
	sessionDigest, err := tokenDigest(sessionToken)
	if err != nil {
		return IssuedAuthorizationInteraction{}, ErrNotFound
	}
	if _, err := s.LoadSession(ctx, sessionToken); err != nil {
		return IssuedAuthorizationInteraction{}, err
	}
	return s.createAuthorizationInteraction(ctx, sessionDigest, requestID, payload, expiresAt, nil)
}

// CreateAuthorizationInteractionForInitSession inserts an interaction only
// while the current session row is still the peer-authorized init session that
// the caller loaded. Unlike the general-purpose creator, it deliberately skips
// a separate preflight read and makes the final mutation authoritative.
func (s *Store) CreateAuthorizationInteractionForInitSession(ctx context.Context, sessionToken, peerIP, requestID string, payload []byte, expiresAt time.Time) (IssuedAuthorizationInteraction, error) {
	if err := validateInteraction(requestID, payload); err != nil {
		return IssuedAuthorizationInteraction{}, err
	}
	sessionDigest, err := tokenDigest(sessionToken)
	if err != nil {
		return IssuedAuthorizationInteraction{}, ErrNotFound
	}
	peer := peerIP
	return s.createAuthorizationInteraction(ctx, sessionDigest, requestID, payload, expiresAt, &peer)
}

func (s *Store) createAuthorizationInteraction(ctx context.Context, sessionDigest, requestID string, payload []byte, expiresAt time.Time, initPeer *string) (IssuedAuthorizationInteraction, error) {
	now := s.timeNow()
	expiresAt = expiresAt.UTC()
	if !expiresAt.After(now) {
		return IssuedAuthorizationInteraction{}, errors.New("browser authorization interaction expiry must be in the future")
	}
	token, digest, err := newToken()
	if err != nil {
		return IssuedAuthorizationInteraction{}, err
	}
	// Success proves guarded insertion at this mutation's position in the order,
	// not existence or authority at a later snapshot. Loads/consumes revalidate.
	insert := s.authorizationInteractionInsert(digest, requestID, sessionDigest, payload, now, expiresAt)
	if initPeer != nil {
		insert = s.initAuthorizationInteractionInsert(digest, requestID, sessionDigest, payload, *initPeer, now, expiresAt)
	}
	statements := []rhiza.SQLStatement{
		expiredInteractionCleanup(now),
		insert,
	}
	if initPeer != nil {
		statements = append(statements, rhiza.SQLStatement{
			SQL: `UPDATE browser_sessions
				SET expires_at_unix_ms = MAX(expires_at_unix_ms, ?),
					last_seen_at_unix_ms = MAX(last_seen_at_unix_ms, ?)
				WHERE token_digest = ?
					AND subject = '' AND auth_method = ''
					AND revoked_at_unix_ms IS NULL`,
			Args: []any{expiresAt.UnixMilli(), now.UnixMilli(), sessionDigest},
		})
	}
	response, err := storage.Execute(storage.WithAsyncWrite(ctx), s.db, rhiza.ExecuteRequest{
		RequestID:  mutationID("authorization-create", digest),
		Statements: statements,
	})
	if err != nil {
		// Recovery can return a populated receipt without confirming the exact
		// request or ACK durability. Such errors must not become absence.
		if errors.Is(err, rhiza.ErrCommitUnknown) || errors.Is(err, rhiza.ErrRequestConflict) {
			return IssuedAuthorizationInteraction{}, err
		}
		// Only the INSERT has a precondition. Its rejection also rolls cleanup
		// back; do not infer insertion from the batch's aggregate RowsAffected.
		if response.Status == rhiza.MutationRejected && response.ErrorCode == rhiza.MutationErrorCodePreconditionFailed {
			return IssuedAuthorizationInteraction{}, ErrNotFound
		}
		return IssuedAuthorizationInteraction{}, err
	}
	return IssuedAuthorizationInteraction{AuthorizationInteraction: AuthorizationInteraction{RequestID: requestID, Payload: append([]byte(nil), payload...), ExpiresAt: expiresAt}, Token: token}, nil
}

// LoadAuthorizationInteractionReadOnly returns an unconsumed authorization
// request bound to a live initialization session without extending its idle
// lifetime. It lets credential verification apply client policy before the
// one-time interaction is consumed.
func (s *Store) LoadAuthorizationInteractionReadOnly(ctx context.Context, sessionToken, token string) (AuthorizationInteraction, error) {
	sessionDigest, err := tokenDigest(sessionToken)
	if err != nil {
		return AuthorizationInteraction{}, ErrNotFound
	}
	digest, err := tokenDigest(token)
	if err != nil {
		return AuthorizationInteraction{}, ErrNotFound
	}
	return s.loadAuthorizationInteractionReadOnly(ctx, sessionDigest, digest, true)
}

// LoadAuthorizationInteractionReadOnlyByDigest loads an interaction identified
// by its canonical persisted SHA-256 base64url digest.
func (s *Store) LoadAuthorizationInteractionReadOnlyByDigest(ctx context.Context, sessionToken, interactionDigest string) (AuthorizationInteraction, error) {
	sessionDigest, err := tokenDigest(sessionToken)
	if err != nil || !validSessionID(interactionDigest) {
		return AuthorizationInteraction{}, ErrNotFound
	}
	return s.loadAuthorizationInteractionReadOnly(ctx, sessionDigest, interactionDigest, true)
}

// LoadAuthorizationInteractionReadOnlyForSession returns an unconsumed
// authorization request bound to a live AUTHENTICATED session without extending
// its idle lifetime. It rejects init sessions, expired/revoked sessions,
// wrong-session bindings, and consumed interactions.
func (s *Store) LoadAuthorizationInteractionReadOnlyForSession(ctx context.Context, sessionToken, token string) (AuthorizationInteraction, error) {
	sessionDigest, err := tokenDigest(sessionToken)
	if err != nil {
		return AuthorizationInteraction{}, ErrNotFound
	}
	digest, err := tokenDigest(token)
	if err != nil {
		return AuthorizationInteraction{}, ErrNotFound
	}
	return s.loadAuthorizationInteractionReadOnlyAuth(ctx, sessionDigest, digest, false, true)
}

func (s *Store) loadAuthorizationInteractionReadOnly(ctx context.Context, sessionDigest, digest string, requireInitSession bool) (AuthorizationInteraction, error) {
	return s.loadAuthorizationInteractionReadOnlyAuth(ctx, sessionDigest, digest, requireInitSession, false)
}

func (s *Store) loadAuthorizationInteractionReadOnlyAuth(ctx context.Context, sessionDigest, digest string, requireInitSession bool, requireAuthenticated bool) (AuthorizationInteraction, error) {
	// Read both records at the same linearization point. Keep the session
	// even when the interaction is absent so revocation and expiry take precedence.
	at := s.timeNow()
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: sessionFields + `, i.request_id, i.payload, i.expires_at_unix_ms, i.consumed_attempt
 FROM browser_sessions LEFT JOIN browser_authorization_interactions i
 ON i.session_digest=browser_sessions.token_digest AND i.token_digest=?
 WHERE browser_sessions.token_digest=? AND ` + activeSessionSubjectSQL,
		Args: []any{digest, sessionDigest, at.UnixMilli()}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return AuthorizationInteraction{}, err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 11 {
		return AuthorizationInteraction{}, ErrNotFound
	}
	session, _, err := s.decodeSession(sessionDigest, at, result.Rows[0][:7])
	if err != nil {
		return AuthorizationInteraction{}, err
	}
	if requireInitSession && (session.Subject != "" || session.AuthenticationMethod != "") {
		return AuthorizationInteraction{}, ErrNotFound
	}
	if requireAuthenticated && !session.Authenticated() {
		return AuthorizationInteraction{}, ErrNotFound
	}
	now := s.timeNow().UnixMilli()
	row := result.Rows[0][7:]
	if row[0] == nil {
		return AuthorizationInteraction{}, ErrNotFound
	}
	requestID, requestIDOK := row[0].(string)
	encodedPayload, payloadOK := row[1].(string)
	expiresAt, expiresOK := row[2].(int64)
	if !requestIDOK || !payloadOK || !expiresOK {
		return AuthorizationInteraction{}, errors.New("invalid browser authorization interaction row")
	}
	if expiresAt <= now {
		return AuthorizationInteraction{}, ErrExpired
	}
	if row[3] != nil {
		return AuthorizationInteraction{}, ErrConsumed
	}
	payload, err := base64.RawURLEncoding.DecodeString(encodedPayload)
	if err != nil || validateInteraction(requestID, payload) != nil {
		return AuthorizationInteraction{}, errors.New("invalid browser authorization interaction row")
	}
	return AuthorizationInteraction{RequestID: requestID, Payload: append([]byte(nil), payload...), ExpiresAt: time.UnixMilli(expiresAt).UTC()}, nil
}

// ConsumeAuthorizationInteraction atomically marks one interaction consumed
// only while its bound session remains active. A distinct random attempt makes
// a concurrent or replayed consume observable after Rhiza's idempotent write.
func (s *Store) ConsumeAuthorizationInteraction(ctx context.Context, sessionToken, token string) (AuthorizationInteraction, error) {
	sessionDigest, err := tokenDigest(sessionToken)
	if err != nil {
		return AuthorizationInteraction{}, ErrNotFound
	}
	digest, err := tokenDigest(token)
	if err != nil {
		return AuthorizationInteraction{}, ErrNotFound
	}
	return s.consumeAuthorizationInteraction(ctx, sessionDigest, digest, false)
}

// ConsumeAuthorizationInteractionByDigest consumes an interaction identified
// by its canonical persisted SHA-256 base64url digest. It accepts only a live
// initialization session, never an already authenticated browser session.
func (s *Store) ConsumeAuthorizationInteractionByDigest(ctx context.Context, sessionToken, interactionDigest string) (AuthorizationInteraction, error) {
	sessionDigest, err := tokenDigest(sessionToken)
	if err != nil || !validSessionID(interactionDigest) {
		return AuthorizationInteraction{}, ErrNotFound
	}
	return s.consumeAuthorizationInteraction(ctx, sessionDigest, interactionDigest, true)
}

func (s *Store) consumeAuthorizationInteraction(ctx context.Context, sessionDigest, digest string, requireInitSession bool) (AuthorizationInteraction, error) {
	return s.consumeAuthorizationInteractionGuarded(ctx, sessionDigest, digest, requireInitSession, "", nil)
}

func (s *Store) consumeAuthorizationInteractionGuarded(ctx context.Context, sessionDigest, digest string, requireInitSession bool, parentGuard string, parentArgs []any) (AuthorizationInteraction, error) {
	attempt, err := randomID(16)
	if err != nil {
		return AuthorizationInteraction{}, err
	}
	nowTime := s.timeNow()
	now := nowTime.UnixMilli()
	idleCutoff := nowTime.Add(-s.idleTimeout).UnixMilli()
	touchCutoff := nowTime.Add(-s.sessionTouchInterval()).UnixMilli()
	sessionCondition := `(subject = '' AND auth_method = '') OR (subject <> '' AND auth_method IN ('pwd', 'webauthn', 'mfa', 'external'))`
	if requireInitSession {
		sessionCondition = `subject = '' AND auth_method = ''`
	}
	if parentGuard != "" {
		parentGuard = " AND (" + parentGuard + ")"
	}
	consumeArgs := append([]any{attempt, now, digest, sessionDigest, now, sessionDigest, now, idleCutoff, now}, parentArgs...)
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: mutationID("authorization-consume", digest, attempt),
		Statements: []rhiza.SQLStatement{{SQL: `UPDATE browser_authorization_interactions
			SET consumed_attempt = ?, consumed_at_unix_ms = ?
			WHERE token_digest = ? AND session_digest = ? AND consumed_attempt IS NULL AND expires_at_unix_ms > ?
			AND EXISTS (SELECT 1 FROM browser_sessions WHERE token_digest = ? AND revoked_at_unix_ms IS NULL AND expires_at_unix_ms > ? AND last_seen_at_unix_ms > ?
				AND (` + sessionCondition + `) AND ` + activeSessionSubjectSQL + `)` + parentGuard,
			Args: consumeArgs},
			{SQL: `UPDATE browser_sessions SET last_seen_at_unix_ms = ?
			WHERE token_digest = ? AND revoked_at_unix_ms IS NULL AND expires_at_unix_ms > ?
			AND last_seen_at_unix_ms > ? AND last_seen_at_unix_ms <= ?
			AND (` + sessionCondition + `)
			AND EXISTS (SELECT 1 FROM browser_authorization_interactions WHERE token_digest = ? AND session_digest = ? AND consumed_attempt = ?)`,
				Args: []any{now, sessionDigest, now, idleCutoff, touchCutoff, digest, sessionDigest, attempt}},
		},
	})
	if err != nil {
		return AuthorizationInteraction{}, err
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: `SELECT i.request_id, i.payload, i.expires_at_unix_ms, s.subject, s.auth_method
			FROM browser_authorization_interactions AS i JOIN browser_sessions AS s ON s.token_digest = i.session_digest
			WHERE i.token_digest = ? AND i.session_digest = ? AND i.consumed_attempt = ?
			AND i.expires_at_unix_ms > ? AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms > ? AND s.last_seen_at_unix_ms > ?
			AND (` + strings.ReplaceAll(strings.ReplaceAll(sessionCondition, "subject", "s.subject"), "auth_method", "s.auth_method") + `)
			AND ` + strings.ReplaceAll(activeSessionSubjectSQL, "browser_sessions.", "s."),
		Args: []any{digest, sessionDigest, attempt, now, now, idleCutoff, now}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return AuthorizationInteraction{}, err
	}
	if len(result.Rows) == 1 && len(result.Rows[0]) == 5 {
		requestID, idOK := result.Rows[0][0].(string)
		encodedPayload, payloadOK := result.Rows[0][1].(string)
		expiresAt, expiryOK := result.Rows[0][2].(int64)
		subject, subjectOK := result.Rows[0][3].(string)
		authMethod, authMethodOK := result.Rows[0][4].(string)
		payload, decodeErr := base64.RawURLEncoding.DecodeString(encodedPayload)
		if !idOK || !payloadOK || decodeErr != nil || !expiryOK || !subjectOK || !authMethodOK || !validSessionAuthentication(subject, authMethod) {
			return AuthorizationInteraction{}, errors.New("invalid browser authorization interaction row")
		}
		return AuthorizationInteraction{RequestID: requestID, Payload: append([]byte(nil), payload...), Subject: subject, ExpiresAt: time.UnixMilli(expiresAt).UTC()}, nil
	}
	return AuthorizationInteraction{}, s.consumeError(ctx, digest, sessionDigest, now, requireInitSession)
}

func (s *Store) consumeError(ctx context.Context, digest, sessionDigest string, now int64, requireInitSession bool) error {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: `SELECT i.expires_at_unix_ms, i.consumed_attempt, s.subject, s.auth_method, s.expires_at_unix_ms, s.last_seen_at_unix_ms, s.revoked_at_unix_ms
			FROM browser_authorization_interactions AS i LEFT JOIN browser_sessions AS s ON s.token_digest = i.session_digest
			WHERE i.token_digest = ? AND i.session_digest = ?`,
		Args: []any{digest, sessionDigest}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 7 {
		return ErrNotFound
	}
	interactionExpiry, interactionOK := result.Rows[0][0].(int64)
	if !interactionOK {
		return errors.New("invalid browser authorization interaction expiry")
	}
	if interactionExpiry <= now {
		return ErrExpired
	}
	if result.Rows[0][1] != nil {
		return ErrConsumed
	}
	subject, subjectOK := result.Rows[0][2].(string)
	authMethod, authMethodOK := result.Rows[0][3].(string)
	if !subjectOK || !authMethodOK || !validSessionAuthentication(subject, authMethod) {
		return errors.New("invalid browser session row")
	}
	if requireInitSession && (subject != "" || authMethod != "") {
		return ErrNotFound
	}
	if result.Rows[0][4] == nil {
		return ErrNotFound
	}
	sessionExpiry, sessionOK := result.Rows[0][4].(int64)
	if !sessionOK {
		return errors.New("invalid browser session expiry")
	}
	if sessionExpiry <= now {
		return ErrExpired
	}
	lastSeen, lastSeenOK := result.Rows[0][5].(int64)
	if !lastSeenOK {
		return errors.New("invalid browser session last seen time")
	}
	if lastSeen <= now-s.idleTimeout.Milliseconds() {
		return ErrExpired
	}
	if result.Rows[0][6] != nil {
		return ErrRevoked
	}
	return ErrNotFound
}

// CheckPeerIP validates that the request's canonical peer IP matches the
// session's bound peer IP. An empty session PeerIP (legacy pre-v31 session) is
// always accepted. A nonempty session PeerIP that does not match the current
// peer IP fails closed with ErrPeerIPMismatch.
func CheckPeerIP(session Session, currentPeerIP string) error {
	if session.PeerIP == "" {
		return nil
	}
	if currentPeerIP == "" || currentPeerIP != session.PeerIP {
		return ErrPeerIPMismatch
	}
	return nil
}

func (s *Store) timeNow() time.Time { return s.now().UTC() }

// sessionTouchInterval keeps the touch throttle strictly inside the idle
// lifetime, so activity at the idle boundary can refresh the SQL row in time.
func (s *Store) sessionTouchInterval() time.Duration {
	interval := touchInterval
	if shorter := s.idleTimeout / 2; shorter < interval {
		interval = shorter
	}
	return interval
}

func validateInteraction(requestID string, payload []byte) error {
	if strings.TrimSpace(requestID) == "" || len(requestID) > maxRequestIDLength {
		return errors.New("invalid browser authorization request ID")
	}
	if len(payload) == 0 || len(payload) > maxPayloadLength {
		return errors.New("invalid browser authorization payload")
	}
	return nil
}

func validAuthenticationMethod(method string) bool {
	switch method {
	case "", "pwd", "webauthn", "mfa", "external":
		return true
	default:
		return false
	}
}

func validSessionAuthentication(subject, method string) bool {
	if subject == "" {
		return method == ""
	}
	return method == "pwd" || method == "webauthn" || method == "mfa" || method == "external"
}

func validUpstreamSessionBinding(binding UpstreamSessionBinding) bool {
	return validBoundText(binding.Issuer, maxIssuerLength) &&
		validBoundText(binding.ClientID, maxClientIDLength) &&
		validBoundText(binding.Subject, maxSubjectLength) &&
		(binding.SessionID == "" || validBoundText(binding.SessionID, maxUpstreamSIDLength))
}

func validBoundText(value string, max int) bool {
	return value == strings.TrimSpace(value) && value != "" && len(value) <= max
}

func nullableUpstreamSessionID(sessionID string) any {
	if sessionID == "" {
		return nil
	}
	return sessionID
}

func newToken() (string, string, error) {
	token, err := randomID(32)
	if err != nil {
		return "", "", err
	}
	digest, err := tokenDigest(token)
	return token, digest, err
}

func randomID(size int) (string, error) {
	bytes := make([]byte, size)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("random browser token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(bytes), nil
}

// CanonicalTokenDigest returns the persisted base64url(SHA-256(token)) form
// of a canonical opaque browser token. It is safe to pass across package
// boundaries; callers must keep the raw token in memory only as needed.
func CanonicalTokenDigest(token string) (string, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != token {
		return "", errors.New("invalid browser token")
	}
	digest := sha256.Sum256(decoded)
	return base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

func tokenDigest(token string) (string, error) { return CanonicalTokenDigest(token) }

func validSessionID(id string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(id)
	return err == nil && len(decoded) == sha256.Size && base64.RawURLEncoding.EncodeToString(decoded) == id
}

// Rhiza bounds request IDs at 64 bytes. Hashing preserves a stable idempotency
// key without leaking browser tokens or making the key depend on retries.
func mutationID(parts ...string) string {
	digest := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "b/" + base64.RawURLEncoding.EncodeToString(digest[:])
}
