package recovery

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

var (
	ErrOTPExpired             = errors.New("OTP expired")
	ErrOTPInvalid             = errors.New("invalid OTP")
	ErrOTPRateLimited         = errors.New("OTP rate limited")
	ErrOTPAlreadyIssued       = errors.New("OTP already issued")
	ErrOTPInteractionNotFound = errors.New("OTP interaction not found or expired")
)

const (
	otpCodeLength  = 6
	otpExpiry      = 5 * time.Minute
	otpRateWindow  = 5 * time.Minute
	otpRateLimit   = 3
	otpRatePeers   = 256
	otpActiveLimit = 256
	otpMaxFailures = 5
	otpFailureTTL  = 15 * time.Minute
)

func otpSchemaStatements() []rhiza.SQLStatement {
	return []rhiza.SQLStatement{
		{SQL: `CREATE TABLE IF NOT EXISTS identity_email_otp (
			code_digest TEXT NOT NULL,
			subject TEXT NOT NULL CHECK (length(subject) BETWEEN 1 AND 512),
			expires_at_unix_ms INTEGER NOT NULL,
			consumed_attempt TEXT,
			consumed_at_unix_ms INTEGER,
			PRIMARY KEY (subject, code_digest)
		) STRICT`},
		{SQL: `CREATE TABLE IF NOT EXISTS identity_email_otp_rate_limits (
			subject_digest TEXT NOT NULL,
			window_start_unix_seconds INTEGER NOT NULL,
			count INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (subject_digest, window_start_unix_seconds)
		) STRICT`},
		{SQL: `CREATE TABLE IF NOT EXISTS identity_email_otp_verification_limits (
			subject_digest TEXT PRIMARY KEY NOT NULL CHECK (length(subject_digest) = 43),
			failed_attempts INTEGER NOT NULL CHECK (failed_attempts >= 0),
			window_started_at_unix_ms INTEGER NOT NULL CHECK (window_started_at_unix_ms >= 0),
			locked_until_unix_ms INTEGER NOT NULL DEFAULT 0 CHECK (locked_until_unix_ms >= 0),
			updated_at_unix_ms INTEGER NOT NULL CHECK (updated_at_unix_ms >= 0)
		) STRICT`},
		// The password-plus-OTP binding is keyed by the browser session that
		// proved the password, so every replica and restart reads one binding
		// instead of a process-local map. It persists the interaction's canonical
		// digest and the first-factor credential generations the password step
		// proved, never the raw continuation token (GA66-OTP-002/003); the v108
		// migration in internal/storage adds those columns to databases that already
		// ran the v106 shape.
		{SQL: `CREATE TABLE IF NOT EXISTS identity_email_otp_interactions (
			session_digest TEXT PRIMARY KEY NOT NULL CHECK (length(session_digest) = 43),
			subject TEXT NOT NULL CHECK (length(subject) BETWEEN 1 AND 512),
			interaction_digest TEXT NOT NULL CHECK (length(interaction_digest) = 43),
			password_generation INTEGER NOT NULL DEFAULT 0,
			authentication_generation INTEGER NOT NULL DEFAULT 0,
			expires_at_unix_ms INTEGER NOT NULL CHECK (expires_at_unix_ms >= 0)
		) STRICT`},
	}
}

type OTPService struct {
	db           storage.Database
	now          func() time.Time
	generateCode func() (string, error)
}

func NewOTPService(db storage.Database) (*OTPService, error) {
	if storage.IsNilDatabase(db) {
		return nil, errors.New("OTP service requires database")
	}
	return &OTPService{db: db, now: time.Now, generateCode: generateOTPCode}, nil
}

func (s *OTPService) GenerateOTP(ctx context.Context, subject string) (string, error) {
	if s == nil || storage.IsNilDatabase(s.db) {
		return "", errors.New("OTP service unavailable")
	}
	if subject == "" || len(subject) > 512 {
		return "", errors.New("invalid subject")
	}
	now := s.now().UTC().Truncate(time.Second)
	expires := now.Add(otpExpiry).UnixMilli()
	windowStart := now.Unix() / int64(otpRateWindow/time.Second) * int64(otpRateWindow/time.Second)
	subjectDigest := challengeDigest(subject)

	code, err := s.generateCode()
	if err != nil {
		return "", err
	}
	codeDigest := otpCodeDigest(subject, code)
	legacyDigest := legacyOTPCodeDigest(code)
	if s.otpCodeExists(ctx, subject, codeDigest, legacyDigest, now.UnixMilli()) {
		return "", ErrOTPAlreadyIssued
	}
	one := int64(1)

	res, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: recoveryMutationID("otp-issue", subjectDigest, codeDigest, strconv.FormatInt(now.Unix(), 10)),
		Statements: []rhiza.SQLStatement{
			{SQL: `DELETE FROM identity_email_otp WHERE expires_at_unix_ms <= ?`, Args: []any{now.UnixMilli()}},
			{SQL: `DELETE FROM identity_email_otp_verification_limits WHERE subject_digest=? AND ((locked_until_unix_ms>0 AND locked_until_unix_ms<=?) OR (locked_until_unix_ms=0 AND window_started_at_unix_ms<=?))`, Args: []any{subjectDigest, now.UnixMilli(), now.Add(-otpFailureTTL).UnixMilli()}},
			{SQL: `DELETE FROM identity_email_otp_rate_limits WHERE window_start_unix_seconds < ?`, Args: []any{windowStart}},
			{SQL: `INSERT INTO identity_email_otp (code_digest,subject,expires_at_unix_ms,consumed_attempt,consumed_at_unix_ms) SELECT ?,?,?,NULL,NULL
				WHERE (? = '' OR COALESCE((SELECT CASE WHEN window_start_unix_seconds = ? THEN count ELSE 0 END FROM identity_email_otp_rate_limits WHERE subject_digest = ?), 0) < ?)
				AND NOT EXISTS (SELECT 1 FROM identity_email_otp WHERE subject=? AND code_digest IN (?,?) AND expires_at_unix_ms>?)
				AND NOT EXISTS (SELECT 1 FROM identity_email_otp_verification_limits WHERE subject_digest=? AND locked_until_unix_ms>?)
				ON CONFLICT(subject, code_digest) DO NOTHING`,
				Args: []any{codeDigest, subject, expires, subjectDigest, windowStart, subjectDigest, int64(otpRateLimit), subject, codeDigest, legacyDigest, now.UnixMilli(), subjectDigest, now.UnixMilli()}, ExpectedRowsAffected: &one},
			{SQL: `INSERT INTO identity_email_otp_rate_limits (subject_digest,window_start_unix_seconds,count) SELECT ?,?,1
				ON CONFLICT(subject_digest, window_start_unix_seconds) DO UPDATE SET
				count = identity_email_otp_rate_limits.count + 1`,
				Args: []any{subjectDigest, windowStart}},
		},
	})
	if err != nil {
		if res.Status == rhiza.MutationRejected && res.ErrorCode == rhiza.MutationErrorCodePreconditionFailed {
			if s.otpCodeExists(ctx, subject, codeDigest, legacyDigest, now.UnixMilli()) {
				return "", ErrOTPAlreadyIssued
			}
			return "", ErrOTPRateLimited
		}
		return "", err
	}
	if !s.otpIssued(ctx, codeDigest, subject, expires) {
		if s.otpCodeExists(ctx, subject, codeDigest, legacyDigest, now.UnixMilli()) {
			return "", ErrOTPAlreadyIssued
		}
		return "", ErrOTPRateLimited
	}
	return code, nil
}

func (s *OTPService) VerifyOTP(ctx context.Context, subject, code string) (bool, error) {
	if s == nil || storage.IsNilDatabase(s.db) {
		return false, errors.New("OTP service unavailable")
	}
	normalized, err := normalizeOTPCode(subject, code)
	if err != nil {
		return false, err
	}

	now := s.now().UTC().Truncate(time.Second)
	codeDigest := otpCodeDigest(subject, normalized)
	legacyDigest := legacyOTPCodeDigest(normalized)

	attemptBytes := make([]byte, 16)
	if _, err := rand.Read(attemptBytes); err != nil {
		return false, ErrOTPInvalid
	}
	attempt := base64.RawURLEncoding.EncodeToString(attemptBytes)

	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID:  recoveryMutationID("otp-verify", codeDigest, legacyDigest, attempt),
		Statements: otpVerificationStatements(subject, codeDigest, legacyDigest, attempt, now.UnixMilli(), "", nil),
	})
	if err != nil {
		return false, err
	}
	if !s.otpConsumed(ctx, codeDigest, legacyDigest, attempt, subject, now.UnixMilli()) {
		return false, ErrOTPInvalid
	}
	return true, nil
}

// VerifyOTPAndConsumeInteraction consumes the submitted code and the browser
// session's pending password-plus-OTP binding in one replicated transaction: a
// code is only accepted while the binding that authorized this session is still
// live, still carries the interaction the caller loaded, and still matches the
// first-factor credential generations the password step proved. The binding is
// only dropped by the consume it authorized, so a rejected code leaves both the
// code and the binding available for one bounded retry (GA66-OTP-001/002).
func (s *OTPService) VerifyOTPAndConsumeInteraction(ctx context.Context, sessionDigest, subject, interactionDigest, code string) (bool, error) {
	if s == nil || storage.IsNilDatabase(s.db) {
		return false, errors.New("OTP service unavailable")
	}
	if sessionDigest == "" || interactionDigest == "" {
		return false, ErrOTPInvalid
	}
	normalized, err := normalizeOTPCode(subject, code)
	if err != nil {
		return false, err
	}
	now := s.now().UTC().Truncate(time.Second)
	codeDigest := otpCodeDigest(subject, normalized)
	legacyDigest := legacyOTPCodeDigest(normalized)

	attemptBytes := make([]byte, 16)
	if _, err := rand.Read(attemptBytes); err != nil {
		return false, ErrOTPInvalid
	}
	attempt := base64.RawURLEncoding.EncodeToString(attemptBytes)

	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: recoveryMutationID("otp-verify-interaction", sessionDigest, interactionDigest, codeDigest, legacyDigest, attempt),
		Statements: append(otpVerificationStatements(subject, codeDigest, legacyDigest, attempt, now.UnixMilli(), ` AND EXISTS (SELECT 1 FROM identity_email_otp_interactions b
			JOIN identity_users u ON u.subject=b.subject
			JOIN identity_authentication_modes m ON m.subject=b.subject
			WHERE b.session_digest=? AND b.subject=? AND b.interaction_digest=? AND b.expires_at_unix_ms>=?
			AND u.password_generation=b.password_generation AND u.disabled=0 AND (u.user_expires_at_unix_ms IS NULL OR u.user_expires_at_unix_ms>?)
			AND m.mode='password' AND m.generation=b.authentication_generation)`, []any{sessionDigest, subject, interactionDigest, now.UnixMilli(), now.UnixMilli()}), rhiza.SQLStatement{SQL: `DELETE FROM identity_email_otp_interactions WHERE session_digest=? AND subject=? AND interaction_digest=?
			AND EXISTS (SELECT 1 FROM identity_email_otp WHERE code_digest IN (?,?) AND subject=? AND consumed_attempt=?
				AND (code_digest=? OR NOT EXISTS (SELECT 1 FROM identity_email_otp WHERE code_digest=? AND subject=?)))`, Args: []any{sessionDigest, subject, interactionDigest, codeDigest, legacyDigest, subject, attempt, codeDigest, codeDigest, subject}}),
	})
	if err != nil {
		return false, err
	}
	if !s.otpConsumed(ctx, codeDigest, legacyDigest, attempt, subject, now.UnixMilli()) {
		return false, ErrOTPInvalid
	}
	return true, nil
}

// otpVerificationStatements keeps the success write, per-subject failure count,
// lock activation, and invalidation in one replicated transaction. No peer IP is
// involved, so requests cannot multiply the attempt budget across addresses.
func otpVerificationStatements(subject, codeDigest, legacyDigest, attempt string, now int64, extraWhere string, extraArgs []any) []rhiza.SQLStatement {
	subjectDigest := challengeDigest(subject)
	successArgs := []any{attempt, now, codeDigest, legacyDigest, subject, codeDigest, codeDigest, subject, now}
	successArgs = append(successArgs, extraArgs...)
	successArgs = append(successArgs, subjectDigest, now)
	success := rhiza.SQLStatement{
		SQL: `UPDATE identity_email_otp SET consumed_attempt=?, consumed_at_unix_ms=?
			WHERE code_digest IN (?,?) AND subject=?
			AND (code_digest=? OR NOT EXISTS (SELECT 1 FROM identity_email_otp WHERE code_digest=? AND subject=?))
			AND expires_at_unix_ms>=? AND consumed_attempt IS NULL` + extraWhere + `
			AND NOT EXISTS (SELECT 1 FROM identity_email_otp_verification_limits WHERE subject_digest=? AND locked_until_unix_ms>?)`,
		Args: successArgs,
	}
	failureArgs := []any{subjectDigest, now, now, subject, attempt, int64(otpMaxFailures), int64(otpMaxFailures), now + otpFailureTTL.Milliseconds(), now, subject, attempt}
	return []rhiza.SQLStatement{
		{SQL: `DELETE FROM identity_email_otp WHERE expires_at_unix_ms <= ?`, Args: []any{now}},
		{SQL: `DELETE FROM identity_email_otp_verification_limits WHERE subject_digest=? AND ((locked_until_unix_ms>0 AND locked_until_unix_ms<=?) OR (locked_until_unix_ms=0 AND window_started_at_unix_ms<=?))`, Args: []any{subjectDigest, now, now - otpFailureTTL.Milliseconds()}},
		success,
		{SQL: `DELETE FROM identity_email_otp_verification_limits WHERE subject_digest=? AND EXISTS (SELECT 1 FROM identity_email_otp WHERE subject=? AND consumed_attempt=?)`, Args: []any{subjectDigest, subject, attempt}},
		{SQL: `INSERT INTO identity_email_otp_verification_limits(subject_digest,failed_attempts,window_started_at_unix_ms,locked_until_unix_ms,updated_at_unix_ms)
			SELECT ?,1,?,0,? WHERE NOT EXISTS (SELECT 1 FROM identity_email_otp WHERE subject=? AND consumed_attempt=?)
			ON CONFLICT(subject_digest) DO UPDATE SET
			failed_attempts=MIN(identity_email_otp_verification_limits.failed_attempts+1,?),
			locked_until_unix_ms=CASE WHEN identity_email_otp_verification_limits.failed_attempts+1>=? THEN ? ELSE 0 END,
			updated_at_unix_ms=?
			WHERE NOT EXISTS (SELECT 1 FROM identity_email_otp WHERE subject=? AND consumed_attempt=?)`, Args: failureArgs},
		{SQL: `DELETE FROM identity_email_otp WHERE subject=? AND EXISTS (SELECT 1 FROM identity_email_otp_verification_limits WHERE subject_digest=? AND locked_until_unix_ms>?)`, Args: []any{subject, subjectDigest, now}},
	}
}

func normalizeOTPCode(subject, code string) (string, error) {
	if subject == "" || code == "" || len(code) > 16 {
		return "", ErrOTPInvalid
	}
	normalized := strings.TrimSpace(code)
	if len(normalized) != otpCodeLength {
		return "", ErrOTPInvalid
	}
	for _, c := range normalized {
		if c < '0' || c > '9' {
			return "", ErrOTPInvalid
		}
	}
	return normalized, nil
}

func (s *OTPService) otpIssued(ctx context.Context, codeDigest, subject string, expires int64) bool {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:         `SELECT expires_at_unix_ms,consumed_attempt FROM identity_email_otp WHERE code_digest=? AND subject=?`,
		Args:        []any{codeDigest, subject},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	return err == nil && len(result.Rows) == 1 && len(result.Rows[0]) == 2 && result.Rows[0][0] == expires && result.Rows[0][1] == nil
}

func (s *OTPService) otpCodeExists(ctx context.Context, subject, codeDigest, legacyDigest string, now int64) bool {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:         `SELECT 1 FROM identity_email_otp WHERE subject=? AND code_digest IN (?,?) AND expires_at_unix_ms>? LIMIT 1`,
		Args:        []any{subject, codeDigest, legacyDigest, now},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	return err == nil && len(result.Rows) == 1 && len(result.Rows[0]) == 1
}

func (s *OTPService) otpConsumed(ctx context.Context, codeDigest, legacyDigest, attempt, subject string, now int64) bool {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: `SELECT expires_at_unix_ms,consumed_attempt FROM identity_email_otp
			WHERE subject=? AND code_digest IN (?,?) ORDER BY CASE WHEN code_digest=? THEN 0 ELSE 1 END LIMIT 1`,
		Args:        []any{subject, codeDigest, legacyDigest, codeDigest},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 2 {
		return false
	}
	expires, ok := result.Rows[0][0].(int64)
	if !ok || expires < now {
		return false
	}
	storedAttempt, ok := result.Rows[0][1].(string)
	return ok && storedAttempt == attempt
}

func otpCodeDigest(subject, code string) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("goauthy/email-otp/v2\x00"))
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(subject)))
	_, _ = hash.Write(size[:])
	_, _ = hash.Write([]byte(subject))
	binary.BigEndian.PutUint64(size[:], uint64(len(code)))
	_, _ = hash.Write(size[:])
	_, _ = hash.Write([]byte(code))
	return base64.RawURLEncoding.EncodeToString(hash.Sum(nil))
}

func legacyOTPCodeDigest(code string) string {
	hash := sha256.Sum256([]byte(code))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

func generateOTPCode() (string, error) {
	max := big.NewInt(1000000)
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", fmt.Errorf("generate OTP: %w", err)
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// OTPInteractionStore persists the bounded password-plus-OTP binding that
// authorizes a browser session's OTP verification. It writes to the same
// replicated database as the OTP service, so a binding created by one replica or
// process is readable by every other replica and after a restart.
type OTPInteractionStore struct {
	db  storage.Database
	now func() time.Time
}

// NewOTPInteractionStore requires the Rhiza database that holds
// identity_email_otp_interactions. The optional argument preserves the original
// zero-argument call shape; a store without a database refuses every binding
// rather than falling back to process-local state.
func NewOTPInteractionStore(databases ...storage.Database) *OTPInteractionStore {
	var db storage.Database
	if len(databases) == 1 {
		db = databases[0]
	}
	return &OTPInteractionStore{db: db, now: time.Now}
}

// Store replaces any existing binding for the session so a repeated password
// step-up never leaves two live bindings. Only the canonical interaction digest
// and the first-factor credential generations are persisted: the raw
// continuation token never reaches replicated state, and a later password or
// authentication-mode change makes the binding ineligible. The legacy
// OTPHandler wrapper has no request context; one bounded replicated write is
// issued directly.
func (s *OTPInteractionStore) Store(sessionDigest, subject, interactionToken string, passwordGeneration, authenticationGeneration int64, expiresAt time.Time) error {
	if sessionDigest == "" || subject == "" || interactionToken == "" || passwordGeneration < 1 || authenticationGeneration < 1 {
		return errors.New("invalid OTP interaction parameters")
	}
	db, err := s.database()
	if err != nil {
		return err
	}
	// browser.CanonicalTokenDigest is the digest the browser store persists, so
	// completion can load and consume the interaction through the digest path.
	interactionDigest, err := browser.CanonicalTokenDigest(interactionToken)
	if err != nil {
		return errors.New("invalid OTP interaction parameters")
	}
	expires := expiresAt.UTC().UnixMilli()
	now := s.now().UTC().UnixMilli()
	_, err = storage.Execute(context.Background(), db, rhiza.ExecuteRequest{
		RequestID: recoveryMutationID("otp-interaction-store", sessionDigest, interactionDigest, strconv.FormatInt(passwordGeneration, 10), strconv.FormatInt(authenticationGeneration, 10), strconv.FormatInt(expires, 10)),
		Statements: []rhiza.SQLStatement{
			{SQL: `DELETE FROM identity_email_otp_interactions WHERE expires_at_unix_ms <= ?`, Args: []any{now}},
			{SQL: `INSERT INTO identity_email_otp_interactions (session_digest,subject,interaction_digest,password_generation,authentication_generation,expires_at_unix_ms) VALUES (?,?,?,?,?,?)
				ON CONFLICT(session_digest) DO UPDATE SET subject=excluded.subject, interaction_digest=excluded.interaction_digest, password_generation=excluded.password_generation, authentication_generation=excluded.authentication_generation, expires_at_unix_ms=excluded.expires_at_unix_ms`,
				Args: []any{sessionDigest, subject, interactionDigest, passwordGeneration, authenticationGeneration, expires}},
		},
	})
	return err
}

// Load returns the live binding for a browser session without consuming it, so
// the caller can apply identity policy before the one-time consumption. The
// returned token is the persisted canonical interaction digest, never raw
// continuation material.
func (s *OTPInteractionStore) Load(ctx context.Context, sessionDigest string) (string, string, error) {
	subject, interaction, _, _, err := s.LoadWithAuthenticationGenerations(ctx, sessionDigest)
	return subject, interaction, err
}

// LoadWithAuthenticationGenerations returns the password proof stored with a
// pending OTP binding. VerifyOTPAndConsumeInteraction independently checks
// that the same binding and generations are still current when it consumes the
// code; callers carry these original values to the final MFA session write.
func (s *OTPInteractionStore) LoadWithAuthenticationGenerations(ctx context.Context, sessionDigest string) (string, string, int64, int64, error) {
	if sessionDigest == "" {
		return "", "", 0, 0, errors.New("invalid session digest")
	}
	db, err := s.database()
	if err != nil {
		return "", "", 0, 0, err
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{
		SQL:         `SELECT subject,interaction_digest,password_generation,authentication_generation,expires_at_unix_ms FROM identity_email_otp_interactions WHERE session_digest=?`,
		Args:        []any{sessionDigest},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return "", "", 0, 0, err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 5 {
		return "", "", 0, 0, ErrOTPInteractionNotFound
	}
	subject, subjectOK := result.Rows[0][0].(string)
	interaction, interactionOK := result.Rows[0][1].(string)
	passwordGeneration, passwordOK := result.Rows[0][2].(int64)
	authenticationGeneration, authenticationOK := result.Rows[0][3].(int64)
	expiresAt, expiresOK := result.Rows[0][4].(int64)
	if !subjectOK || !interactionOK || !passwordOK || !authenticationOK || !expiresOK || subject == "" || interaction == "" || passwordGeneration < 1 || authenticationGeneration < 1 || expiresAt < s.now().UTC().UnixMilli() {
		return "", "", 0, 0, ErrOTPInteractionNotFound
	}
	return subject, interaction, passwordGeneration, authenticationGeneration, nil
}

func (s *OTPInteractionStore) Consume(sessionDigest string) (string, string, error) {
	subject, interaction, err := s.Load(context.Background(), sessionDigest)
	if err != nil {
		return "", "", err
	}
	db, err := s.database()
	if err != nil {
		return "", "", err
	}
	if _, err := storage.Execute(context.Background(), db, rhiza.ExecuteRequest{
		RequestID: recoveryMutationID("otp-interaction-consume", sessionDigest, interaction),
		Statements: []rhiza.SQLStatement{{SQL: `DELETE FROM identity_email_otp_interactions WHERE session_digest=? AND subject=? AND interaction_digest=?`,
			Args: []any{sessionDigest, subject, interaction}}},
	}); err != nil {
		return "", "", err
	}
	return subject, interaction, nil
}

func (s *OTPInteractionStore) database() (storage.Database, error) {
	if s == nil || storage.IsNilDatabase(s.db) {
		return nil, errors.New("OTP interaction store requires database")
	}
	return s.db, nil
}

// SendOTPForSubject issues the OTP for an identity subject and delivers it to
// that subject's mailbox. The code row is keyed by the subject, so verification
// stays bound to the identity while delivery uses the resolved address.
func (h *OTPHandler) SendOTPForSubject(ctx context.Context, subject, email, lang string, expiresAt time.Time) error {
	if h == nil || !h.enabled || h.otp == nil || h.sender == nil {
		return errors.New("OTP unavailable")
	}
	if email == "" {
		return errors.New("OTP recipient unavailable")
	}
	code, err := h.otp.GenerateOTP(ctx, subject)
	if err != nil {
		return err
	}
	return h.sender.SendOTP(ctx, email, code, lang, expiresAt)
}

// LoadInteraction returns the pending password-plus-OTP binding of a browser
// session without consuming it: the subject and the canonical digest of the
// interaction the password step proved. It is declared next to the persisted
// store it reads, and the OAuth login boundary applies identity policy before
// the one-time consumption.
func (h *OTPHandler) LoadInteraction(ctx context.Context, sessionDigest string) (string, string, error) {
	subject, interaction, _, _, err := h.LoadInteractionWithAuthenticationGenerations(ctx, sessionDigest)
	return subject, interaction, err
}

func (h *OTPHandler) LoadInteractionWithAuthenticationGenerations(ctx context.Context, sessionDigest string) (string, string, int64, int64, error) {
	if h == nil || h.interacts == nil {
		return "", "", 0, 0, errors.New("OTP interaction store unavailable")
	}
	return h.interacts.LoadWithAuthenticationGenerations(ctx, sessionDigest)
}

// VerifyInteraction consumes the submitted code and the session binding in one
// replicated transaction and keeps the verified password-plus-OTP ceremony in
// the shared "mfa" authentication method that forced-MFA policy requires. The
// digest of the interaction the caller loaded must still be the bound one.
func (h *OTPHandler) VerifyInteraction(ctx context.Context, sessionDigest, subject, interactionDigest, code string) (bool, error) {
	if h == nil || h.otp == nil {
		return false, errors.New("OTP service unavailable")
	}
	return h.otp.VerifyOTPAndConsumeInteraction(ctx, sessionDigest, subject, interactionDigest, code)
}
