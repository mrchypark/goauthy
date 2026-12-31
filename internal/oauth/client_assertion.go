package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/ory/fosite"
)

const (
	maxClientAssertionJTILen    = 2048
	maxClientAssertionLifetime  = 15 * time.Minute
	clientAssertionActiveCap    = 4096
	clientAssertionCleanupBatch = 256
)

type clientAssertionClientKey struct{}

func clientAssertionJTIDigest(clientID, jti string) (string, bool) {
	if jti == "" || len(jti) > maxClientAssertionJTILen || strings.TrimSpace(jti) != jti {
		return "", false
	}
	// Scope replay protection per client_id so one client cannot collide with
	// or DoS another client's JTI namespace.
	sum := sha256.Sum256([]byte(clientID + "\x00" + jti))
	return base64.RawURLEncoding.EncodeToString(sum[:]), true
}

// ClientAssertionJWTValid performs stateless JTI syntax validation only.
// Replay detection is enforced atomically in SetClientAssertionJWT so that
// storage availability errors propagate as 503 rather than being swallowed
// as ErrJTIKnown by Fosite.
func (s *Store) ClientAssertionJWTValid(_ context.Context, jti string) error {
	if _, ok := clientAssertionJTIDigest("", jti); !ok {
		return fosite.ErrInvalidClient.WithHint("Invalid 'jti' claim in 'client_assertion'.")
	}
	return nil
}

func (s *Store) SetClientAssertionJWT(ctx context.Context, jti string, expiry time.Time) error {
	if s == nil || s.db == nil {
		return fosite.ErrServerError
	}
	clientID, _ := ctx.Value(clientAssertionClientKey{}).(string)
	digest, ok := clientAssertionJTIDigest(clientID, jti)
	if !ok {
		return fosite.ErrInvalidClient.WithHint("Invalid 'jti' claim in 'client_assertion'.")
	}
	now := time.Now().UTC()
	exp := expiry.UTC()
	if !exp.After(now) {
		return fosite.ErrInvalidClient.WithHint("Claim 'exp' from 'client_assertion' is expired.")
	}
	if exp.After(now.Add(maxClientAssertionLifetime)) {
		return fosite.ErrInvalidClient.WithHint("Claim 'exp' from 'client_assertion' exceeds maximum permitted lifetime.")
	}
	nowMS := now.UnixMilli()
	expMS := exp.UnixMilli()

	inserted, err := s.insertClientAssertionJTI(ctx, digest, expMS, nowMS)
	if err != nil {
		return wrapOAuthBackendFailure(err)
	}
	if inserted {
		return nil
	}
	// Distinguish a true JTI replay from hitting clientAssertionActiveCap.
	check, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:         `SELECT 1 FROM oauth_client_assertion_jtis WHERE jti_digest = ? AND expires_at_unix_ms > ?`,
		Args:        []any{digest, nowMS},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return wrapOAuthBackendFailure(err)
	}
	if len(check.Rows) > 0 {
		return fosite.ErrJTIKnown
	}
	// Cap was reached; prune expired rows once and retry the atomic insert.
	if err := s.pruneExpiredClientAssertionJTIs(ctx, nowMS); err != nil {
		return wrapOAuthBackendFailure(err)
	}
	inserted, err = s.insertClientAssertionJTI(ctx, digest, expMS, nowMS)
	if err != nil {
		return wrapOAuthBackendFailure(err)
	}
	if inserted {
		return nil
	}
	return fosite.ErrServerError.WithHint("Client assertion replay cache is temporarily full.")
}

func (s *Store) insertClientAssertionJTI(ctx context.Context, digest string, expMS, nowMS int64) (bool, error) {
	reqBytes := make([]byte, 16)
	if _, err := rand.Read(reqBytes); err != nil {
		return false, err
	}
	reqID := "oauth-client-assertion-jti/" + base64.RawURLEncoding.EncodeToString(reqBytes)
	res, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: reqID,
		SQL: `INSERT INTO oauth_client_assertion_jtis(jti_digest, expires_at_unix_ms)
			SELECT ?, ? WHERE (SELECT COUNT(*) FROM oauth_client_assertion_jtis) < ?
			ON CONFLICT(jti_digest) DO UPDATE
			SET expires_at_unix_ms = excluded.expires_at_unix_ms
			WHERE oauth_client_assertion_jtis.expires_at_unix_ms <= ?`,
		Args: []any{digest, expMS, int64(clientAssertionActiveCap), nowMS},
	})
	if err != nil {
		return false, err
	}
	return res.Status == "committed" && res.MutationReceipt.RowsAffected == 1, nil
}

func (s *Store) pruneExpiredClientAssertionJTIs(ctx context.Context, nowMS int64) error {
	reqBytes := make([]byte, 16)
	if _, err := rand.Read(reqBytes); err != nil {
		return err
	}
	reqID := "oauth-client-assertion-jti-gc/" + base64.RawURLEncoding.EncodeToString(reqBytes)
	_, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: reqID,
		SQL: `DELETE FROM oauth_client_assertion_jtis WHERE rowid IN (
			SELECT rowid FROM oauth_client_assertion_jtis WHERE expires_at_unix_ms <= ?
			ORDER BY expires_at_unix_ms, jti_digest LIMIT ?
		)`,
		Args: []any{nowMS, int64(clientAssertionCleanupBatch)},
	})
	return err
}
