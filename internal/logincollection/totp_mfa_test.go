package logincollection

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/totp"
	"github.com/mrchypark/rhiza"
)

func TestTOTPDirectMFASessionLifecycleAndDisableRevocation(t *testing.T) {
	s, ctx := testStore(t)
	keyDir := filepath.Join(t.TempDir(), "keys")
	if err := os.MkdirAll(keyDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "k1"), []byte(base64.RawURLEncoding.EncodeToString(make([]byte, 32))), 0600); err != nil {
		t.Fatal(err)
	}
	keyring, err := oidc.LoadKeyring(keyDir, "k1")
	if err != nil {
		t.Fatal(err)
	}
	totpStore := totp.NewStore(s.db, keyring)

	def := emailCollection()
	def.AuthMethods = []string{"password", "totp"}
	def.ForceMFA = true
	if _, err := s.CreateDefinition(ctx, def, allowAll()); err != nil {
		t.Fatal(err)
	}
	u, err := s.Register(ctx, "members", RegistrationInput{
		Identifier:           "totp@example.test",
		Password:             "X7!cobalt-river",
		PasswordConfirmation: "X7!cobalt-river",
		Fields:               map[string]any{"display_name": "TOTP"},
	})
	if err != nil {
		t.Fatal(err)
	}
	login, err := s.Authenticate(ctx, "members", u.Identifier, "X7!cobalt-river")
	if err != nil || !login.PendingMFA {
		t.Fatalf("expected pending MFA login, got login=%+v err=%v", login, err)
	}
	if _, err := s.UserForToken(ctx, "members", login.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("pending session authorized regular API: %v", err)
	}
	_, digest, err := s.PendingDirectSessionUser(ctx, "members", login.Token)
	if err != nil {
		t.Fatal(err)
	}

	sc := totp.TableScope("members")
	enr, err := totpStore.StartEnrollment(ctx, sc, u.ID, "GoAuthy", u.Identifier)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := totp.DecodeSecretBase32(enr.SecretBase32)
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := totp.CodeAt(secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := totpStore.ConfirmEnrollment(ctx, sc, u.ID, code); err != nil {
		t.Fatal(err)
	}

	// Exercises schema v136 mfa_source='totp' CHECK constraint on login_collection_sessions (R2-B1).
	if _, err := s.RecordTOTPMFAEvidence(ctx, "members", u.ID, digest, directSessionMFAClientID, directSessionMFAPurpose, 1); err != nil {
		t.Fatalf("RecordTOTPMFAEvidence failed: %v", err)
	}
	if err := s.ActivateDirectSessionMFAFromBinding(ctx, "members", u.ID, digest, directSessionMFAClientID, directSessionMFAPurpose, 1); err != nil {
		t.Fatalf("ActivateDirectSessionMFAFromBinding failed: %v", err)
	}
	if _, err := s.DirectSessionMFAAuthentication(ctx, "members", u.ID, digest); err != nil {
		t.Fatalf("DirectSessionMFAAuthentication failed: %v", err)
	}
	if _, err := s.UserForToken(ctx, "members", login.Token); err != nil {
		t.Fatalf("TOTP-promoted session rejected: %v", err)
	}

	// Disable must bump mfa_epoch, remove unconsumed totp evidence, and revoke the session.
	removed, err := totpStore.Disable(ctx, sc, u.ID)
	if err != nil || !removed {
		t.Fatalf("Disable failed: removed=%v err=%v", removed, err)
	}
	if _, err := s.UserForToken(ctx, "members", login.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected revoked session after TOTP disable, got err=%v", err)
	}

	epochAfterDisable, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:         "SELECT epoch FROM login_collection_mfa_lifecycle WHERE collection_id='members' AND user_id=?",
		Args:        []any{u.ID},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil || len(epochAfterDisable.Rows) != 1 {
		t.Fatalf("failed to read mfa_epoch: %+v err=%v", epochAfterDisable, err)
	}
	firstEpoch := epochAfterDisable.Rows[0][0].(int64)
	if firstEpoch < 2 {
		t.Fatalf("expected bumped mfa_epoch >= 2, got %d", firstEpoch)
	}

	// Second (no-op) Disable must NOT bump mfa_epoch (R2-M4).
	removed, err = totpStore.Disable(ctx, sc, u.ID)
	if err != nil || removed {
		t.Fatalf("expected no-op disable, got removed=%v err=%v", removed, err)
	}
	epochAfterNoop, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:         "SELECT epoch FROM login_collection_mfa_lifecycle WHERE collection_id='members' AND user_id=?",
		Args:        []any{u.ID},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil || epochAfterNoop.Rows[0][0].(int64) != firstEpoch {
		t.Fatalf("no-op disable changed mfa_epoch: before=%d after=%v err=%v", firstEpoch, epochAfterNoop.Rows, err)
	}
}
