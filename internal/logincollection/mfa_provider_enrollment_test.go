package logincollection

import (
	"errors"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/passkey"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestVerifiedUpstreamMFARequiresStrongProofForFirstLocalPasskey(t *testing.T) {
	s, ctx := testStore(t)
	if err := s.ConfigureWebAuthn(passkey.Config{RPID: "id.example.test", RPDisplayName: "GoAuthy", Origins: []string{"https://id.example.test"}, CookieKey: make([]byte, 32)}); err != nil {
		t.Fatal(err)
	}
	definition := emailCollection()
	definition.AuthMethods = []string{"password", "passkey"}
	definition.ProviderIDs = []string{"google"}
	definition.TrustedMFAProviderIDs = []string{"google"}
	if _, err := s.CreateDefinition(ctx, definition, allowAll()); err != nil {
		t.Fatal(err)
	}
	user, err := s.Register(ctx, "members", RegistrationInput{Identifier: "external-mfa@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "External"}})
	if err != nil {
		t.Fatal(err)
	}
	login, err := s.Authenticate(ctx, "members", user.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := tokenDigest(login.Token)
	now := s.now().UTC().Truncate(time.Millisecond)
	snapshot := `{"provider_id":"google","provider_source":"static","runtime_version":"static","issuer":"https://idp.example.test","client_id":"client","mfa_claim_path":"amr","mfa_claim_value":"mfa"}`
	if _, err := s.RecordTrustedProviderMFASourceEvent(ctx, "members", user.ID, digest, "google", snapshot, now, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.grantReauth(ctx, "members", user.ID, digest); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.BeginWebAuthnRegistration(ctx, "members", user, "First local key", digest); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("primary proof bootstrapped a new factor after upstream MFA: %v", err)
	}
	if _, err := s.BindTrustedProviderMFAEvidence(ctx, "members", user.ID, digest, accountManagementMFAClientID, accountManagementMFAPurpose, 1); err != nil {
		t.Fatal(err)
	}
	if options, ceremony, _, err := s.BeginWebAuthnRegistration(ctx, "members", user, "First local key", digest); err != nil || options == nil || ceremony == "" {
		t.Fatalf("verified upstream management proof could not enroll: %v", err)
	}
	// A rejected provider assertion must not irreversibly mark an account as
	// enrolled. Withdraw current trust before attempting another source event.
	other, err := s.Register(ctx, "members", RegistrationInput{Identifier: "unverified-mfa@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Unverified"}})
	if err != nil {
		t.Fatal(err)
	}
	otherLogin, err := s.Authenticate(ctx, "members", other.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	otherDigest, _ := tokenDigest(otherLogin.Token)
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "withdraw-enrollment-trust", SQL: `UPDATE login_collection_definitions SET trusted_mfa_provider_ids_json='[]' WHERE id='members'`}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordTrustedProviderMFASourceEvent(ctx, "members", other.ID, otherDigest, "google", snapshot, now, 1); err == nil {
		t.Fatal("untrusted upstream source was accepted")
	}
	state, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT ever_enrolled FROM login_collection_mfa_lifecycle WHERE collection_id='members' AND user_id=?`, Args: []any{other.ID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(state.Rows) != 1 || state.Rows[0][0] != int64(0) {
		t.Fatalf("rejected source latched enrollment: %v err=%v", state.Rows, err)
	}
}
