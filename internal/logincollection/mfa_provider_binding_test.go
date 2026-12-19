package logincollection

import (
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

// The callback verification boundary supplies this non-secret snapshot. This
// test checks binding and lifetime; OIDC protocol tests check the signature.
func TestTrustedProviderSourceBindsWithoutRenewingVerification(t *testing.T) {
	s, ctx := testStore(t)
	def := emailCollection()
	def.ProviderIDs = []string{"google"}
	def.TrustedMFAProviderIDs = []string{"google"}
	if _, err := s.CreateDefinition(ctx, def, allowAll()); err != nil {
		t.Fatal(err)
	}
	u, err := s.Register(ctx, "members", RegistrationInput{Identifier: "upstream@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Upstream"}})
	if err != nil {
		t.Fatal(err)
	}
	login, err := s.Authenticate(ctx, "members", u.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := tokenDigest(login.Token)
	original := s.now().UTC().Truncate(time.Millisecond)
	now := original
	s.now = func() time.Time { return now }
	snapshot := `{"provider_id":"google","provider_source":"static","runtime_version":"static","issuer":"https://idp.example.test","client_id":"client","mfa_claim_path":"amr","mfa_claim_value":"mfa"}`
	event, err := s.RecordTrustedProviderMFASourceEvent(ctx, "members", u.ID, digest, "google", snapshot, original, 1)
	if err != nil {
		t.Fatal(err)
	}
	now = original.Add(time.Minute)
	proof, err := s.CurrentMFAAuthentication(ctx, "members", u.ID, digest, "device-client", "device_approve", 1)
	if err != nil {
		t.Fatal(err)
	}
	if !proof.VerifiedAt.Equal(event.VerifiedAt) || !proof.ExpiresAt.Equal(event.ExpiresAt) {
		t.Fatalf("binding renewed assurance: event=%+v proof=%+v", event, proof)
	}
	if valid, err := s.MFAEvidenceValid(ctx, "members", u.ID, digest, "another-client", "device_approve", 1); err != nil || valid {
		t.Fatalf("proof leaked client binding: valid=%v err=%v", valid, err)
	}
	if valid, err := s.MFAEvidenceValid(ctx, "members", u.ID, digest, "device-client", "oidc_authorize", 1); err != nil || valid {
		t.Fatalf("proof leaked purpose: valid=%v err=%v", valid, err)
	}
	// A second real upstream authentication on the same browser session must
	// select one current event, not fail the guarded INSERT with two rows.
	now = original.Add(90 * time.Second)
	reauthenticated, err := s.RecordTrustedProviderMFASourceEvent(ctx, "members", u.ID, digest, "google", snapshot, now, 1)
	if err != nil {
		t.Fatal(err)
	}
	management, err := s.BindTrustedProviderMFAEvidence(ctx, "members", u.ID, digest, accountManagementMFAClientID, accountManagementMFAPurpose, 1)
	if err != nil || !management.VerifiedAt.Equal(reauthenticated.VerifiedAt) || !management.ExpiresAt.Equal(reauthenticated.ExpiresAt) {
		t.Fatalf("repeated upstream authentication binding=%+v err=%v", management, err)
	}
	now = reauthenticated.ExpiresAt.Add(time.Millisecond)
	if _, err := s.CurrentMFAAuthentication(ctx, "members", u.ID, digest, "new-client", "device_approve", 1); err == nil {
		t.Fatal("expired source event minted fresh proof")
	}
	now = original.Add(time.Minute)
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "withdraw-provider-trust", SQL: `UPDATE login_collection_definitions SET trusted_mfa_provider_ids_json='[]' WHERE id='members'`}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CurrentMFAAuthentication(ctx, "members", u.ID, digest, "device-client", "device_approve", 1); err == nil {
		t.Fatal("withdrawn trust retained assurance")
	}
}
