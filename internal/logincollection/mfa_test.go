package logincollection

import (
	"errors"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestMFAEvidenceIsBoundToSessionClientPurposeAndRevision(t *testing.T) {
	s, ctx := testStore(t)
	if _, err := s.CreateDefinition(ctx, emailCollection(), allowAll()); err != nil {
		t.Fatal(err)
	}
	u, err := s.Register(ctx, "members", RegistrationInput{Identifier: "alice@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Alice"}})
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.Authenticate(ctx, "members", u.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := tokenDigest(session.Token)
	if err != nil {
		t.Fatal(err)
	}
	proof, proofDigest, err := newToken()
	if err != nil || proof == "" {
		t.Fatal(err)
	}
	now := s.now().UTC()
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "seed-table-mfa-evidence", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,updated_at_unix_ms) VALUES(?,?,1,1,?)`, Args: []any{"members", u.ID, now.UnixMilli()}},
		{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch) VALUES(?,?,?,?,?,?,?,?,?,1)`, Args: []any{proofDigest, "members", u.ID, digest, "client-a", "oidc_authorize", int64(1), now.UnixMilli(), now.Add(time.Minute).UnixMilli()}},
	}}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name            string
		client, purpose string
		revision        int64
		want            bool
	}{
		{"exact binding", "client-a", "oidc_authorize", 1, true},
		{"other client", "client-b", "oidc_authorize", 1, false},
		{"other purpose", "client-a", "device_approve", 1, false},
		{"other revision", "client-a", "oidc_authorize", 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.MFAEvidenceValid(ctx, "members", u.ID, digest, tc.client, tc.purpose, tc.revision)
			if err != nil || got != tc.want {
				t.Fatalf("valid=%t err=%v want=%t", got, err, tc.want)
			}
		})
	}
	if _, err := s.MFAEvidenceValid(ctx, "members", u.ID, digest, "", "oidc_authorize", 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty client error=%v", err)
	}
}

func TestAdminResetUserMFARevokesEvidenceAndCreatesBoundedRecovery(t *testing.T) {
	s, ctx := testStore(t)
	if _, err := s.CreateDefinition(ctx, emailCollection(), allowAll()); err != nil {
		t.Fatal(err)
	}
	u, err := s.Register(ctx, "members", RegistrationInput{Identifier: "reset@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Reset"}})
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.Authenticate(ctx, "members", u.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := tokenDigest(session.Token)
	if err != nil {
		t.Fatal(err)
	}
	_, proofDigest, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	now := s.now().UTC()
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "seed-reset-mfa", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,updated_at_unix_ms) VALUES(?,?,3,1,?)`, Args: []any{"members", u.ID, now.UnixMilli()}},
		{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch) VALUES(?,?,?,?,?,?,?,?,?,3)`, Args: []any{proofDigest, "members", u.ID, digest, "client-a", "oidc_authorize", int64(1), now.UnixMilli(), now.Add(time.Minute).UnixMilli()}},
	}}); err != nil {
		t.Fatal(err)
	}
	status, err := s.AdminResetUserMFA(ctx, "members", u.ID, allowAll())
	if err != nil {
		t.Fatal(err)
	}
	if !status.EverEnrolled || len(status.Factors) != 0 || !status.RecoveryUntil.After(now) || status.RecoveryUntil.After(now.Add(tableMFARecoveryTTL+time.Second)) {
		t.Fatalf("reset status=%+v", status)
	}
	if valid, err := s.MFAEvidenceValid(ctx, "members", u.ID, digest, "client-a", "oidc_authorize", 1); err != nil || valid {
		t.Fatalf("reset evidence valid=%t err=%v", valid, err)
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT epoch,ever_enrolled,recovery_pending,recovery_until_unix_ms FROM login_collection_mfa_lifecycle WHERE collection_id=? AND user_id=?", Args: []any{"members", u.ID}})
	if err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 4 || result.Rows[0][0] != int64(4) || result.Rows[0][1] != int64(1) || result.Rows[0][2] != int64(1) {
		t.Fatalf("lifecycle=%v err=%v", result.Rows, err)
	}
}

func TestDefinitionRejectsUnselectedTrustedMFAProvider(t *testing.T) {
	in := emailCollection()
	in.TrustedMFAProviderIDs = []string{"google"}
	if _, err := validateDefinition(in, true); !errors.Is(err, ErrInvalid) {
		t.Fatalf("validate error=%v, want invalid", err)
	}
	in.ProviderIDs = []string{"google"}
	if _, err := validateDefinition(in, true); err != nil {
		t.Fatalf("explicit trusted provider rejected: %v", err)
	}
}

func TestAccountManagementEvidenceIsSessionBound(t *testing.T) {
	s, ctx := testStore(t)
	if _, err := s.CreateDefinition(ctx, emailCollection(), allowAll()); err != nil {
		t.Fatal(err)
	}
	u, err := s.Register(ctx, "members", RegistrationInput{Identifier: "two-sessions@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Two sessions"}})
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.Authenticate(ctx, "members", u.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Authenticate(ctx, "members", u.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	firstDigest, _ := tokenDigest(first.Token)
	secondDigest, _ := tokenDigest(second.Token)
	_, proofDigest, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	now := s.now().UTC()
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "seed-management-session-evidence", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,updated_at_unix_ms) VALUES(?,?,1,1,?)`, Args: []any{"members", u.ID, now.UnixMilli()}},
		{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch) VALUES(?,?,?,?,?,?,?,?,?,1)`, Args: []any{proofDigest, "members", u.ID, firstDigest, accountManagementMFAClientID, accountManagementMFAPurpose, int64(1), now.UnixMilli(), now.Add(time.Minute).UnixMilli()}},
	}}); err != nil {
		t.Fatal(err)
	}
	if valid, err := s.MFAEvidenceValid(ctx, "members", u.ID, firstDigest, accountManagementMFAClientID, accountManagementMFAPurpose, 1); err != nil || !valid {
		t.Fatalf("first session valid=%t err=%v", valid, err)
	}
	if valid, err := s.MFAEvidenceValid(ctx, "members", u.ID, secondDigest, accountManagementMFAClientID, accountManagementMFAPurpose, 1); err != nil || valid {
		t.Fatalf("second session inherited management MFA: valid=%t err=%v", valid, err)
	}
}

func TestForceMFADirectSessionRequiresCapturedProofButOutlivesFreshWindow(t *testing.T) {
	s, ctx := testStore(t)
	definition := emailCollection()
	definition.ForceMFA = true
	definition.ProviderIDs = []string{"google"}
	definition.TrustedMFAProviderIDs = []string{"google"}
	if _, err := s.CreateDefinition(ctx, definition, allowAll()); err != nil {
		t.Fatal(err)
	}
	u, err := s.Register(ctx, "members", RegistrationInput{Identifier: "pending@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Pending"}})
	if err != nil {
		t.Fatal(err)
	}
	login, err := s.Authenticate(ctx, "members", u.Identifier, "X7!cobalt-river")
	if err != nil || !login.PendingMFA {
		t.Fatalf("pending login=%+v err=%v", login, err)
	}
	if _, err := s.UserForToken(ctx, "members", login.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("pending session authorized regular API: %v", err)
	}
	_, digest, err := s.PendingDirectSessionUser(ctx, "members", login.Token)
	if err != nil {
		t.Fatalf("pending session unavailable to setup: %v", err)
	}
	proof, proofDigest, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "seed-direct-mfa", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,updated_at_unix_ms) VALUES(?,?,1,1,?)`, Args: []any{"members", u.ID, now.UnixMilli()}},
		{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch) VALUES(?,?,?,?,?,?,?,?,?,1)`, Args: []any{proofDigest, "members", u.ID, digest, directSessionMFAClientID, directSessionMFAPurpose, int64(1), now.UnixMilli(), now.Add(tableMFAEvidenceTTL).UnixMilli()}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.ActivateDirectSessionMFA(ctx, "members", u.ID, digest, proof, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserForToken(ctx, "members", login.Token); err != nil {
		t.Fatalf("activated session rejected: %v", err)
	}
	advanced := now.Add(tableMFAEvidenceTTL + time.Minute)
	s.now = func() time.Time { return advanced }
	if _, err := s.UserForToken(ctx, "members", login.Token); err != nil {
		t.Fatalf("captured session forced fresh MFA: %v", err)
	}
	assurance, err := s.DirectSessionMFAAuthentication(ctx, "members", u.ID, digest)
	if err != nil || !assurance.VerifiedAt.Equal(now) {
		t.Fatalf("captured assurance=%+v err=%v", assurance, err)
	}
}

func TestTrustedProviderManagementProofAllowsSensitiveChange(t *testing.T) {
	s, ctx := testStore(t)
	definition := emailCollection()
	definition.ProviderIDs = []string{"google"}
	definition.TrustedMFAProviderIDs = []string{"google"}
	if _, err := s.CreateDefinition(ctx, definition, allowAll()); err != nil {
		t.Fatal(err)
	}
	u, err := s.Register(ctx, "members", RegistrationInput{Identifier: "provider-proof@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Provider proof"}})
	if err != nil {
		t.Fatal(err)
	}
	login, err := s.Authenticate(ctx, "members", u.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := tokenDigest(login.Token)
	_, proofDigest, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	now := s.now().UTC()
	snapshot := `{"provider_id":"google","provider_source":"static","runtime_version":"static","issuer":"https://idp.example.test","client_id":"client","mfa_claim_path":"amr","mfa_claim_value":"mfa"}`
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "seed-provider-management", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,updated_at_unix_ms) VALUES(?,?,1,1,?)`, Args: []any{"members", u.ID, now.UnixMilli()}},
		{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch,source,provider_id,provider_snapshot_json) VALUES(?,?,?,?,?,?,?,?,?,1,'upstream_provider','google',?)`, Args: []any{proofDigest, "members", u.ID, digest, accountManagementMFAClientID, accountManagementMFAPurpose, int64(1), now.UnixMilli(), now.Add(time.Minute).UnixMilli(), snapshot}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.ChangePassword(ctx, "members", u.ID, digest, "X7!cobalt-river", "X8!copper-river"); err != nil {
		t.Fatalf("provider management proof rejected: %v", err)
	}
}

func TestDeleteWebAuthnCredentialRetainsLastLocalFactor(t *testing.T) {
	s, ctx := testStore(t)
	definition := emailCollection()
	if _, err := s.CreateDefinition(ctx, definition, allowAll()); err != nil {
		t.Fatal(err)
	}
	u, err := s.Register(ctx, "members", RegistrationInput{Identifier: "last-factor@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Last factor"}})
	if err != nil {
		t.Fatal(err)
	}
	login, err := s.Authenticate(ctx, "members", u.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := tokenDigest(login.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.grantReauth(ctx, "members", u.ID, digest); err != nil {
		t.Fatal(err)
	}
	_, proofDigest, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	now := s.now().UTC()
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "seed-last-factor-management-proof", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_webauthn_credentials(collection_id,user_id,credential_id,name,credential_json,sign_count,user_verified,credential_version,registered_at_unix_ms,last_used_at_unix_ms) VALUES(?,?,?,?,?,0,1,0,?,?)`, Args: []any{"members", u.ID, "credential-one", "First passkey", "sealed", now.UnixMilli(), now.UnixMilli()}},
		{SQL: `INSERT INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,updated_at_unix_ms) VALUES(?,?,1,1,?)`, Args: []any{"members", u.ID, now.UnixMilli()}},
		{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch) VALUES(?,?,?,?,?,?,?,?,?,1)`, Args: []any{proofDigest, "members", u.ID, digest, accountManagementMFAClientID, accountManagementMFAPurpose, int64(1), now.UnixMilli(), now.Add(time.Minute).UnixMilli()}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteWebAuthnCredential(ctx, "members", u.ID, "First passkey", digest); !errors.Is(err, ErrConflict) {
		t.Fatalf("last factor deletion error=%v, want conflict", err)
	}
	state, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT (SELECT COUNT(*) FROM login_collection_webauthn_credentials WHERE collection_id=? AND user_id=?), epoch FROM login_collection_mfa_lifecycle WHERE collection_id=? AND user_id=?`, Args: []any{"members", u.ID, "members", u.ID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(state.Rows) != 1 || state.Rows[0][0] != int64(1) || state.Rows[0][1] != int64(1) {
		t.Fatalf("last-factor deletion changed state=%v err=%v", state.Rows, err)
	}
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "seed-second-factor", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_webauthn_credentials(collection_id,user_id,credential_id,name,credential_json,sign_count,user_verified,credential_version,registered_at_unix_ms,last_used_at_unix_ms) VALUES(?,?,?,?,?,0,1,0,?,?)`, Args: []any{"members", u.ID, "credential-two", "Second passkey", "sealed", now.UnixMilli(), now.UnixMilli()}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteWebAuthnCredential(ctx, "members", u.ID, "First passkey", digest); err != nil {
		t.Fatalf("one of two local factors could not be deleted: %v", err)
	}
	remaining, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT name FROM login_collection_webauthn_credentials WHERE collection_id=? AND user_id=?`, Args: []any{"members", u.ID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(remaining.Rows) != 1 || remaining.Rows[0][0] != "Second passkey" {
		t.Fatalf("remaining factors=%v err=%v", remaining.Rows, err)
	}
	definition.ProviderIDs = []string{"google"}
	definition.TrustedMFAProviderIDs = []string{"google"}
	updated, err := s.UpdateDefinition(ctx, "members", 1, definition, allowAll())
	if err != nil || updated.Revision != 2 {
		t.Fatalf("enable trusted provider definition=%+v err=%v", updated, err)
	}
	if err := s.grantReauth(ctx, "members", u.ID, digest); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteWebAuthnCredential(ctx, "members", u.ID, "Second passkey", digest); !errors.Is(err, ErrConflict) {
		t.Fatalf("configured provider bypassed last-factor protection: %v", err)
	}
	if err := s.grantReauth(ctx, "members", u.ID, digest); err != nil {
		t.Fatal(err)
	}
	snapshot := `{"provider_id":"google","provider_source":"static","runtime_version":"static","issuer":"https://idp.example.test","client_id":"client","mfa_claim_path":"amr","mfa_claim_value":"mfa"}`
	if _, err := s.RecordTrustedProviderMFASourceEvent(ctx, "members", u.ID, digest, "google", snapshot, now, updated.Revision); err != nil {
		t.Fatalf("record trusted provider proof: %v", err)
	}
	if _, err := s.BindTrustedProviderMFAEvidence(ctx, "members", u.ID, digest, accountManagementMFAClientID, accountManagementMFAPurpose, updated.Revision); err != nil {
		t.Fatalf("bind trusted provider management proof: %v", err)
	}
	if err := s.DeleteWebAuthnCredential(ctx, "members", u.ID, "Second passkey", digest); err != nil {
		t.Fatalf("fresh trusted provider proof could not remove final local factor: %v", err)
	}
	finalState, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT (SELECT COUNT(*) FROM login_collection_webauthn_credentials WHERE collection_id=? AND user_id=?), epoch FROM login_collection_mfa_lifecycle WHERE collection_id=? AND user_id=?`, Args: []any{"members", u.ID, "members", u.ID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(finalState.Rows) != 1 || finalState.Rows[0][0] != int64(0) || finalState.Rows[0][1] != int64(3) {
		t.Fatalf("provider-authorized final deletion state=%v err=%v", finalState.Rows, err)
	}
}
