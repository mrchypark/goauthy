package oauth

import (
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestTableOIDCAssuranceCapturesExactProofAndExpiry(t *testing.T) {
	ctx := t.Context()
	db := oauthTestDB(t)
	server := oauthTestServer(t, db, randomSecret(t))
	now := time.Now().UTC().Truncate(time.Millisecond)
	source := oidcTestSessionID(51)
	proof := oidcTestSessionID(52)
	authenticated := now.Add(-10 * time.Second)
	deadline := now.Add(2 * time.Minute)
	_, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "table-assurance-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,fields_json,revision,enabled,created_at_unix_ms,updated_at_unix_ms,oidc_enabled,force_mfa) VALUES('members','Members','email',0,'["password","passkey"]','[]','[]',1,1,0,0,1,1)`},
		{SQL: `INSERT INTO login_collection_users(id,collection_id,identifier,password_phc,fields_json,created_at_unix_ms,updated_at_unix_ms) VALUES('member-1','members','member@example.test','phc','{}',0,0)`},
		{SQL: `INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method) VALUES(?,'members','member-1',?,?,'password')`, Args: []any{source, now.Add(-time.Hour).UnixMilli(), now.Add(time.Hour).UnixMilli()}},
		{SQL: `INSERT INTO managed_oauth_clients(id,generation,revision,enabled,deleted,metadata_json,force_mfa) VALUES('table-client','generation-1',1,1,0,'{"user_table_id":"members"}',0)`},
		{SQL: `INSERT INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,updated_at_unix_ms) VALUES('members','member-1',1,1,0)`},
		{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch) VALUES(?,'members','member-1',?,'table-client','oidc_authorize',1,?,?,1)`, Args: []any{proof, source, authenticated.UnixMilli(), deadline.UnixMilli()}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	client := &clients.Client{ID: "table-client", Generation: "generation-1", Revision: 1, Enabled: true, UserTableID: "members"}
	subject := UserTableSubject("members", "member-1")
	sid, err := server.createUserTableOIDCSessionFromSource(ctx, client, subject, "members", "member-1", source)
	if err != nil {
		t.Fatal(err)
	}
	assurance, err := server.userTableSessionAssurance(ctx, subject, sid, client.ID)
	if err != nil {
		t.Fatal(err)
	}
	if assurance.Method != oidcAuthMethodMFA || !assurance.AuthTime.Equal(authenticated) || !assurance.ExpiresAt.Equal(now.Add(time.Hour)) || assurance.ProofDigest != proof {
		t.Fatalf("assurance=%+v", assurance)
	}
	server.store.now = func() time.Time { return now.Add(3 * time.Minute) }
	if _, err := server.userTableSessionAssurance(ctx, subject, sid, client.ID); err != nil {
		t.Fatalf("authenticated session expired with freshness proof: %v", err)
	}
	reused, err := server.createUserTableOIDCSessionFromSource(ctx, client, subject, "members", "member-1", source)
	if err != nil {
		t.Fatal(err)
	}
	reuse, err := server.userTableSessionAssurance(ctx, subject, reused, client.ID)
	if err != nil || !reuse.AuthTime.Equal(authenticated) || !reuse.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("SSO renewed authentication metadata %+v err=%v", reuse, err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "table-assurance-exchange-client", SQL: `INSERT INTO managed_oauth_clients(id,generation,revision,enabled,deleted,metadata_json,force_mfa) VALUES('exchange-client','exchange-generation',1,1,0,'{"user_table_id":"members"}',1)`}); err != nil {
		t.Fatal(err)
	}
	target := &clients.Client{ID: "exchange-client", Generation: "exchange-generation", Revision: 1, Enabled: true, ForceMFA: true, UserTableID: "members"}
	exchanged, err := server.createExchangedUserTableOIDCSession(ctx, target, subject, sid, client.ID)
	if err != nil {
		t.Fatalf("exchange after freshness expiry: %v", err)
	}
	exchangeAssurance, err := server.userTableSessionAssurance(ctx, subject, exchanged, target.ID)
	if err != nil || exchangeAssurance.Method != oidcAuthMethodMFA || !exchangeAssurance.AuthTime.Equal(authenticated) || !exchangeAssurance.ExpiresAt.Equal(assurance.ExpiresAt) || exchangeAssurance.ProofDigest == proof || exchangeAssurance.Purpose != "token_exchange" {
		t.Fatalf("exchange assurance=%+v err=%v", exchangeAssurance, err)
	}
	if _, err := server.userTableSessionAssurance(ctx, subject, exchanged, client.ID); err == nil {
		t.Fatal("exchanged session accepted original client")
	}
	newer := oidcTestSessionID(53)
	_, err = storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "table-assurance-replace-proof", Statements: []rhiza.SQLStatement{
		{SQL: `DELETE FROM login_collection_mfa_evidence WHERE proof_digest=?`, Args: []any{proof}},
		{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch) VALUES(?,'members','member-1',?,'table-client','oidc_authorize',1,?,?,1)`, Args: []any{newer, source, now.UnixMilli(), now.Add(4 * time.Minute).UnixMilli()}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.userTableSessionAssurance(ctx, subject, sid, client.ID); err == nil {
		t.Fatal("new proof revived old source session")
	}
	renewed, err := server.createUserTableOIDCSessionFromSource(ctx, client, subject, "members", "member-1", source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.userTableSessionAssurance(ctx, subject, renewed, client.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "table-assurance-reset", SQL: `UPDATE login_collection_mfa_lifecycle SET epoch=2 WHERE collection_id='members' AND user_id='member-1'`}); err != nil {
		t.Fatal(err)
	}
	if _, err := server.userTableSessionAssurance(ctx, subject, exchanged, target.ID); err == nil {
		t.Fatal("reset retained exchanged MFA assurance")
	}
	if _, err := server.userTableSessionAssurance(ctx, subject, renewed, client.ID); err == nil {
		t.Fatal("reset left prior MFA source active")
	}
}
