package oauth

import (
	"context"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/ory/fosite"
)

func TestExchangeAncestryRejectsMalformedParentReference(t *testing.T) {
	t.Parallel()
	server := oauthTestServer(t, oauthTestDB(t), randomSecret(t))
	request := fosite.NewRequest()
	request.Client = server.store.client
	request.Session = &fosite.DefaultSession{Subject: "subject", Extra: map[string]any{exchangeParentSourceExtra: 42}}
	if err := server.store.validateExchangeAncestry(context.Background(), request); err == nil {
		t.Fatal("malformed parent signature accepted")
	}
}

func TestExchangeAncestryRejectsMissingParent(t *testing.T) {
	t.Parallel()
	server := oauthTestServer(t, oauthTestDB(t), randomSecret(t))
	request := fosite.NewRequest()
	request.Client = server.store.client
	request.Session = &fosite.DefaultSession{Subject: "subject", Extra: map[string]any{exchangeParentSourceExtra: "missing-parent"}}
	if err := server.store.validateExchangeAncestry(context.Background(), request); err == nil {
		t.Fatal("missing parent accepted")
	}
}

func TestExchangeAncestryRejectsNestedRevokedActor(t *testing.T) {
	ctx := context.Background()
	db := oauthTestDB(t)
	server := oauthTestServer(t, db, randomSecret(t))
	seedOAuthUser(t, db, "subject")
	for _, token := range []struct {
		signature string
		extra     map[string]any
	}{
		{signature: "ancestry-actor"},
		{signature: "ancestry-source", extra: map[string]any{exchangeParentSourceExtra: "ancestry-actor"}},
		{signature: "ancestry-child", extra: map[string]any{exchangeParentSourceExtra: "ancestry-source", exchangeParentActorExtra: "ancestry-actor"}},
	} {
		storeAncestryRequest(t, server, token.signature, server.store.client, "subject", token.extra)
	}
	child := loadAncestryRequest(t, server, "ancestry-child")
	if err := server.store.validateTokenAccounts(ctx, child); err != nil {
		t.Fatalf("valid nested source and actor ancestry rejected: %v", err)
	}
	if err := server.store.DeleteAccessTokenSession(ctx, "ancestry-actor"); err != nil {
		t.Fatal(err)
	}
	if err := server.store.validateTokenAccounts(ctx, child); err == nil {
		t.Fatal("nested revoked actor retained child token")
	}
}

func TestExchangeAncestryRejectsPersistedCycle(t *testing.T) {
	ctx := context.Background()
	db := oauthTestDB(t)
	server := oauthTestServer(t, db, randomSecret(t))
	seedOAuthUser(t, db, "subject")
	storeAncestryRequest(t, server, "ancestry-cycle-a", server.store.client, "subject", map[string]any{exchangeParentSourceExtra: "ancestry-cycle-b"})
	storeAncestryRequest(t, server, "ancestry-cycle-b", server.store.client, "subject", map[string]any{exchangeParentActorExtra: "ancestry-cycle-a", exchangeParentSourceExtra: "ancestry-cycle-a"})
	if err := server.store.validateTokenAccounts(ctx, loadAncestryRequest(t, server, "ancestry-cycle-a")); err == nil {
		t.Fatal("cyclic ancestry accepted")
	}
}

func TestExchangeAncestryRevalidatesServiceTableParents(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, db *rhiza.DB)
	}{
		{
			name: "MFA epoch",
			mutate: func(t *testing.T, db *rhiza.DB) {
				t.Helper()
				if _, err := storage.Execute(t.Context(), db, rhiza.ExecuteRequest{RequestID: "ancestry-table-mfa-epoch", SQL: `UPDATE login_collection_mfa_lifecycle SET epoch=epoch+1 WHERE collection_id='members' AND user_id='member-1'`}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "client table rebind",
			mutate: func(t *testing.T, db *rhiza.DB) {
				t.Helper()
				if _, err := storage.Execute(t.Context(), db, rhiza.ExecuteRequest{RequestID: "ancestry-table-client-rebind", SQL: `UPDATE managed_oauth_clients SET revision=2,metadata_json='{"user_table_id":"other"}' WHERE id='table-client'`}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "client generation",
			mutate: func(t *testing.T, db *rhiza.DB) {
				t.Helper()
				if _, err := storage.Execute(t.Context(), db, rhiza.ExecuteRequest{RequestID: "ancestry-table-client-generation", SQL: `UPDATE managed_oauth_clients SET generation='generation-2',revision=2 WHERE id='table-client'`}); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			db := oauthTestDB(t)
			server := oauthTestServer(t, db, randomSecret(t))
			server.store.managedClients = clients.NewStore(db, nil)
			parentClient, parentSID := seedAncestryServiceTableParent(t, db)
			storeAncestryRequest(t, server, "ancestry-table-parent", parentClient, UserTableSubject("members", "member-1"), map[string]any{oidcSessionIDExtra: parentSID})
			if err := server.store.validateTokenAccounts(ctx, loadAncestryRequest(t, server, "ancestry-table-parent")); err != nil {
				t.Fatalf("valid table parent rejected: %v", err)
			}
			seedOAuthUser(t, db, "subject")
			storeAncestryRequest(t, server, "ancestry-table-child", server.store.client, "subject", map[string]any{exchangeParentSourceExtra: "ancestry-table-parent"})
			child := loadAncestryRequest(t, server, "ancestry-table-child")
			if err := server.store.validateTokenAccounts(ctx, child); err != nil {
				t.Fatalf("valid table parent rejected: %v", err)
			}
			tc.mutate(t, db)
			rows, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT (SELECT COUNT(*) FROM oauth_access_tokens WHERE signature='ancestry-table-parent'),(SELECT COUNT(*) FROM oauth_token_requests WHERE signature='ancestry-table-parent')`, Consistency: rhiza.ConsistencyLinearizable})
			if err != nil || len(rows.Rows) != 1 || len(rows.Rows[0]) != 2 || rows.Rows[0][0] != int64(1) || rows.Rows[0][1] != int64(1) {
				t.Fatalf("parent artifacts rows=%v err=%v", rows.Rows, err)
			}
			if err := server.store.validateTokenAccounts(ctx, child); err == nil {
				t.Fatal("changed service-table parent retained child token")
			}
		})
	}
}

func storeAncestryRequest(t *testing.T, server *Server, signature string, client fosite.Client, subject string, extra map[string]any) {
	t.Helper()
	request := fosite.NewRequest()
	request.ID, request.Client, request.RequestedAt = signature, client, time.Now().UTC()
	request.RequestedScope, request.GrantedScope = fosite.Arguments{"goauthy.read"}, fosite.Arguments{"goauthy.read"}
	request.Session = &fosite.DefaultSession{Subject: subject, Extra: extra}
	request.Session.SetExpiresAt(fosite.AccessToken, time.Now().UTC().Add(time.Hour))
	if err := server.store.CreateAccessTokenSession(t.Context(), signature, request); err != nil {
		t.Fatalf("store %s: %v", signature, err)
	}
}

func loadAncestryRequest(t *testing.T, server *Server, signature string) fosite.Requester {
	t.Helper()
	request, err := server.store.GetAccessTokenSession(t.Context(), signature, &fosite.DefaultSession{})
	if err != nil {
		t.Fatalf("load %s: %v", signature, err)
	}
	return request
}

func seedAncestryServiceTableParent(t *testing.T, db *rhiza.DB) (*clients.Client, string) {
	t.Helper()
	now := time.Now().UTC()
	source, sid, proof := oidcTestSessionID(91), oidcTestSessionID(92), oidcTestSessionID(93)
	if _, err := storage.Execute(t.Context(), db, rhiza.ExecuteRequest{RequestID: "ancestry-table-parent-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,fields_json,revision,enabled,created_at_unix_ms,updated_at_unix_ms,oidc_enabled,force_mfa) VALUES('members','Members','email',0,'["password","passkey"]','[]','[]',1,1,0,0,1,1)`},
		{SQL: `INSERT INTO login_collection_users(id,collection_id,identifier,password_phc,fields_json,created_at_unix_ms,updated_at_unix_ms) VALUES('member-1','members','member@example.test','phc','{}',0,0)`},
		{SQL: `INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method) VALUES(?,'members','member-1',?,?,'password')`, Args: []any{source, now.Add(-time.Minute).UnixMilli(), now.Add(time.Hour).UnixMilli()}},
		{SQL: `INSERT INTO managed_oauth_clients(id,generation,revision,enabled,deleted,metadata_json,force_mfa) VALUES('table-client','generation-1',1,1,0,'{"user_table_id":"members"}',1)`},
		{SQL: `INSERT INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,updated_at_unix_ms) VALUES('members','member-1',1,1,0)`},
		{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch,source) VALUES(?,'members','member-1',?,'table-client','oidc_authorize',1,?,?,1,'webauthn')`, Args: []any{proof, source, now.UnixMilli(), now.Add(time.Hour).UnixMilli()}},
		{SQL: `INSERT INTO user_table_oidc_sessions(sid,client_id,table_id,user_id,source_session_digest,expires_at_unix_ms,mfa_proof_digest,mfa_purpose,authenticated_at_unix_ms) VALUES(?,'table-client','members','member-1',?,?,?,'oidc_authorize',?)`, Args: []any{sid, source, now.Add(time.Hour).UnixMilli(), proof, now.UnixMilli()}},
	}}); err != nil {
		t.Fatal(err)
	}
	return &clients.Client{ID: "table-client", Generation: "generation-1", Revision: 1, Enabled: true, ForceMFA: true, UserTableID: "members"}, sid
}
