package oauth

import (
	"errors"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/loginpolicy"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/ory/fosite"
)

func TestTablePasswordCommitRejectsConcurrentLockdown(t *testing.T) {
	ctx := t.Context()
	db := oauthTestDB(t)
	server := oauthTestServer(t, db, randomSecret(t))
	now := time.Now().UTC().Truncate(time.Millisecond)
	source, sid := oidcTestSessionID(110), oidcTestSessionID(111)
	subject := UserTableSubject("members", "account")
	_, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "table-password-lockdown-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,fields_json,revision,enabled,created_at_unix_ms,updated_at_unix_ms,oidc_enabled) VALUES('members','Members','email',0,'["password"]','[]','[]',1,1,0,0,1)`},
		{SQL: `INSERT INTO login_collection_users(collection_id,id,identifier,password_phc,fields_json,created_at_unix_ms,updated_at_unix_ms) VALUES('members','account','account@example.test','phc','{}',0,0)`},
		{SQL: `INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method) VALUES(?,'members','account',?,?,'password')`, Args: []any{source, now.UnixMilli(), now.Add(time.Hour).UnixMilli()}},
		{SQL: `INSERT INTO user_table_oidc_sessions(sid,client_id,table_id,user_id,expires_at_unix_ms,source_session_digest) VALUES(?,'table-client','members','account',?,?)`, Args: []any{sid, now.Add(time.Hour).UnixMilli(), source}},
		{SQL: `INSERT INTO managed_oauth_clients(id,generation,revision,enabled,deleted,metadata_json,force_mfa) VALUES('table-client','generation',1,1,0,'{"user_table_id":"members"}',0)`},
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, err = server.store.bindUserTableIssuance(ctx, subject, sid, "table-client")
	if err != nil {
		t.Fatal(err)
	}
	ctx, err = server.store.beginUserTablePasswordTX(ctx, subject, loginpolicy.AccountStuffingDigest(tablePasswordAccountID("members", "account@example.test")))
	if err != nil {
		t.Fatal(err)
	}
	request := fosite.NewAccessRequest(&fosite.DefaultSession{Subject: subject, Extra: map[string]any{oidcSessionIDExtra: sid}})
	request.Client = &clients.Client{ID: "table-client", Generation: "generation", Revision: 1, Enabled: true, UserTableID: "members", GrantTypes: []string{"password"}, Scopes: []string{"openid"}}
	request.Session.SetExpiresAt(fosite.AccessToken, now.Add(time.Hour))
	request.GrantScope("openid")
	if err := server.store.CreateAccessTokenSession(ctx, "table-password-lockdown-artifact", request); err != nil {
		t.Fatal(err)
	}
	if err := loginpolicy.NewLockdownStore(db).SetLockdown(ctx, true, "concurrent lockdown", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := server.store.Commit(ctx); !errors.Is(err, fosite.ErrSerializationFailure) {
		t.Fatalf("table password committed after lockdown: %v", err)
	}
	rows, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT (SELECT COUNT(*) FROM oauth_access_tokens),(SELECT COUNT(*) FROM oauth_token_requests),(SELECT COUNT(*) FROM oidc_session_clients)`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(rows.Rows) != 1 || rows.Rows[0][0] != int64(0) || rows.Rows[0][1] != int64(0) || rows.Rows[0][2] != int64(0) {
		t.Fatalf("locked issuance wrote artifacts: %v err=%v", rows.Rows, err)
	}
}
