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

func TestTableResourceAuthorityFencesAccountSessionClientAndMembership(t *testing.T) {
	for name, mutation := range map[string]string{
		"session revoked":    `UPDATE login_collection_sessions SET revoked_at_unix_ms=1`,
		"account disabled":   `UPDATE login_collection_users SET disabled=1`,
		"client rebound":     `UPDATE managed_oauth_clients SET metadata_json='{"user_table_id":"other"}'`,
		"membership changed": `INSERT INTO user_table_rbac_principal_versions(table_id,user_id,revision,updated_at_unix_ms) VALUES('members','member-1',2,0)`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			db := oauthTestDB(t)
			server := oauthTestServer(t, db, randomSecret(t))
			now := time.Now().UTC()
			sid, source := oidcTestSessionID(80), oidcTestSessionID(81)
			subject := UserTableSubject("members", "member-1")
			_, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "table-resource-fixture", Statements: []rhiza.SQLStatement{
				{SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,fields_json,revision,enabled,created_at_unix_ms,updated_at_unix_ms,oidc_enabled) VALUES('members','Members','email',0,'["password"]','[]','[]',1,1,0,0,1)`},
				{SQL: `INSERT INTO login_collection_users(collection_id,id,identifier,password_phc,fields_json,created_at_unix_ms,updated_at_unix_ms) VALUES('members','member-1','member@example.test','phc','{}',0,0)`},
				{SQL: `INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method) VALUES(?,'members','member-1',?,?,'password')`, Args: []any{source, now.UnixMilli(), now.Add(time.Hour).UnixMilli()}},
				{SQL: `INSERT INTO user_table_oidc_sessions(sid,client_id,table_id,user_id,expires_at_unix_ms,source_session_digest) VALUES(?,'table-client','members','member-1',?,?)`, Args: []any{sid, now.Add(time.Hour).UnixMilli(), source}},
				{SQL: `INSERT INTO managed_oauth_clients(id,generation,revision,enabled,deleted,metadata_json,force_mfa) VALUES('table-client','generation-1',1,1,0,'{"user_table_id":"members"}',0)`},
				{SQL: `INSERT INTO oauth_access_tokens(signature,request_id,client_id,requested_at_unix_ms,expires_at_unix_ms,requested_scopes,granted_scopes,requested_audience,granted_audience) VALUES('signature','request','table-client',0,?,'[]','["goauthy.connections.read"]','[]','["https://resource.example.test/api"]')`, Args: []any{now.Add(time.Hour).UnixMilli()}},
				{SQL: `INSERT INTO oauth_token_requests(signature,request_json) VALUES('signature',json_object('subject',?,'extra',json_object('goauthy_oidc_session_id',?)))`, Args: []any{subject, sid}},
			}})
			if err != nil {
				t.Fatal(err)
			}
			request := fosite.NewRequest()
			request.Client = &clients.Client{ID: "table-client", Generation: "generation-1", Revision: 1, Enabled: true, UserTableID: "members"}
			request.Session = &fosite.DefaultSession{Subject: subject, Extra: map[string]any{oidcSessionIDExtra: sid}}
			authority, err := server.tableResourceAuthority(ctx, request, "signature", "goauthy.connections.read", resourceAuthorizationAudience, nil)
			if err != nil {
				t.Fatal(err)
			}
			assertGuard := func(want int) {
				t.Helper()
				sql, args := authority()
				result, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT 1 WHERE " + sql, Args: args, Consistency: rhiza.ConsistencyLinearizable})
				if err != nil || len(result.Rows) != want {
					t.Fatalf("guard rows=%v err=%v", result.Rows, err)
				}
			}
			assertGuard(1)
			if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "table-resource-mutation", SQL: mutation}); err != nil {
				t.Fatal(err)
			}
			assertGuard(0)
		})
	}
}
