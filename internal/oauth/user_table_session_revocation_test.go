package oauth

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/ory/fosite"
)

func TestUserTableSessionGuardRequiresActiveSourceSession(t *testing.T) {
	ctx := context.Background()
	db := oauthTestDB(t)
	server := oauthTestServer(t, db, randomSecret(t))
	now := time.Now().UTC()
	source, sid := oidcTestSessionID(21), oidcTestSessionID(22)
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "seed-user-table-source-guard", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO managed_oauth_clients(id,generation,revision,enabled,deleted,metadata_json,force_mfa) VALUES('client','generation',1,1,0,'{"user_table_id":"members"}',0)`},
		{SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,fields_json,revision,enabled,created_at_unix_ms,updated_at_unix_ms,oidc_enabled) VALUES('members','Members','email',0,'["password"]','[]','[]',1,1,0,0,1)`},
		{SQL: `INSERT INTO login_collection_users(collection_id,id,identifier,password_phc,fields_json,created_at_unix_ms,updated_at_unix_ms) VALUES('members','member-1','member@example.test','phc','{}',0,0)`},
		{SQL: `INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method) VALUES(?,'members','member-1',?,?, 'password')`, Args: []any{source, now.UnixMilli(), now.Add(time.Hour).UnixMilli()}},
		{SQL: `INSERT INTO user_table_oidc_sessions(sid,client_id,table_id,user_id,source_session_digest,expires_at_unix_ms) VALUES(?,'client','members','member-1',?,?)`, Args: []any{sid, source, now.Add(time.Hour).UnixMilli()}},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := server.store.bindUserTableIssuance(ctx, UserTableSubject("members", "member-1"), sid, "client"); err != nil {
		t.Fatalf("active source rejected: %v", err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "revoke-user-table-source", SQL: `UPDATE login_collection_sessions SET revoked_at_unix_ms=? WHERE token_digest=?`, Args: []any{now.UnixMilli(), source}}); err != nil {
		t.Fatal(err)
	}
	if _, err := server.store.bindUserTableIssuance(ctx, UserTableSubject("members", "member-1"), sid, "client"); err != fosite.ErrInvalidGrant {
		t.Fatalf("revoked source error=%v want invalid grant", err)
	}
}

func TestCreateUserTableOIDCSessionRequiresCurrentClientBinding(t *testing.T) {
	ctx := context.Background()
	db := oauthTestDB(t)
	server := oauthTestServer(t, db, randomSecret(t))
	now := time.Now().UTC()
	source := oidcTestSessionID(23)
	client := &clients.Client{ID: "table-client", Generation: "generation-1", Revision: 1, Enabled: true, UserTableID: "members"}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "seed-user-table-current-binding", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,fields_json,revision,enabled,created_at_unix_ms,updated_at_unix_ms,oidc_enabled) VALUES('members','Members','email',0,'["password"]','[]','[]',1,1,0,0,1)`},
		{SQL: `INSERT INTO login_collection_users(collection_id,id,identifier,password_phc,fields_json,created_at_unix_ms,updated_at_unix_ms) VALUES('members','member-1','member@example.test','phc','{}',0,0)`},
		{SQL: `INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method) VALUES(?,'members','member-1',?,?, 'password')`, Args: []any{source, now.UnixMilli(), now.Add(time.Hour).UnixMilli()}},
		{SQL: `INSERT INTO managed_oauth_clients(id,generation,revision,enabled,deleted,metadata_json,force_mfa) VALUES('table-client','generation-1',1,1,0,'{"user_table_id":"members"}',0)`},
	}}); err != nil {
		t.Fatal(err)
	}
	request := fosite.NewAuthorizeRequest()
	request.Client = client
	if _, err := server.createUserTableOIDCSession(ctx, request, UserTableSubject("members", "member-1"), &userTableAuthorization{tableID: "members", userID: "member-1", loginSID: source}); err != nil {
		t.Fatalf("current binding rejected: %v", err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rebind-user-table-client", SQL: `UPDATE managed_oauth_clients SET generation='generation-2',revision=2,metadata_json='{"user_table_id":"other"}' WHERE id='table-client'`}); err != nil {
		t.Fatal(err)
	}
	if _, err := server.createUserTableOIDCSession(ctx, request, UserTableSubject("members", "member-1"), &userTableAuthorization{tableID: "members", userID: "member-1", loginSID: source}); err == nil {
		t.Fatal("stale client binding created a table OIDC session")
	}
}

func TestUserTableSessionRevocationStatementsScopesAndRollsBack(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name, source, exclude string
		want                  []int64
	}{
		{name: "all", want: []int64{1, 1, 1}},
		{name: "one source", source: oidcTestSessionID(11), want: []int64{1, 0, 0}},
		{name: "exclude current source", exclude: oidcTestSessionID(11), want: []int64{0, 1, 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			db := oauthTestDB(t)
			seedUserTableRevocationRows(t, db, now)
			statements, err := UserTableSessionRevocationStatements("members", "member-1", test.source, test.exclude, now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "user-table-revoke-" + test.name, Statements: statements}); err != nil {
				t.Fatal(err)
			}
			rows, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT
				(SELECT COUNT(*) FROM user_table_oidc_sessions WHERE revoked_at_unix_ms IS NOT NULL AND sid=?),
				(SELECT COUNT(*) FROM user_table_oidc_sessions WHERE revoked_at_unix_ms IS NOT NULL AND sid=?),
				(SELECT COUNT(*) FROM user_table_oidc_sessions WHERE revoked_at_unix_ms IS NOT NULL AND sid=?),
				(SELECT COUNT(*) FROM oidc_backchannel_deliveries),
				(SELECT COUNT(*) FROM oauth_authorize_codes WHERE invalidated=1),
				(SELECT COUNT(*) FROM oauth_refresh_tokens WHERE active=0),
				(SELECT COUNT(*) FROM oauth_token_requests)`, Args: []any{oidcTestSessionID(1), oidcTestSessionID(2), oidcTestSessionID(3)}, Consistency: rhiza.ConsistencyLinearizable})
			if err != nil || len(rows.Rows) != 1 {
				t.Fatalf("revocation rows=%v err=%v", rows.Rows, err)
			}
			got := rows.Rows[0]
			for index, want := range test.want {
				if got[index] != want {
					t.Fatalf("revoked[%d]=%v want %d", index, got[index], want)
				}
			}
			count := test.want[0] + test.want[1] + test.want[2]
			for _, index := range []int{3, 4, 5} {
				if got[index] != count {
					t.Fatalf("artifact[%d]=%v want %d", index, got[index], count)
				}
			}
			if got[6] != int64(3)-count {
				t.Fatalf("remaining token requests=%v want %d", got[6], int64(3)-count)
			}
		})
	}

	t.Run("rollback", func(t *testing.T) {
		db := oauthTestDB(t)
		seedUserTableRevocationRows(t, db, now)
		if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "user-table-revoke-trigger", SQL: `CREATE TRIGGER abort_user_table_revoke BEFORE UPDATE ON user_table_oidc_sessions BEGIN SELECT RAISE(ABORT,'rollback'); END`}); err != nil {
			t.Fatal(err)
		}
		statements, err := UserTableSessionRevocationStatements("members", "member-1", "", "", now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "user-table-revoke-rollback", Statements: statements}); err == nil {
			t.Fatal("revocation unexpectedly committed")
		}
		rows, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT (SELECT COUNT(*) FROM oidc_backchannel_deliveries),(SELECT COUNT(*) FROM oauth_authorize_codes WHERE invalidated=1),(SELECT COUNT(*) FROM user_table_oidc_sessions WHERE revoked_at_unix_ms IS NOT NULL)`, Consistency: rhiza.ConsistencyLinearizable})
		if err != nil || len(rows.Rows) != 1 || fmt.Sprint(rows.Rows[0]) != "[0 0 0]" {
			t.Fatalf("rollback rows=%v err=%v", rows.Rows, err)
		}
	})
}

func seedUserTableRevocationRows(t *testing.T, db *rhiza.DB, now time.Time) {
	t.Helper()
	statements := make([]rhiza.SQLStatement, 0, 18)
	for index, source := range []string{oidcTestSessionID(11), oidcTestSessionID(12), oidcTestSessionID(13)} {
		sid := oidcTestSessionID(byte(index + 1))
		request := fmt.Sprintf(`{"extra":{"goauthy_oidc_session_id":%q}}`, sid)
		statements = append(statements,
			rhiza.SQLStatement{SQL: `INSERT INTO user_table_oidc_sessions(sid,client_id,table_id,user_id,source_session_digest,expires_at_unix_ms) VALUES(?,?,?,?,?,?)`, Args: []any{sid, fmt.Sprintf("client-%d", index), "members", "member-1", source, now.Add(time.Hour).UnixMilli()}},
			rhiza.SQLStatement{SQL: `INSERT INTO oidc_session_clients(sid,client_id,logout_uri,allow_private,allow_http,created_at_unix_ms) VALUES(?,?,?,0,0,?)`, Args: []any{sid, fmt.Sprintf("client-%d", index), "https://rp.example.test/logout", now.UnixMilli()}},
			rhiza.SQLStatement{SQL: `INSERT INTO oauth_authorize_codes(signature,request_json,expires_at_unix_ms) VALUES(?,?,?)`, Args: []any{fmt.Sprintf("code-%d", index), request, now.Add(time.Hour).UnixMilli()}},
			rhiza.SQLStatement{SQL: `INSERT INTO oauth_pkce_requests(signature,request_json,expires_at_unix_ms) VALUES(?,?,?)`, Args: []any{fmt.Sprintf("code-%d", index), request, now.Add(time.Hour).UnixMilli()}},
			rhiza.SQLStatement{SQL: `INSERT INTO oauth_refresh_tokens(signature,access_signature,request_id,request_json,expires_at_unix_ms) VALUES(?,?,?,?,?)`, Args: []any{fmt.Sprintf("refresh-%d", index), fmt.Sprintf("access-%d", index), fmt.Sprintf("request-%d", index), request, now.Add(time.Hour).UnixMilli()}},
			rhiza.SQLStatement{SQL: `INSERT INTO oauth_token_requests(signature,request_json) VALUES(?,?)`, Args: []any{fmt.Sprintf("access-%d", index), request}},
			rhiza.SQLStatement{SQL: `INSERT INTO oauth_access_tokens(signature,request_id,client_id,requested_at_unix_ms,expires_at_unix_ms,requested_scopes,granted_scopes,requested_audience,granted_audience) VALUES(?,?,?,?,?,'[]','[]','[]','[]')`, Args: []any{fmt.Sprintf("access-%d", index), fmt.Sprintf("request-%d", index), fmt.Sprintf("client-%d", index), now.UnixMilli(), now.Add(time.Hour).UnixMilli()}},
		)
	}
	if _, err := storage.Execute(context.Background(), db, rhiza.ExecuteRequest{RequestID: "seed-user-table-revocation", Statements: statements}); err != nil {
		t.Fatal(err)
	}
}
