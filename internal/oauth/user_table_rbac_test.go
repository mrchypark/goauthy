package oauth

import (
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"testing"
)

func TestTablePrincipalResolvesOnlyOwnMemberships(t *testing.T) {
	ctx := t.Context()
	db := oauthTestDB(t)
	server := oauthTestServer(t, db, randomSecret(t))
	_, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "table-principal-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,fields_json,revision,enabled,created_at_unix_ms,updated_at_unix_ms,oidc_enabled) VALUES('members','Members','email',0,'["password"]','[]','[]',1,1,0,0,1),('other','Other','email',0,'["password"]','[]','[]',1,1,0,0,1)`},
		{SQL: `INSERT INTO login_collection_users(collection_id,id,identifier,password_phc,fields_json,created_at_unix_ms,updated_at_unix_ms) VALUES('members','same-id','same@example.test','phc','{}',0,0),('other','other-id','same@example.test','phc','{}',0,0)`},
		{SQL: `INSERT INTO user_table_rbac_roles(id,table_id,name,revision,created_at_unix_ms,updated_at_unix_ms) VALUES('member-admin','members','goauthy_admin',1,0,0),('other-admin','other','goauthy_admin',1,0,0),('other-private','other','private',1,0,0)`},
		{SQL: `INSERT INTO user_table_rbac_user_roles(table_id,user_id,role_id,granted_at_unix_ms) VALUES('members','same-id','member-admin',0),('other','other-id','other-admin',0),('members','same-id','other-private',0)`},
		{SQL: `INSERT INTO user_table_rbac_groups(id,table_id,name,revision,created_at_unix_ms,updated_at_unix_ms) VALUES('member-group','members','team/members',1,0,0),('other-group','other','team/other',1,0,0)`},
		{SQL: `INSERT INTO user_table_rbac_user_groups(table_id,user_id,group_id,granted_at_unix_ms) VALUES('members','same-id','member-group',0),('other','other-id','other-group',0)`},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for table, group := range map[string]string{"members": "team/members", "other": "team/other"} {
		userID := "same-id"
		if table == "other" {
			userID = "other-id"
		}
		principal, err := server.currentUserTablePrincipal(ctx, UserTableSubject(table, userID))
		if err != nil {
			t.Fatal(err)
		}
		if principal.Revision != 1 || len(principal.Roles) != 1 || principal.Roles[0] != "goauthy_admin" || len(principal.Groups) != 1 || principal.Groups[0] != group {
			t.Fatalf("table=%s principal=%+v", table, principal)
		}
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT COUNT(*) FROM rbac_user_roles`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || result.Rows[0][0] != int64(0) {
		t.Fatalf("global memberships=%v err=%v", result.Rows, err)
	}
}
