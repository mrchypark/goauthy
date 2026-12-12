package storage

import (
	"context"
	"strings"
	"testing"

	"github.com/mrchypark/rhiza"
)

func TestMigrationV125ProvisionsOIDCAdminAndSessions(t *testing.T) {
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "user-table-oidc-v125", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "user-table-oidc-v125-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `CREATE TABLE goauthy_schema_migrations(version INTEGER PRIMARY KEY) STRICT`},
		{SQL: `CREATE TABLE login_collection_definitions(id TEXT PRIMARY KEY,name TEXT,identifier TEXT,registration_enabled INTEGER,auth_methods_json TEXT,provider_ids_json TEXT,fields_json TEXT,revision INTEGER,enabled INTEGER,created_at_unix_ms INTEGER,updated_at_unix_ms INTEGER) STRICT`},
		{SQL: `INSERT INTO login_collection_definitions VALUES('admin','Existing admin','email',1,'["password"]','[]','[]',1,1,1,1)`},
		{SQL: `INSERT INTO login_collection_definitions VALUES('members','Members','email',1,'["password"]','[]','[]',1,1,1,1)`},
		{SQL: `CREATE TABLE managed_oauth_clients(id TEXT PRIMARY KEY,metadata_json TEXT NOT NULL) STRICT`},
		{SQL: `INSERT INTO managed_oauth_clients VALUES('browser','{"enabled_flows":["authorization_code"]}')`},
		{SQL: `INSERT INTO managed_oauth_clients VALUES('machine','{"enabled_flows":["client_credentials"]}')`},
	}}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrateLoginCollectionOIDC(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT id,oidc_enabled FROM login_collection_definitions ORDER BY id`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 3 || result.Rows[0][0] != "_admin" || result.Rows[0][1] != int64(1) || result.Rows[1][0] != "admin" || result.Rows[1][1] != int64(0) || result.Rows[2][0] != "members" || result.Rows[2][1] != int64(0) {
		t.Fatalf("OIDC definitions=%v err=%v", result.Rows, err)
	}
	result, err = db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT id,json_extract(metadata_json,'$.user_table_id') FROM managed_oauth_clients ORDER BY id`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 2 || result.Rows[0][1] != "_admin" || result.Rows[1][1] != "" {
		t.Fatalf("managed client bindings=%v err=%v", result.Rows, err)
	}
	result, err = db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT name,sql FROM sqlite_master WHERE type='index' AND name IN ('user_table_oidc_sessions_expiry','user_table_oidc_authorizations_expiry') ORDER BY name`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 2 || !strings.Contains(result.Rows[0][1].(string), "expires_at_unix_ms") || !strings.Contains(result.Rows[1][1].(string), "expires_at_unix_ms") {
		t.Fatalf("expiry indexes=%v err=%v", result.Rows, err)
	}
}

func TestMigrationV125RejectsPreexistingReservedAdmin(t *testing.T) {
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "user-table-oidc-v125-collision", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "user-table-oidc-v125-collision-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `CREATE TABLE goauthy_schema_migrations(version INTEGER PRIMARY KEY) STRICT`},
		{SQL: `CREATE TABLE login_collection_definitions(id TEXT PRIMARY KEY) STRICT`},
		{SQL: `INSERT INTO login_collection_definitions VALUES('_admin')`},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := migrateLoginCollectionOIDC(ctx, db); err == nil || !strings.Contains(err.Error(), "_admin already exists") {
		t.Fatalf("reserved admin collision error=%v", err)
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT COUNT(*) FROM pragma_table_info('login_collection_definitions') WHERE name='oidc_enabled'`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || result.Rows[0][0] != int64(0) {
		t.Fatalf("collision changed table=%v err=%v", result.Rows, err)
	}
}
