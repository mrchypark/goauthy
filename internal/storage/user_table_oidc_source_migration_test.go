package storage

import (
	"context"
	"testing"

	"github.com/mrchypark/rhiza"
)

func TestMigrationV126LinksSourceSessionsOrRevokesLegacyRows(t *testing.T) {
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "user-table-oidc-v126", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "user-table-oidc-v126-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `CREATE TABLE goauthy_schema_migrations(version INTEGER PRIMARY KEY) STRICT`},
		{SQL: `CREATE TABLE user_table_oidc_sessions(sid TEXT PRIMARY KEY,client_id TEXT NOT NULL,table_id TEXT NOT NULL,user_id TEXT NOT NULL,expires_at_unix_ms INTEGER NOT NULL,revoked_at_unix_ms INTEGER) STRICT`},
		{SQL: `INSERT INTO user_table_oidc_sessions VALUES('legacy','client','members','member',1000,NULL)`},
	}}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrateUserTableOIDCSessionSources(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT source_session_digest,revoked_at_unix_ms FROM user_table_oidc_sessions WHERE sid='legacy'`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 || result.Rows[0][0] != nil || result.Rows[0][1] != int64(0) {
		t.Fatalf("legacy session=%v err=%v", result.Rows, err)
	}
	if _, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "user-table-oidc-v126-valid-source", SQL: `INSERT INTO user_table_oidc_sessions(sid,client_id,table_id,user_id,source_session_digest,expires_at_unix_ms) VALUES('new','client','members','member',?,1000)`, Args: []any{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}); err != nil {
		t.Fatal(err)
	}
}
