package storage

import (
	"github.com/mrchypark/rhiza"
	"testing"
)

func TestUserTableParityMigrationsPreserveAccountsAndDefaultPolicy(t *testing.T) {
	ctx := t.Context()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "table-parity-migration", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "table-parity-old-schema", Statements: []rhiza.SQLStatement{
		{SQL: `CREATE TABLE goauthy_schema_migrations(version INTEGER PRIMARY KEY) STRICT`},
		{SQL: `CREATE TABLE login_collection_definitions(id TEXT PRIMARY KEY,name TEXT,revision INTEGER) STRICT`},
		{SQL: `INSERT INTO login_collection_definitions VALUES('_admin','Admin',1),('members','Members',7)`},
		{SQL: `CREATE TABLE identity_users(subject TEXT PRIMARY KEY,username TEXT) STRICT`},
		{SQL: `INSERT INTO identity_users VALUES('existing-admin','existing')`},
		{SQL: `CREATE TABLE login_collection_users(collection_id TEXT,id TEXT,identifier TEXT,PRIMARY KEY(collection_id,id)) STRICT`},
		{SQL: `INSERT INTO login_collection_users VALUES('members','existing-service','existing@example.test')`},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrateSchemaV128(ctx, db); err != nil {
			t.Fatal(err)
		}
		if err := MigrateUserTableMFASchema(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT (SELECT COUNT(*) FROM identity_users WHERE subject='existing-admin'),(SELECT COUNT(*) FROM login_collection_users WHERE collection_id='members' AND id='existing-service'),(SELECT force_mfa FROM login_collection_definitions WHERE id='members'),(SELECT revision FROM login_collection_definitions WHERE id='members'),(SELECT COUNT(*) FROM goauthy_schema_migrations WHERE version IN(128,129))`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 {
		t.Fatalf("migration result=%v err=%v", result.Rows, err)
	}
	for i, want := range []int64{1, 1, 0, 7, 2} {
		if result.Rows[0][i] != want {
			t.Fatalf("column %d=%v want %d", i, result.Rows[0][i], want)
		}
	}
}
