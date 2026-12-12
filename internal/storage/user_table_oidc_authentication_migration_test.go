package storage

import (
	"context"
	"testing"

	"github.com/mrchypark/rhiza"
)

func TestMigrationV127AuthorizationProofStartsEmpty(t *testing.T) {
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "oidc-authentication-v127", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "oidc-authentication-fixture", Statements: []rhiza.SQLStatement{
		{SQL: "CREATE TABLE goauthy_schema_migrations(version INTEGER PRIMARY KEY) STRICT"},
		{SQL: "CREATE TABLE user_table_oidc_authorizations(token_digest TEXT PRIMARY KEY) STRICT"},
		{SQL: "INSERT INTO user_table_oidc_authorizations VALUES('pending')"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrateUserTableOIDCAuthentication(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT authenticated_session_digest FROM user_table_oidc_authorizations WHERE token_digest='pending'", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 || result.Rows[0][0] != nil {
		t.Fatalf("pending proof=%v err=%v", result.Rows, err)
	}
	if _, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "oidc-invalid-proof", SQL: "UPDATE user_table_oidc_authorizations SET authenticated_session_digest='invalid'"}); err == nil {
		t.Fatal("invalid proof digest accepted")
	}
}
