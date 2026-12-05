package storage

import (
	"strings"
	"testing"

	"github.com/mrchypark/rhiza"
)

func TestMigrationV117CreatesAuthProviderDisplayOrder(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "auth-provider-order-migration", DataDir: testDatabaseDir(t, "auth-provider-order-migration")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	for range 2 {
		if err := Migrate(ctx, db); err != nil {
			t.Fatal(err)
		}
	}

	columns, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT name,type,"notnull",pk FROM pragma_table_info('auth_provider_display_order') ORDER BY cid`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		t.Fatal(err)
	}
	wantColumns := [][]any{{"provider_id", "TEXT", int64(1), int64(1)}, {"position", "INTEGER", int64(1), int64(0)}}
	if len(columns.Rows) != len(wantColumns) {
		t.Fatalf("display-order columns=%#v", columns.Rows)
	}
	for i, want := range wantColumns {
		if len(columns.Rows[i]) != len(want) {
			t.Fatalf("display-order column %d=%#v", i, columns.Rows[i])
		}
		for j, value := range want {
			if columns.Rows[i][j] != value {
				t.Fatalf("display-order column %d=%#v want=%#v", i, columns.Rows[i], want)
			}
		}
	}

	schema, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT sql FROM sqlite_master WHERE type='table' AND name='auth_provider_display_order'`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(schema.Rows) != 1 || len(schema.Rows[0]) != 1 {
		t.Fatalf("display-order schema=%#v err=%v", schema.Rows, err)
	}
	sql, ok := schema.Rows[0][0].(string)
	if !ok || !strings.Contains(sql, "REFERENCES auth_providers(id) ON DELETE CASCADE") || !strings.Contains(sql, "CHECK(position>=0)") || !strings.Contains(sql, "STRICT") {
		t.Fatalf("display-order schema=%q", sql)
	}

	for _, id := range []string{"provider-a", "provider-b", "provider-c"} {
		if _, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "display-order-" + id, SQL: `INSERT INTO auth_providers(id,enabled,name,typ,issuer,authorization_endpoint,token_endpoint,userinfo_endpoint,client_id,scope,use_pkce) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, Args: []any{id, int64(1), id, "oidc", "https://issuer.example", "https://issuer.example/auth", "https://issuer.example/token", "https://issuer.example/userinfo", "client-" + id, "openid", int64(1)}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "display-order-duplicate-position", SQL: `INSERT INTO auth_provider_display_order(provider_id,position) VALUES('provider-a',0),('provider-b',0)`}); err != nil {
		t.Fatalf("duplicate positions must be allowed: %v", err)
	}
	if _, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "display-order-negative-position", SQL: `INSERT INTO auth_provider_display_order(provider_id,position) VALUES('provider-c',-1)`}); err == nil {
		t.Fatal("negative display-order position was accepted")
	}
	if got := queryInt64(t, db, `SELECT COUNT(*) FROM goauthy_schema_migrations WHERE version=117`); got != 1 {
		t.Fatalf("schema 117 markers=%d want=1", got)
	}
}
