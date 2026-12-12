package storage

import (
	"context"
	"strings"
	"testing"

	"github.com/mrchypark/rhiza"
)

type concurrentOIDCMigrationDB struct {
	Database
	afterInspection func() error
}

func (d *concurrentOIDCMigrationDB) Query(ctx context.Context, request rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	result, err := d.Database.Query(ctx, request)
	if err == nil && d.afterInspection != nil && strings.Contains(request.SQL, "version=125") {
		after := d.afterInspection
		d.afterInspection = nil
		if err := after(); err != nil {
			return rhiza.QueryResponse{}, err
		}
	}
	return result, err
}

func TestMigrationV125ConcurrentInspectionAcceptsCompletedPeer(t *testing.T) {
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "oidc-concurrent-migration", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "oidc-concurrent-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `CREATE TABLE goauthy_schema_migrations(version INTEGER PRIMARY KEY) STRICT`},
		{SQL: `CREATE TABLE login_collection_definitions(id TEXT PRIMARY KEY,name TEXT,identifier TEXT,registration_enabled INTEGER,auth_methods_json TEXT,provider_ids_json TEXT,fields_json TEXT,revision INTEGER,enabled INTEGER,created_at_unix_ms INTEGER,updated_at_unix_ms INTEGER) STRICT`},
		{SQL: `CREATE TABLE managed_oauth_clients(id TEXT PRIMARY KEY,metadata_json TEXT NOT NULL) STRICT`},
	}})
	if err != nil {
		t.Fatal(err)
	}
	fired := false
	wrapped := &concurrentOIDCMigrationDB{Database: db, afterInspection: func() error {
		fired = true
		return migrateLoginCollectionOIDC(ctx, db)
	}}
	if err := migrateLoginCollectionOIDC(ctx, wrapped); err != nil {
		t.Fatalf("peer completion rejected: %v", err)
	}
	if !fired {
		t.Fatal("concurrent completion was not exercised")
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT COUNT(*) FROM login_collection_definitions WHERE id='_admin'`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 || result.Rows[0][0] != int64(1) {
		t.Fatalf("admin rows=%v err=%v", result.Rows, err)
	}
}
