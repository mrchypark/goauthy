package storage

import (
	"reflect"
	"testing"

	"github.com/mrchypark/rhiza"
)

func TestMigrationV138PublicClientSecrets(t *testing.T) {
	ctx := t.Context()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "public-client-migration", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := migrateThroughV137(ctx, db); err != nil {
		t.Fatal(err)
	}
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "seed-v137-clients", SQL: `
 INSERT INTO managed_oauth_clients(id,generation,revision,enabled,metadata_json,secret_hash,secret_envelope) VALUES
 ('a','gen',2,1,'{"confidential":false}',X'',X''),
 ('b','gen',2,0,'{"confidential":false}',NULL,X''),
 ('c','gen',2,1,'{"confidential":true}',X'01',X'02'),
 ('d','gen',2,1,'{"confidential":true}',X'',X''),
 ('e','gen',2,1,'{}',X'',X''),
 ('f','gen',2,1,'{"confidential":false}',X'',X'03'),
 ('g','gen',2,1,'{"confidential":0}',X'',X''),
 ('h','gen',2,1,'{"confidential":false}',X'04',X'')`})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := Migrate(ctx, db); err != nil {
			t.Fatal(err)
		}
		if !alreadyAtCurrentSchema(ctx, db) {
			t.Fatal("schema migration incomplete")
		}
		r, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT id,quote(secret_hash),quote(secret_envelope)
 FROM managed_oauth_clients WHERE generation='gen' AND revision=2 ORDER BY id`, Consistency: rhiza.ConsistencyLinearizable})
		if err != nil {
			t.Fatal(err)
		}
		want := [][]any{
			{"a", "NULL", "NULL"}, {"b", "NULL", "NULL"}, {"c", "X'01'", "X'02'"}, {"d", "X''", "X''"},
			{"e", "X''", "X''"}, {"f", "X''", "X'03'"}, {"g", "X''", "X''"}, {"h", "X'04'", "X''"},
		}
		if !reflect.DeepEqual(r.Rows, want) {
			t.Fatalf("unexpected migrated fixture rows: %v", r.Rows)
		}
	}
}
