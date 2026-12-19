package logincollection

import (
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"testing"
)

func TestDefinitionDeletionCleansRBACOnlyAfterAuthorizedDeletion(t *testing.T) {
	s, ctx := testStore(t)
	definition, err := s.CreateDefinition(ctx, emailCollection(), allowAll())
	if err != nil {
		t.Fatal(err)
	}
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "table-cleanup-role", SQL: `INSERT INTO user_table_rbac_roles(id,table_id,name,revision,created_at_unix_ms,updated_at_unix_ms) VALUES('role','members','viewer',1,0,0)`})
	if err != nil {
		t.Fatal(err)
	}
	assertRoles := func(want int64) {
		t.Helper()
		result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT COUNT(*) FROM user_table_rbac_roles WHERE table_id='members'`, Consistency: rhiza.ConsistencyLinearizable})
		if err != nil || result.Rows[0][0] != want {
			t.Fatalf("roles=%v err=%v", result.Rows, err)
		}
	}
	if err := s.DeleteDefinition(ctx, definition.ID, definition.Revision+1, allowAll()); err != ErrConflict {
		t.Fatalf("stale deletion=%v", err)
	}
	assertRoles(1)
	if err := s.DeleteDefinition(ctx, definition.ID, definition.Revision, func() (string, []any) { return "0", nil }); err != ErrConflict {
		t.Fatalf("denied deletion=%v", err)
	}
	assertRoles(1)
	if err := s.DeleteDefinition(ctx, definition.ID, definition.Revision, allowAll()); err != nil {
		t.Fatal(err)
	}
	assertRoles(0)
	if _, err := s.CreateDefinition(ctx, emailCollection(), allowAll()); err != nil {
		t.Fatal(err)
	}
	assertRoles(0)
}
