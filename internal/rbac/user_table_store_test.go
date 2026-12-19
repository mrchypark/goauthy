package rbac

import (
	"context"
	"testing"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestUserTableRBACIsolatedAndSequentialMembershipUpdates(t *testing.T) {
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "user-table-rbac", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"alpha", "bravo"} {
		if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "user-table-rbac-definition-" + id, SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,fields_json,oidc_enabled,force_mfa,revision,enabled,created_at_unix_ms,updated_at_unix_ms) VALUES(?,?,'email',0,'["password"]','[]','[]',0,0,1,1,1,1)`, Args: []any{id, id}}); err != nil {
			t.Fatal(err)
		}
	}
	for table, userID := range map[string]string{"alpha": "user-1", "bravo": "user-2"} {
		if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "user-table-rbac-user-" + table, SQL: `INSERT INTO login_collection_users(id,collection_id,identifier,password_phc,api_key_digest,fields_json,email_verified,disabled,created_at_unix_ms,updated_at_unix_ms) VALUES(?,?,'user@example.test','!provider-only',NULL,'{}',0,0,1,1)`, Args: []any{userID, table}}); err != nil {
			t.Fatal(err)
		}
	}
	s := NewStore(db)
	alpha, err := s.CreateUserTableRole(ctx, "alpha", "viewer", nil, allowTableRBAC)
	if err != nil {
		t.Fatal(err)
	}
	bravo, err := s.CreateUserTableRole(ctx, "bravo", "viewer", nil, allowTableRBAC)
	if err != nil {
		t.Fatal(err)
	}
	if alpha.ID == bravo.ID {
		t.Fatal("table-local entities must not share IDs")
	}
	if _, err := s.PatchUserTablePrincipal(ctx, "alpha", "user-1", []string{"viewer"}, nil, true, true, allowTableRBAC); err != nil {
		t.Fatal(err)
	}
	alpha, err = s.UpdateUserTableRole(ctx, "alpha", alpha.ID, alpha.Revision, "reader", nil, allowTableRBAC)
	if err != nil {
		t.Fatal(err)
	}
	alpha, err = s.UpdateUserTableRole(ctx, "alpha", alpha.ID, alpha.Revision, "writer", nil, allowTableRBAC)
	if err != nil {
		t.Fatal(err)
	}
	renamed, err := s.ResolveUserTablePrincipal(ctx, "alpha", "user-1")
	if err != nil || renamed.Revision != 4 || len(renamed.Roles) != 1 || renamed.Roles[0].Name != "writer" {
		t.Fatalf("rename principal=%+v err=%v", renamed, err)
	}
	// A second mutation must not reuse the first command's Rhiza request ID.
	if _, err := s.PatchUserTablePrincipal(ctx, "alpha", "user-1", nil, nil, true, true, allowTableRBAC); err != nil {
		t.Fatal(err)
	}
	principal, err := s.ResolveUserTablePrincipal(ctx, "alpha", "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(principal.Roles) != 0 || principal.Revision != 5 {
		t.Fatalf("principal=%+v", principal)
	}
	other, err := s.ResolveUserTablePrincipal(ctx, "bravo", "user-2")
	if err != nil {
		t.Fatal(err)
	}
	if len(other.Roles) != 0 || other.Revision != 1 {
		t.Fatalf("other=%+v", other)
	}
	if _, err := s.PatchUserTablePrincipal(ctx, "alpha", "user-1", nil, nil, true, true, denyTableRBAC); err != ErrUnauthorized {
		t.Fatalf("denied no-op error=%v", err)
	}
}

func TestUserTableRBACRejectsForeignAccountsAndRevokedCommit(t *testing.T) {
	ctx, store, db := rbacTestStore(t)
	seedUserTableRBAC(t, ctx, db, "alpha", "user-a")
	seedUserTableRBAC(t, ctx, db, "bravo", "user-b")
	role, err := store.CreateUserTableRole(ctx, "alpha", "viewer", nil, allowTableRBAC)
	if err != nil {
		t.Fatal(err)
	}
	foreignRole, err := store.CreateUserTableRole(ctx, "bravo", "viewer", nil, allowTableRBAC)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateUserTableRole(ctx, "alpha", foreignRole.ID, foreignRole.Revision, "reader", nil, allowTableRBAC); err != ErrNotFound {
		t.Fatalf("foreign role error=%v", err)
	}
	stillAlpha, err := store.GetUserTableRole(ctx, "alpha", role.ID, allowTableRBAC)
	if err != nil || stillAlpha.Name != "viewer" || stillAlpha.Revision != 1 {
		t.Fatalf("alpha role after foreign update=%+v err=%v", stillAlpha, err)
	}
	if _, err := store.PatchUserTablePrincipal(ctx, "bravo", "user-a", []string{"viewer"}, nil, true, true, allowTableRBAC); err != ErrInactiveSubject {
		t.Fatalf("foreign account error=%v", err)
	}
	if _, err := store.ResolveUserTablePrincipal(ctx, "bravo", "user-b"); err != nil {
		t.Fatal(err)
	}
	calls := 0
	revoked := func() (string, []any) {
		calls++
		if calls == 1 {
			return "1=1", nil
		}
		return "0=1", nil
	}
	if _, err := store.UpdateUserTableRole(ctx, "alpha", role.ID, role.Revision, "reader", nil, revoked); err != ErrUnauthorized {
		t.Fatalf("revoked commit error=%v", err)
	}
	still, err := store.GetUserTableRole(ctx, "alpha", role.ID, allowTableRBAC)
	if err != nil || still.Name != "viewer" || still.Revision != 1 {
		t.Fatalf("role after denied commit=%+v err=%v", still, err)
	}
}

func seedUserTableRBAC(t *testing.T, ctx context.Context, db *rhiza.DB, tableID, userID string) {
	t.Helper()
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "seed-user-table-rbac-definition-" + tableID, SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,fields_json,oidc_enabled,force_mfa,revision,enabled,created_at_unix_ms,updated_at_unix_ms) VALUES(?,?,'email',0,'["password"]','[]','[]',0,0,1,1,1,1)`, Args: []any{tableID, tableID}}); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "seed-user-table-rbac-user-" + userID, SQL: `INSERT INTO login_collection_users(id,collection_id,identifier,password_phc,api_key_digest,fields_json,email_verified,disabled,created_at_unix_ms,updated_at_unix_ms) VALUES(?,?,'member@example.test','!provider-only',NULL,'{}',0,0,1,1)`, Args: []any{userID, tableID}}); err != nil {
		t.Fatal(err)
	}
}

func allowTableRBAC() (string, []any) { return "1=1", nil }
func denyTableRBAC() (string, []any)  { return "0=1", nil }
