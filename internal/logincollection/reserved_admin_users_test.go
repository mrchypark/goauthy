package logincollection

import (
	"errors"
	"testing"

	"github.com/mrchypark/rhiza"
)

func TestAdminCreateRejectsMigratedReservedAdminTableWithoutUserInsert(t *testing.T) {
	s, ctx := testStore(t)
	if _, err := s.GetDefinition(ctx, AdminTableID, allowAll()); err != nil {
		t.Fatalf("migrated admin definition: %v", err)
	}

	if _, err := s.CreateUser(ctx, AdminTableID, AdminUserInput{Identifier: "admin@example.test"}, allowAll()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("reserved admin create error=%v", err)
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  "SELECT COUNT(*) FROM login_collection_users WHERE collection_id=?",
		Args: []any{AdminTableID},
	})
	if err != nil || len(result.Rows) != 1 || result.Rows[0][0] != int64(0) {
		t.Fatalf("reserved admin user rows=%v err=%v", result.Rows, err)
	}
}

func TestAdminCreateAllowsServiceTable(t *testing.T) {
	s, ctx := testStore(t)
	definition := emailCollection()
	definition.ID = "service"
	if _, err := s.CreateDefinition(ctx, definition, allowAll()); err != nil {
		t.Fatal(err)
	}

	user, err := s.CreateUser(ctx, definition.ID, AdminUserInput{
		Identifier: "service@example.test",
		Fields:     map[string]any{"display_name": "Service"},
	}, allowAll())
	if err != nil || user.CollectionID != definition.ID {
		t.Fatalf("service user=%+v err=%v", user, err)
	}
}
