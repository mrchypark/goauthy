package logincollection

import (
	"context"
	"errors"
	"testing"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestAdminUpdateDoesNotRestoreConcurrentSecurityState(t *testing.T) {
	for _, test := range []struct{ name, sql string }{
		{"disable", "UPDATE login_collection_users SET disabled=1 WHERE id=?"},
		{"unverify", "UPDATE login_collection_users SET email_verified=0 WHERE id=?"},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, ctx := adminTestCollection(t)
			user, err := s.CreateUser(ctx, "members", AdminUserInput{Identifier: "owner@example.test", EmailVerified: true, Fields: map[string]any{"display_name": "Owner"}}, allowAll())
			if err != nil {
				t.Fatal(err)
			}
			base := s.db
			fired := false
			s.db = beforeExecuteDatabase{database: base, beforeExecute: func(ctx context.Context, request rhiza.ExecuteRequest) error {
				if fired {
					return nil
				}
				fired = true
				_, err := storage.Execute(ctx, base, rhiza.ExecuteRequest{RequestID: "concurrent-security-" + test.name, SQL: test.sql, Args: []any{user.ID}})
				return err
			}}
			fields := map[string]any{"display_name": "New name"}
			if _, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{Fields: &fields}, allowAll()); !errors.Is(err, ErrConflict) {
				t.Fatalf("stale update error=%v", err)
			}
			stored, err := s.AdminUser(ctx, "members", user.ID, allowAll())
			if err != nil {
				t.Fatal(err)
			}
			if test.name == "disable" && !stored.Disabled {
				t.Fatal("stale profile edit re-enabled user")
			}
			if test.name == "unverify" && stored.EmailVerified {
				t.Fatal("stale profile edit restored email verification")
			}
			if stored.Fields["display_name"] != "Owner" {
				t.Fatal("conflicting edit partially committed")
			}
		})
	}
}
