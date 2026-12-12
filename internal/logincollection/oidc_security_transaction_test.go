package logincollection

import (
	"context"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestAccountSecurityChangeRollsBackWhenOIDCRevocationFails(t *testing.T) {
	for _, action := range []string{"reset", "disable", "delete", "session"} {
		t.Run(action, func(t *testing.T) {
			s, ctx := adminTestCollection(t)
			user, err := s.CreateUser(ctx, "members", AdminUserInput{Identifier: "oidc@example.test", Password: "X7!cobalt-river", Fields: map[string]any{"display_name": "OIDC"}}, allowAll())
			if err != nil {
				t.Fatal(err)
			}
			session, err := s.Authenticate(ctx, "members", user.Identifier, "X7!cobalt-river")
			if err != nil {
				t.Fatal(err)
			}
			digest, err := tokenDigest(session.Token)
			if err != nil {
				t.Fatal(err)
			}
			_, err = storage.Execute(context.Background(), s.db, rhiza.ExecuteRequest{RequestID: "seed-oidc-rollback-" + action, Statements: []rhiza.SQLStatement{
				{SQL: `INSERT INTO user_table_oidc_sessions(sid,client_id,table_id,user_id,source_session_digest,expires_at_unix_ms) VALUES(?,?,?,?,?,?)`, Args: []any{digest, "client", "members", user.ID, digest, time.Now().Add(time.Hour).UnixMilli()}},
				{SQL: `CREATE TRIGGER fail_oidc_revoke BEFORE UPDATE ON user_table_oidc_sessions BEGIN SELECT RAISE(ABORT,'test failure'); END`},
			}})
			if err != nil {
				t.Fatal(err)
			}
			switch action {
			case "reset":
				err = s.ResetPassword(ctx, "members", user.ID, "X8!copper-river", allowAll())
			case "disable":
				disabled := true
				_, err = s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{Disabled: &disabled}, allowAll())
			case "delete":
				err = s.DeleteUser(ctx, "members", user.ID, allowAll())
			case "session":
				err = s.RevokeUserSession(ctx, "members", user.ID, digest, allowAll())
			}
			if err == nil {
				t.Fatal("security operation succeeded after OIDC revocation failed")
			}
			if _, err := s.UserForToken(ctx, "members", session.Token); err != nil {
				t.Fatalf("table session was not rolled back: %v", err)
			}
			if _, err := s.Authenticate(ctx, "members", user.Identifier, "X7!cobalt-river"); err != nil {
				t.Fatalf("account change was not rolled back: %v", err)
			}
		})
	}
}
