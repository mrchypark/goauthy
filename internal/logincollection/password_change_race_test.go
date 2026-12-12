package logincollection

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/credential"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

// passwordChangeRaceDatabase commits a competing mutation after ChangePassword
// has checked its inputs but before its transaction begins.
type passwordChangeRaceDatabase struct {
	database
	beforePasswordChange func(context.Context) error
	intercepted          bool
}

func (db *passwordChangeRaceDatabase) Execute(ctx context.Context, request rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	if strings.HasPrefix(request.RequestID, "login-collection-user-password-change-") {
		db.intercepted = true
		if err := db.beforePasswordChange(ctx); err != nil {
			return rhiza.ExecuteResponse{}, err
		}
	}
	return db.database.Execute(ctx, request)
}

func passwordChangeRaceSession(t *testing.T, ctx context.Context, store *Store, user User) string {
	t.Helper()
	_, digest, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	now := store.now().UTC()
	one := int64(1)
	_, err = storage.Execute(ctx, store.db, rhiza.ExecuteRequest{
		RequestID: "password-change-race-session-" + user.ID,
		Statements: []rhiza.SQLStatement{{
			SQL:                  "INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method) VALUES(?,?,?,?,?,'password')",
			Args:                 []any{digest, user.CollectionID, user.ID, now.UnixMilli(), now.Add(24 * time.Hour).UnixMilli()},
			ExpectedRowsAffected: &one,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func passwordChangeRaceHasPassword(t *testing.T, ctx context.Context, store *Store, user User, password string) bool {
	t.Helper()
	result, err := store.db.Query(ctx, rhiza.QueryRequest{
		SQL:         "SELECT password_phc FROM login_collection_users WHERE id=? AND collection_id=?",
		Args:        []any{user.ID, user.CollectionID},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
		t.Fatalf("password row=%v err=%v", result.Rows, err)
	}
	phc, ok := result.Rows[0][0].(string)
	if !ok {
		t.Fatalf("password hash=%T", result.Rows[0][0])
	}
	valid, _, err := credential.Verify([]byte(password), phc)
	if err != nil {
		t.Fatal(err)
	}
	return valid
}

func TestChangePasswordRejectsPasswordThatBecomesStaleBeforeTransaction(t *testing.T) {
	store, ctx := adminTestCollection(t)
	store.now = func() time.Time { return time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC) }
	user, err := store.CreateUser(ctx, "members", AdminUserInput{
		Identifier: "race@example.test",
		Password:   "X7!cobalt-river",
		Fields:     map[string]any{"display_name": "Race"},
	}, allowAll())
	if err != nil {
		t.Fatal(err)
	}
	digest := passwordChangeRaceSession(t, ctx, store, user.User)
	racingPassword := "X8!copper-river"
	racingPHC, err := credential.Hash([]byte(racingPassword))
	if err != nil {
		t.Fatal(err)
	}
	traced := &passwordChangeRaceDatabase{database: store.db}
	traced.beforePasswordChange = func(ctx context.Context) error {
		one := int64(1)
		_, err := storage.Execute(ctx, traced.database, rhiza.ExecuteRequest{
			RequestID: "password-change-race-stale-password",
			Statements: []rhiza.SQLStatement{{
				SQL:                  "UPDATE login_collection_users SET password_phc=? WHERE id=? AND collection_id=?",
				Args:                 []any{racingPHC, user.ID, "members"},
				ExpectedRowsAffected: &one,
			}},
		})
		return err
	}
	store.db = traced

	if err := store.ChangePassword(ctx, "members", user.ID, digest, "X7!cobalt-river", "X9!nickel-river"); err == nil {
		t.Fatal("password change accepted a password that became stale before its transaction")
	}
	if !traced.intercepted {
		t.Fatal("password change transaction was not intercepted")
	}
	if !passwordChangeRaceHasPassword(t, ctx, store, user.User, racingPassword) {
		t.Fatal("concurrent password change was overwritten")
	}
}

func TestChangePasswordRejectsSessionRevokedBeforeTransaction(t *testing.T) {
	store, ctx := adminTestCollection(t)
	store.now = func() time.Time { return time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC) }
	user, err := store.CreateUser(ctx, "members", AdminUserInput{
		Identifier: "race@example.test",
		Password:   "X7!cobalt-river",
		Fields:     map[string]any{"display_name": "Race"},
	}, allowAll())
	if err != nil {
		t.Fatal(err)
	}
	digest := passwordChangeRaceSession(t, ctx, store, user.User)
	traced := &passwordChangeRaceDatabase{database: store.db}
	traced.beforePasswordChange = func(ctx context.Context) error {
		one := int64(1)
		_, err := storage.Execute(ctx, traced.database, rhiza.ExecuteRequest{
			RequestID: "password-change-race-revoked-session",
			Statements: []rhiza.SQLStatement{{
				SQL:                  "UPDATE login_collection_sessions SET revoked_at_unix_ms=? WHERE token_digest=? AND collection_id=? AND user_id=? AND revoked_at_unix_ms IS NULL",
				Args:                 []any{store.now().UnixMilli(), digest, "members", user.ID},
				ExpectedRowsAffected: &one,
			}},
		})
		return err
	}
	store.db = traced

	if err := store.ChangePassword(ctx, "members", user.ID, digest, "X7!cobalt-river", "X9!nickel-river"); err == nil {
		t.Fatal("password change accepted a session revoked before its transaction")
	}
	if !traced.intercepted {
		t.Fatal("password change transaction was not intercepted")
	}
	if !passwordChangeRaceHasPassword(t, ctx, store, user.User, "X7!cobalt-river") {
		t.Fatal("revoked-session race changed the password")
	}
}
