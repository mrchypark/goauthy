package logincollection

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

type beforeExecuteDatabase struct {
	database
	beforeExecute func(context.Context, rhiza.ExecuteRequest) error
}

func (d beforeExecuteDatabase) Execute(ctx context.Context, request rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	if d.beforeExecute != nil {
		if err := d.beforeExecute(ctx, request); err != nil {
			return rhiza.ExecuteResponse{}, err
		}
	}
	return d.database.Execute(ctx, request)
}

func adminTestCollection(t *testing.T) (*Store, context.Context) {
	t.Helper()
	s, ctx := testStore(t)
	if _, err := s.CreateDefinition(ctx, emailCollection(), allowAll()); err != nil {
		t.Fatal(err)
	}
	return s, ctx
}

func adminTestSession(t *testing.T, s *Store, ctx context.Context, user User) (string, string) {
	t.Helper()
	token, digest, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	now := s.now().UTC()
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: "test-admin-session-" + digest,
		SQL:       "INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method) VALUES(?,?,?,?,?,'password')",
		Args:      []any{digest, user.CollectionID, user.ID, now.UnixMilli(), now.Add(time.Hour).UnixMilli()},
	})
	if err != nil || result.RowsAffected != 1 {
		t.Fatalf("create test session result=%+v err=%v", result, err)
	}
	return token, digest
}

func TestAdminCreateUpdateDeleteAccount(t *testing.T) {
	s, ctx := adminTestCollection(t)
	created, err := s.CreateUser(ctx, "members", AdminUserInput{
		Identifier: "Admin@Example.Test", Password: "X7!cobalt-river", Fields: map[string]any{"display_name": "Admin", "plan": "pro"},
	}, allowAll())
	if err != nil || created.Identifier != "admin@example.test" || created.Fields["display_name"] != "Admin" {
		t.Fatalf("created=%+v err=%v", created, err)
	}
	if _, err := s.CreateUser(ctx, "members", AdminUserInput{Identifier: "admin@example.test", Fields: map[string]any{"display_name": "Admin"}}, allowAll()); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate create error=%v", err)
	}
	if _, err := s.CreateUser(ctx, "members", AdminUserInput{Identifier: "missing@example.test", Fields: map[string]any{"display_name": "x", "plan": "bogus"}}, allowAll()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid select error=%v", err)
	}
	if _, err := s.CreateUser(ctx, "missing", AdminUserInput{Identifier: "a@example.test"}, allowAll()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing table error=%v", err)
	}
	if _, err := s.Authenticate(ctx, "members", "admin@example.test", "X7!cobalt-river"); err != nil {
		t.Fatalf("created account login err=%v", err)
	}

	identifier := "Owner@Example.Test"
	fields := map[string]any{"display_name": "Owner", "plan": "basic"}
	updated, err := s.UpdateUser(ctx, "members", created.ID, AdminUserUpdate{Identifier: &identifier, Fields: &fields}, allowAll())
	if err != nil || updated.Identifier != "owner@example.test" || updated.Fields["plan"] != "basic" {
		t.Fatalf("updated=%+v err=%v", updated, err)
	}
	if _, err := s.CreateUser(ctx, "members", AdminUserInput{Identifier: "second@example.test", Fields: map[string]any{"display_name": "Second"}}, allowAll()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateUser(ctx, "members", created.ID, AdminUserUpdate{Identifier: ptr("second@example.test")}, allowAll()); err == nil {
		t.Fatal("duplicate identifier update succeeded")
	}
	disabled := true
	if _, err := s.UpdateUser(ctx, "members", created.ID, AdminUserUpdate{Disabled: &disabled}, allowAll()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, "members", "owner@example.test", "X7!cobalt-river"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("disabled login error=%v", err)
	}
	enabled := false
	if _, err := s.UpdateUser(ctx, "members", created.ID, AdminUserUpdate{Disabled: &enabled}, allowAll()); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, "members", created.ID, allowAll()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserByID(ctx, "members", created.ID); err == nil {
		t.Fatal("deleted account still readable")
	}
	if err := s.DeleteUser(ctx, "members", created.ID, allowAll()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete error=%v", err)
	}
}

func TestAdminUpdateResetsVerifiedEmailOnNormalizedAddressChange(t *testing.T) {
	s, ctx := adminTestCollection(t)
	user, err := s.CreateUser(ctx, "members", AdminUserInput{
		Identifier: "verified@example.test", Fields: map[string]any{"display_name": "Verified"}, EmailVerified: true,
	}, allowAll())
	if err != nil {
		t.Fatal(err)
	}

	changedEmail := "new@example.test"
	verified := true
	updated, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{Identifier: &changedEmail, EmailVerified: &verified}, allowAll())
	if err != nil || updated.EmailVerified {
		t.Fatalf("changed email update=%+v err=%v", updated, err)
	}
	stored, err := s.AdminUser(ctx, "members", user.ID, allowAll())
	if err != nil || stored.EmailVerified {
		t.Fatalf("changed email stored=%+v err=%v", stored, err)
	}

	unchangedEmail := "NEW@example.test"
	updated, err = s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{Identifier: &unchangedEmail, EmailVerified: &verified}, allowAll())
	if err != nil || !updated.EmailVerified {
		t.Fatalf("explicit unchanged email verification update=%+v err=%v", updated, err)
	}
}

func TestDisableRevokesSessionCreatedAfterConcurrentEnable(t *testing.T) {
	s, ctx := adminTestCollection(t)
	user, err := s.CreateUser(ctx, "members", AdminUserInput{Identifier: "race@example.test", Disabled: true, Fields: map[string]any{"display_name": "Race"}}, allowAll())
	if err != nil {
		t.Fatal(err)
	}
	token, digest, err := newToken()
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
		now := s.now().UTC()
		_, err := storage.Execute(ctx, base, rhiza.ExecuteRequest{RequestID: "test-enable-" + digest, Statements: []rhiza.SQLStatement{
			{SQL: "UPDATE login_collection_users SET disabled=0 WHERE collection_id=? AND id=?", Args: []any{"members", user.ID}},
			{SQL: "INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method) VALUES(?,?,?,?,?,'password')", Args: []any{digest, "members", user.ID, now.UnixMilli(), now.Add(time.Hour).UnixMilli()}},
		}})
		return err
	}}
	disabled := true
	if _, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{Disabled: &disabled}, allowAll()); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale disable must conflict: %v", err)
	}
	if _, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{Disabled: &disabled}, allowAll()); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, base, rhiza.ExecuteRequest{RequestID: "test-reenable-" + digest, SQL: "UPDATE login_collection_users SET disabled=0 WHERE collection_id=? AND id=?", Args: []any{"members", user.ID}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserForToken(ctx, "members", token); err == nil {
		t.Fatal("concurrent session survived disable and re-enable")
	}
}

func TestAdminMutationChecksTableAtCommitTime(t *testing.T) {
	for _, test := range []struct {
		name    string
		mutate  func(*Store, context.Context, AdminUserView, string, func() (string, []any)) error
		check   func(*Store, context.Context, AdminUserView, string)
		wantErr bool
	}{
		{
			name: "create user",
			mutate: func(s *Store, ctx context.Context, _ AdminUserView, _ string, guard func() (string, []any)) error {
				_, err := s.CreateUser(ctx, "members", AdminUserInput{Identifier: "blocked@example.test", Fields: map[string]any{"display_name": "Blocked"}}, guard)
				return err
			},
			check: func(s *Store, ctx context.Context, _ AdminUserView, _ string) {
				result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT id FROM login_collection_users WHERE collection_id=? AND identifier=?", Args: []any{"members", "blocked@example.test"}})
				if err != nil || len(result.Rows) != 0 {
					t.Fatalf("create committed rows=%v err=%v", result.Rows, err)
				}
			},
			wantErr: true,
		},
		{
			name: "update user",
			mutate: func(s *Store, ctx context.Context, user AdminUserView, _ string, guard func() (string, []any)) error {
				disabled := true
				_, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{Disabled: &disabled}, guard)
				return err
			},
			check: func(s *Store, ctx context.Context, user AdminUserView, _ string) {
				stored, err := s.adminUser(ctx, "members", user.ID)
				if err != nil || stored.Disabled {
					t.Fatalf("update committed user=%+v err=%v", stored, err)
				}
			},
			wantErr: true,
		},
		{
			name: "delete user",
			mutate: func(s *Store, ctx context.Context, user AdminUserView, _ string, guard func() (string, []any)) error {
				return s.DeleteUser(ctx, "members", user.ID, guard)
			},
			check: func(s *Store, ctx context.Context, user AdminUserView, _ string) {
				if _, err := s.adminUser(ctx, "members", user.ID); err != nil {
					t.Fatalf("delete committed err=%v", err)
				}
			},
			wantErr: true,
		},
		{
			name: "reset password",
			mutate: func(s *Store, ctx context.Context, user AdminUserView, _ string, guard func() (string, []any)) error {
				return s.ResetPassword(ctx, "members", user.ID, "X8!copper-river", guard)
			},
			check: func(s *Store, ctx context.Context, user AdminUserView, _ string) {
				result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT password_phc FROM login_collection_users WHERE id=?", Args: []any{user.ID}})
				if err != nil || len(result.Rows) != 1 || result.Rows[0][0] != adminPasswordSentinel {
					t.Fatalf("password reset committed rows=%v err=%v", result.Rows, err)
				}
			},
			wantErr: true,
		},
		{
			name: "revoke one session",
			mutate: func(s *Store, ctx context.Context, user AdminUserView, sessionID string, guard func() (string, []any)) error {
				return s.RevokeUserSession(ctx, "members", user.ID, sessionID, guard)
			},
			check: func(s *Store, ctx context.Context, _ AdminUserView, session string) {
				if _, err := s.UserForToken(ctx, "members", session); err != nil {
					t.Fatalf("session revoke committed err=%v", err)
				}
			},
			wantErr: true,
		},
		{
			name: "revoke all sessions",
			mutate: func(s *Store, ctx context.Context, user AdminUserView, _ string, guard func() (string, []any)) error {
				revoked, err := s.RevokeUserSessions(ctx, "members", user.ID, "", guard)
				if err != nil {
					return err
				}
				if revoked != 0 {
					return errors.New("session revocation committed")
				}
				return nil
			},
			check: func(s *Store, ctx context.Context, _ AdminUserView, session string) {
				if _, err := s.UserForToken(ctx, "members", session); err != nil {
					t.Fatalf("session revocation committed err=%v", err)
				}
			},
			wantErr: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, ctx := adminTestCollection(t)
			admin, err := s.CreateUser(ctx, "members", AdminUserInput{Identifier: "admin@example.test", Fields: map[string]any{"display_name": "Admin"}}, allowAll())
			if err != nil {
				t.Fatal(err)
			}
			_, adminSessionID := adminTestSession(t, s, ctx, admin.User)
			guard := func() (string, []any) {
				return "EXISTS(SELECT 1 FROM login_collection_sessions WHERE token_digest=? AND revoked_at_unix_ms IS NULL)", []any{adminSessionID}
			}
			user, err := s.CreateUser(ctx, "members", AdminUserInput{Identifier: "guard@example.test", Fields: map[string]any{"display_name": "Guard"}}, allowAll())
			if err != nil {
				t.Fatal(err)
			}
			userToken, userSessionID := adminTestSession(t, s, ctx, user.User)
			base := s.db
			revoked := false
			s.db = beforeExecuteDatabase{database: base, beforeExecute: func(ctx context.Context, request rhiza.ExecuteRequest) error {
				if revoked {
					return nil
				}
				revoked = true
				_, err := storage.Execute(ctx, base, rhiza.ExecuteRequest{RequestID: "test-revoke-admin-guard-before-" + request.RequestID, SQL: "UPDATE login_collection_sessions SET revoked_at_unix_ms=1 WHERE token_digest=?", Args: []any{adminSessionID}})
				return err
			}}
			err = test.mutate(s, ctx, user, userSessionID, guard)
			if test.wantErr && err == nil {
				t.Fatal("mutation succeeded after the administrator session was revoked")
			}
			if !test.wantErr && err != nil {
				t.Fatalf("mutation error=%v", err)
			}
			test.check(s, ctx, user, userToken)
		})
	}
}

func TestAdminPasswordResetAndChange(t *testing.T) {
	s, ctx := adminTestCollection(t)
	user, err := s.CreateUser(ctx, "members", AdminUserInput{Identifier: "reset@example.test", Password: "X7!cobalt-river", Fields: map[string]any{"display_name": "Reset"}}, allowAll())
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.Authenticate(ctx, "members", "reset@example.test", "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ResetPassword(ctx, "members", user.ID, "X8!copper-river", allowAll()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, "members", "reset@example.test", "X7!cobalt-river"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("old password login error=%v", err)
	}
	if _, err := s.UserForToken(ctx, "members", first.Token); err == nil {
		t.Fatal("reset kept the previous session active")
	}
	session, err := s.Authenticate(ctx, "members", "reset@example.test", "X8!copper-river")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.Authenticate(ctx, "members", "reset@example.test", "X8!copper-river")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := tokenDigest(session.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ChangePassword(ctx, "members", user.ID, digest, "wrong-current", "X9!nickel-river"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong current error=%v", err)
	}
	if err := s.ChangePassword(ctx, "members", user.ID, digest, "X8!copper-river", "X9!nickel-river"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserForToken(ctx, "members", session.Token); err != nil {
		t.Fatalf("current session was revoked: %v", err)
	}
	if _, err := s.UserForToken(ctx, "members", other.Token); err == nil {
		t.Fatal("other session survived password change")
	}
	if _, err := s.Authenticate(ctx, "members", "reset@example.test", "X9!nickel-river"); err != nil {
		t.Fatalf("new password login err=%v", err)
	}
}

func TestProviderOnlyAccountNeedsReauthToSetPassword(t *testing.T) {
	s, ctx := adminTestCollection(t)
	user, err := s.CreateUser(ctx, "members", AdminUserInput{Identifier: "provider@example.test", Fields: map[string]any{"display_name": "Provider"}}, allowAll())
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.newSession(ctx, "members", user.User, "provider")
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := tokenDigest(session.Token)
	if err := s.ChangePassword(ctx, "members", user.ID, digest, "", "X9!nickel-river"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("unproven change error=%v", err)
	}
	if err := s.grantReauth(ctx, "members", user.ID, digest); err != nil {
		t.Fatal(err)
	}
	if err := s.ChangePassword(ctx, "members", user.ID, digest, "", "X9!nickel-river"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, "members", "provider@example.test", "X9!nickel-river"); err != nil {
		t.Fatalf("provider account password login err=%v", err)
	}
}

func TestExternalAccountCanSetPasswordAfterReauth(t *testing.T) {
	s, _, _, _, _ := oidcTestHandler(t, true)
	ctx := context.Background()
	_, externalKey, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	user, err := s.RegisterExternal(ctx, "members", "google", externalKey, RegistrationInput{Identifier: "external@example.test", Fields: map[string]any{"display_name": "External"}})
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.newSession(ctx, "members", user, "provider")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := tokenDigest(session.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ChangePassword(ctx, "members", user.ID, digest, "", "X9!nickel-river"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("without reauth: %v", err)
	}
	if err := s.grantReauth(ctx, "members", user.ID, digest); err != nil {
		t.Fatal(err)
	}
	if err := s.ChangePassword(ctx, "members", user.ID, digest, "", "X9!nickel-river"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, "members", user.Identifier, "X9!nickel-river"); err != nil {
		t.Fatal(err)
	}
}

func TestAdminSessionsListAndRevoke(t *testing.T) {
	s, ctx := adminTestCollection(t)
	user, err := s.CreateUser(ctx, "members", AdminUserInput{Identifier: "sessions@example.test", Password: "X7!cobalt-river", Fields: map[string]any{"display_name": "Sessions"}}, allowAll())
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.Authenticate(ctx, "members", "sessions@example.test", "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Authenticate(ctx, "members", "sessions@example.test", "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := s.ListUserSessions(ctx, "members", user.ID, allowAll())
	if err != nil || len(sessions) != 2 {
		t.Fatalf("sessions=%+v err=%v", sessions, err)
	}
	firstDigest, _ := tokenDigest(first.Token)
	if err := s.RevokeUserSession(ctx, "members", user.ID, firstDigest, allowAll()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserForToken(ctx, "members", first.Token); err == nil {
		t.Fatal("revoked session still active")
	}
	if _, err := s.UserForToken(ctx, "members", second.Token); err != nil {
		t.Fatalf("unrelated session revoked: %v", err)
	}
	if err := s.RevokeUserSession(ctx, "members", user.ID, firstDigest, allowAll()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second revoke error=%v", err)
	}
	third, err := s.Authenticate(ctx, "members", "sessions@example.test", "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	keep, _ := tokenDigest(third.Token)
	revoked, err := s.RevokeUserSessions(ctx, "members", user.ID, keep, allowAll())
	if err != nil || revoked != 1 {
		t.Fatalf("revoked=%d err=%v", revoked, err)
	}
	if _, err := s.UserForToken(ctx, "members", third.Token); err != nil {
		t.Fatalf("kept session revoked: %v", err)
	}
}

func ptr[T any](value T) *T { return &value }
