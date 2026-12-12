package logincollection

import (
	"context"
	"errors"
	"testing"
)

func adminTestCollection(t *testing.T) (*Store, context.Context) {
	t.Helper()
	s, ctx := testStore(t)
	if _, err := s.CreateDefinition(ctx, emailCollection(), allowAll()); err != nil {
		t.Fatal(err)
	}
	return s, ctx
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

func TestAccountChangesRevokeOIDCSessions(t *testing.T) {
	s, ctx := adminTestCollection(t)
	calls := 0
	s.SetOIDCSessionRevoker(func(context.Context, string, string) error { calls++; return nil })
	user, err := s.CreateUser(ctx, "members", AdminUserInput{Identifier: "oidc@example.test", Password: "X7!cobalt-river", Fields: map[string]any{"display_name": "OIDC"}}, allowAll())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ResetPassword(ctx, "members", user.ID, "X8!copper-river", allowAll()); err != nil {
		t.Fatal(err)
	}
	disabled := true
	if _, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{Disabled: &disabled}, allowAll()); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, "members", user.ID, allowAll()); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("revoker calls=%d want 3", calls)
	}
}

func ptr[T any](value T) *T { return &value }
