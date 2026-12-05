package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestFederatedProfileUnverifiedEmailRetainsPasswordResetDestination(t *testing.T) {
	t.Parallel()
	store := testFederatedProfileStore(t)
	ctx := context.Background()
	subject := seedExistingUser(t, store, "old@example.test")
	if err := store.SetPasswordAdmin(ctx, subject, []byte("CurrentPassword1")); err != nil {
		t.Fatal(err)
	}

	store.now = func() time.Time { return time.UnixMilli(2_000_000).UTC() }
	admin := true
	result, err := store.UpdateFederatedProfile(ctx, FederatedProfileUpdateInput{
		Subject:       testFederatedSubject(testFederatedNamespace),
		Config:        testFederatedProvider,
		Email:         "new-unverified@example.test",
		EmailVerified: false,
		GivenName:     "Updated",
		FamilyName:    "Name",
		AdminMapping:  &admin,
	})
	if err != nil || result.EmailChanged || !result.AdminChanged {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	assertCount(t, store, "SELECT COUNT(*) FROM identity_user_profiles WHERE subject='"+subject+"' AND email='old@example.test' AND email_verified=1 AND given_name='Updated' AND family_name='Name'", 1)
	assertCount(t, store, "SELECT COUNT(*) FROM identity_recovery_emails WHERE subject='"+subject+"' AND email='old@example.test'", 1)
	assertCount(t, store, "SELECT COUNT(*) FROM identity_users WHERE subject='"+subject+"' AND username='old@example.test'", 1)
	assertCount(t, store, "SELECT COUNT(*) FROM rbac_user_roles WHERE subject='"+subject+"' AND role_id IN(SELECT id FROM rbac_roles WHERE name='goauthy_admin')", 1)
	if token, _, err := store.IssuePasswordResetForEmail(ctx, subject, "old@example.test", time.Hour); err != nil || token == "" {
		t.Fatalf("old address reset token=%q err=%v", token, err)
	}
	if token, _, err := store.IssuePasswordResetForEmail(ctx, subject, "new-unverified@example.test", time.Hour); !errors.Is(err, ErrInvalidPasswordReset) || token != "" {
		t.Fatalf("unverified address reset token=%q err=%v", token, err)
	}
}

func TestFederatedProfileUnverifiedEmailRetainsLegacyProfileAndRecovery(t *testing.T) {
	t.Parallel()
	store := testFederatedProfileStore(t)
	ctx := context.Background()
	subject := seedExistingUser(t, store, "legacy@example.test")
	if _, err := storage.Execute(ctx, store.db, rhiza.ExecuteRequest{
		RequestID: "federated-profile-legacy-unverified",
		SQL:       "UPDATE identity_user_profiles SET email_verified=0 WHERE subject=?",
		Args:      []any{subject},
	}); err != nil {
		t.Fatal(err)
	}

	store.now = func() time.Time { return time.UnixMilli(2_000_000).UTC() }
	if _, err := store.UpdateFederatedProfile(ctx, FederatedProfileUpdateInput{
		Subject: testFederatedSubject(testFederatedNamespace), Config: testFederatedProvider,
		Email: "new-unverified@example.test", GivenName: "Updated",
	}); err != nil {
		t.Fatal(err)
	}
	assertCount(t, store, "SELECT COUNT(*) FROM identity_user_profiles WHERE subject='"+subject+"' AND email='legacy@example.test' AND email_verified=0 AND given_name='Updated'", 1)
	assertCount(t, store, "SELECT COUNT(*) FROM identity_recovery_emails WHERE subject='"+subject+"' AND email='legacy@example.test'", 1)
}

func TestFederatedProfileInvalidEmailDoesNotChangeExistingProfile(t *testing.T) {
	t.Parallel()
	store := testFederatedProfileStore(t)
	ctx := context.Background()
	subject := seedExistingUser(t, store, "unchanged@example.test")
	for _, email := range []string{"", "not-an-email"} {
		t.Run(email, func(t *testing.T) {
			_, err := store.UpdateFederatedProfile(ctx, FederatedProfileUpdateInput{
				Subject: testFederatedSubject(testFederatedNamespace), Config: testFederatedProvider, Email: email,
			})
			if !errors.Is(err, ErrFederatedInvalidEmail) {
				t.Fatalf("err=%v", err)
			}
			assertCount(t, store, "SELECT COUNT(*) FROM identity_user_profiles WHERE subject='"+subject+"' AND email='unchanged@example.test' AND email_verified=1", 1)
			assertCount(t, store, "SELECT COUNT(*) FROM identity_recovery_emails WHERE subject='"+subject+"' AND email='unchanged@example.test'", 1)
			assertCount(t, store, "SELECT COUNT(*) FROM identity_users WHERE subject='"+subject+"' AND username='unchanged@example.test'", 1)
		})
	}
}
