package logincollection

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/recovery"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

type emailVerificationRaceOTP struct {
	service      *recovery.OTPService
	code         string
	duringVerify func() error
}

func (o *emailVerificationRaceOTP) SendOTPForSubject(ctx context.Context, subject, _ string, _ string, _ time.Time) error {
	code, err := o.service.GenerateOTP(ctx, subject)
	if err == nil {
		o.code = code
	}
	return err
}

func (o *emailVerificationRaceOTP) VerifyOTPCode(ctx context.Context, subject, code string) (bool, error) {
	ok, err := o.service.VerifyOTP(ctx, subject, code)
	if err != nil || !ok || o.duringVerify == nil {
		return ok, err
	}
	return ok, o.duringVerify()
}

func emailVerificationRaceStore(t *testing.T) (*Store, context.Context, *emailVerificationRaceOTP, AdminUserView, string) {
	t.Helper()
	s, ctx := testStore(t)
	service, err := recovery.NewOTPService(s.db)
	if err != nil {
		t.Fatal(err)
	}
	otp := &emailVerificationRaceOTP{service: service}
	s.ConfigureEmailOTP(otp)
	definition := emailCollection()
	definition.AuthMethods = []string{"password", "email_otp"}
	if _, err := s.CreateDefinition(ctx, definition, allowAll()); err != nil {
		t.Fatal(err)
	}
	user, err := s.CreateUser(ctx, "members", AdminUserInput{Identifier: "Old@Example.Test", Fields: map[string]any{"display_name": "Owner"}}, allowAll())
	if err != nil {
		t.Fatal(err)
	}
	_, digest, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	now := s.now().UTC()
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "test-email-race-" + digest, SQL: "INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method) VALUES(?,?,?,?,?,'password')", Args: []any{digest, "members", user.ID, now.UnixMilli(), now.Add(time.Hour).UnixMilli()}})
	if err != nil || result.RowsAffected != 1 {
		t.Fatalf("create session result=%+v err=%v", result, err)
	}
	if err := s.RequestEmailVerificationOTP(ctx, "members", user.User, digest, "en"); err != nil || otp.code == "" {
		t.Fatalf("request verification OTP err=%v code=%q", err, otp.code)
	}
	return s, ctx, otp, user, digest
}

func TestEmailVerificationOTPDoesNotSurviveAddressChange(t *testing.T) {
	t.Run("address changes after request", func(t *testing.T) {
		s, ctx, otp, user, digest := emailVerificationRaceStore(t)
		changed := "new@example.test"
		updated, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{Identifier: &changed}, allowAll())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.VerifyEmailOwnership(ctx, "members", updated.User, digest, otp.code); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("verification after address change error=%v", err)
		}
		stored, err := s.AdminUser(ctx, "members", user.ID, allowAll())
		if err != nil || stored.EmailVerified {
			t.Fatalf("stored=%+v err=%v", stored, err)
		}
	})

	t.Run("address changes after code verification", func(t *testing.T) {
		s, ctx, otp, user, digest := emailVerificationRaceStore(t)
		changed := "new@example.test"
		otp.duringVerify = func() error {
			_, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{Identifier: &changed}, allowAll())
			return err
		}
		if _, err := s.VerifyEmailOwnership(ctx, "members", user.User, digest, otp.code); err == nil {
			t.Fatal("verification committed after address changed")
		}
		stored, err := s.AdminUser(ctx, "members", user.ID, allowAll())
		if err != nil || stored.Identifier != changed || stored.EmailVerified {
			t.Fatalf("stored=%+v err=%v", stored, err)
		}
	})
}

func TestEmailOTPLoginCommitRequiresVerifiedAddress(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*Store, context.Context, AdminUserView) error
	}{
		{
			name: "address",
			mutate: func(s *Store, ctx context.Context, user AdminUserView) error {
				changed := "new@example.test"
				_, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{Identifier: &changed}, allowAll())
				return err
			},
		},
		{
			name: "verification",
			mutate: func(s *Store, ctx context.Context, user AdminUserView) error {
				unverified := false
				_, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{EmailVerified: &unverified}, allowAll())
				return err
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, ctx, otp, user, _ := emailVerificationRaceStore(t)
			verified := true
			if _, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{EmailVerified: &verified}, allowAll()); err != nil {
				t.Fatal(err)
			}
			if err := s.RequestEmailOTP(ctx, "members", user.Identifier, "en"); err != nil || otp.code == "" {
				t.Fatalf("request login OTP err=%v code=%q", err, otp.code)
			}
			otp.duringVerify = func() error { return test.mutate(s, ctx, user) }
			if _, err := s.AuthenticateEmailOTP(ctx, "members", user.Identifier, otp.code); !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("login after %s change error=%v", test.name, err)
			}
			result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT token_digest FROM login_collection_sessions WHERE collection_id=? AND user_id=? AND auth_method='email_otp'", Args: []any{"members", user.ID}})
			if err != nil || len(result.Rows) != 0 {
				t.Fatalf("email OTP sessions=%v err=%v", result.Rows, err)
			}
		})
	}
}

func TestEmailOTPLoginCodeDoesNotFollowAddressChange(t *testing.T) {
	s, ctx, otp, user, _ := emailVerificationRaceStore(t)
	verified := true
	if _, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{EmailVerified: &verified}, allowAll()); err != nil {
		t.Fatal(err)
	}
	otp.code = ""
	if err := s.RequestEmailOTP(ctx, "members", user.Identifier, "en"); err != nil || otp.code == "" {
		t.Fatalf("request login OTP: %v", err)
	}
	oldCode := otp.code
	changed := "new@example.test"
	if _, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{Identifier: &changed}, allowAll()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{EmailVerified: &verified}, allowAll()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateEmailOTP(ctx, "members", changed, oldCode); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("old address code accepted for new address: %v", err)
	}
}
