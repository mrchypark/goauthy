package logincollection

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/recovery"
	"github.com/mrchypark/rhiza"
)

type reauthRaceDB struct {
	database
	hook  func(context.Context, rhiza.ExecuteRequest) error
	fired bool
}

func (d *reauthRaceDB) Execute(ctx context.Context, request rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	if !d.fired && d.hook != nil {
		d.fired = true
		if err := d.hook(ctx, request); err != nil {
			return rhiza.ExecuteResponse{}, err
		}
	}
	return d.database.Execute(ctx, request)
}

type reauthOTP struct {
	*recovery.OTPService
	subject      string
	duringVerify func() error
}

func (o *reauthOTP) SendOTPForSubject(ctx context.Context, subject, _ string, _ string, _ time.Time) error {
	o.subject = subject
	_, err := o.GenerateOTP(ctx, subject)
	return err
}

func (o *reauthOTP) VerifyOTPCode(ctx context.Context, subject, code string) (bool, error) {
	ok, err := o.OTPService.VerifyOTP(ctx, subject, code)
	if err != nil || !ok || o.duringVerify == nil {
		return ok, err
	}
	return ok, o.duringVerify()
}

func reauthTestSetup(t *testing.T, methods []string, configure func(*Store)) (*Store, context.Context, *Handler, User, LoginSession) {
	t.Helper()
	s, ctx := testStore(t)
	if configure != nil {
		configure(s)
	}
	definition := emailCollection()
	definition.AuthMethods = methods
	createDefinition := definition
	if slices.Contains(methods, "email_otp") {
		createDefinition.AuthMethods = []string{"password"}
	}
	createdDefinition, err := s.CreateDefinition(ctx, createDefinition, allowAll())
	if err != nil {
		t.Fatal(err)
	}
	user, err := s.Register(ctx, "members", RegistrationInput{
		Identifier: "member@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river",
		Fields: map[string]any{"display_name": "Member"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(methods, "email_otp") {
		if _, err := s.UpdateDefinition(ctx, definition.ID, createdDefinition.Revision, definition, allowAll()); err != nil {
			t.Fatal(err)
		}
	}
	session, err := s.Authenticate(ctx, "members", user.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(s, "https://id.example.test", func(*http.Request) branding.Brand { return branding.Brand{Name: "GoAuthy"} })
	if err != nil {
		t.Fatal(err)
	}
	return s, ctx, h, user, session
}

func reauthRequest(token, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "https://id.example.test/auth/v1/user-tables/members/reauth", bytes.NewBufferString(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("collection", "members")
	return r
}

func TestPasswordChangeClearsReauthGrant(t *testing.T) {
	s, ctx, _, user, session := reauthTestSetup(t, []string{"password"}, nil)
	digest, err := tokenDigest(session.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.grantReauth(ctx, "members", user.ID, digest); err != nil || !s.hasReauth(ctx, "members", user.ID, digest) {
		t.Fatalf("grant error=%v granted=%t", err, s.hasReauth(ctx, "members", user.ID, digest))
	}
	if err := s.ChangePassword(ctx, "members", user.ID, digest, "X7!cobalt-river", "Y8!copper-river"); err != nil {
		t.Fatal(err)
	}
	if s.hasReauth(ctx, "members", user.ID, digest) {
		t.Fatal("password change retained reauthentication grant")
	}
}

func TestPasswordReauthCannotGrantAfterSameSessionPasswordChange(t *testing.T) {
	s, ctx, h, user, session := reauthTestSetup(t, []string{"password"}, nil)
	digest, err := tokenDigest(session.Token)
	if err != nil {
		t.Fatal(err)
	}
	base := s.db
	s.db = &reauthRaceDB{database: base, hook: func(ctx context.Context, request rhiza.ExecuteRequest) error {
		if !strings.HasPrefix(request.RequestID, "table-reauth-") {
			return nil
		}
		return s.ChangePassword(ctx, "members", user.ID, digest, "X7!cobalt-river", "Y8!copper-river")
	}}

	w := httptest.NewRecorder()
	h.Reauthenticate(w, reauthRequest(session.Token, `{"method":"password","password":"X7!cobalt-river"}`))
	if w.Code == http.StatusNoContent {
		t.Fatalf("reauthentication status=%d", w.Code)
	}
	if s.hasReauth(ctx, "members", user.ID, digest) {
		t.Fatal("old password verification granted reauthentication after password change")
	}
}

func TestPasswordReauthCannotGrantAfterMethodRemoval(t *testing.T) {
	s, ctx, h, user, session := reauthTestSetup(t, []string{"password", "api_key"}, nil)
	digest, err := tokenDigest(session.Token)
	if err != nil {
		t.Fatal(err)
	}
	base := s.db
	interposed := false
	s.db = &reauthRaceDB{database: base, hook: func(ctx context.Context, request rhiza.ExecuteRequest) error {
		if !strings.HasPrefix(request.RequestID, "table-reauth-") {
			return nil
		}
		interposed = true
		_, err := base.Execute(ctx, rhiza.ExecuteRequest{RequestID: "test-password-reauth-method-remove", SQL: `UPDATE login_collection_definitions SET auth_methods_json='["api_key"]' WHERE id=?`, Args: []any{"members"}})
		return err
	}}

	w := httptest.NewRecorder()
	h.Reauthenticate(w, reauthRequest(session.Token, `{"method":"password","password":"X7!cobalt-river"}`))
	if w.Code == http.StatusNoContent || s.hasReauth(ctx, "members", user.ID, digest) {
		t.Fatalf("reauthentication status=%d granted=%t", w.Code, s.hasReauth(ctx, "members", user.ID, digest))
	}
	if !interposed {
		t.Fatal("reauthentication grant was not interposed")
	}
}

func TestAPIKeyReauthStillGrants(t *testing.T) {
	s, ctx, h, user, session := reauthTestSetup(t, []string{"password", "api_key"}, nil)
	digest, err := tokenDigest(session.Token)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.Reauthenticate(w, reauthRequest(session.Token, `{"method":"api_key","api_key":"`+user.APIKey+`"}`))
	if w.Code != http.StatusNoContent || !s.hasReauth(ctx, "members", user.ID, digest) {
		t.Fatalf("reauthentication status=%d granted=%t body=%s", w.Code, s.hasReauth(ctx, "members", user.ID, digest), w.Body.String())
	}
}

func TestAPIKeyReauthCannotGrantAfterAPIKeyPolicyChanges(t *testing.T) {
	for _, tc := range []struct {
		name string
		sql  string
		args func(User) []any
	}{
		{
			name: "key digest replaced",
			sql:  `UPDATE login_collection_users SET api_key_digest=? WHERE id=? AND collection_id=?`,
			args: func(user User) []any {
				_, digest, err := newToken()
				if err != nil {
					t.Fatal(err)
				}
				return []any{digest, user.ID, "members"}
			},
		},
		{
			name: "method removed",
			sql:  `UPDATE login_collection_definitions SET auth_methods_json='["password"]' WHERE id=?`,
			args: func(User) []any { return []any{"members"} },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, ctx, h, user, session := reauthTestSetup(t, []string{"password", "api_key"}, nil)
			digest, err := tokenDigest(session.Token)
			if err != nil {
				t.Fatal(err)
			}
			base := s.db
			interposed := false
			s.db = &reauthRaceDB{database: base, hook: func(ctx context.Context, request rhiza.ExecuteRequest) error {
				if !strings.HasPrefix(request.RequestID, "table-reauth-") {
					return nil
				}
				interposed = true
				_, err := base.Execute(ctx, rhiza.ExecuteRequest{RequestID: "test-api-key-reauth-" + strings.ReplaceAll(tc.name, " ", "-"), SQL: tc.sql, Args: tc.args(user)})
				return err
			}}

			w := httptest.NewRecorder()
			h.Reauthenticate(w, reauthRequest(session.Token, `{"method":"api_key","api_key":"`+user.APIKey+`"}`))
			if w.Code == http.StatusNoContent || s.hasReauth(ctx, "members", user.ID, digest) {
				t.Fatalf("reauthentication status=%d granted=%t", w.Code, s.hasReauth(ctx, "members", user.ID, digest))
			}
			if !interposed {
				t.Fatal("reauthentication grant was not interposed")
			}
		})
	}
}

func TestEmailOTPReauthBindsIdentifierAtGrant(t *testing.T) {
	var otp *reauthOTP
	s, ctx, h, user, session := reauthTestSetup(t, []string{"password", "email_otp"}, func(s *Store) {
		service, err := recovery.NewOTPService(s.db)
		if err != nil {
			t.Fatal(err)
		}
		otp = &reauthOTP{OTPService: service}
		s.ConfigureEmailOTP(otp)
	})
	verified := true
	if _, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{EmailVerified: &verified}, allowAll()); err != nil {
		t.Fatal(err)
	}
	digest, err := tokenDigest(session.Token)
	if err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	h.Reauthenticate(w, reauthRequest(session.Token, `{"method":"email_otp","send_code":true}`))
	if w.Code != http.StatusAccepted || otp.subject != reauthEmailOTPSubject(digest, user.Identifier) {
		t.Fatalf("send status=%d subject=%q", w.Code, otp.subject)
	}
	code, err := otp.GenerateOTP(ctx, otp.subject)
	if err != nil {
		t.Fatal(err)
	}
	changed := "new@example.test"
	otp.duringVerify = func() error {
		_, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{Identifier: &changed}, allowAll())
		return err
	}
	w = httptest.NewRecorder()
	h.Reauthenticate(w, reauthRequest(session.Token, `{"method":"email_otp","code":"`+code+`"}`))
	if w.Code == http.StatusNoContent || s.hasReauth(ctx, "members", user.ID, digest) {
		t.Fatalf("reauthentication status=%d granted=%t", w.Code, s.hasReauth(ctx, "members", user.ID, digest))
	}
}

func TestEmailOTPReauthCannotGrantAfterMethodRemoval(t *testing.T) {
	var otp *reauthOTP
	s, ctx, h, user, session := reauthTestSetup(t, []string{"password", "email_otp"}, func(s *Store) {
		service, err := recovery.NewOTPService(s.db)
		if err != nil {
			t.Fatal(err)
		}
		otp = &reauthOTP{OTPService: service}
		s.ConfigureEmailOTP(otp)
	})
	verified := true
	if _, err := s.UpdateUser(ctx, "members", user.ID, AdminUserUpdate{EmailVerified: &verified}, allowAll()); err != nil {
		t.Fatal(err)
	}
	digest, err := tokenDigest(session.Token)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.Reauthenticate(w, reauthRequest(session.Token, `{"method":"email_otp","send_code":true}`))
	if w.Code != http.StatusAccepted {
		t.Fatalf("send status=%d", w.Code)
	}
	code, err := otp.GenerateOTP(ctx, otp.subject)
	if err != nil {
		t.Fatal(err)
	}
	base := s.db
	interposed := false
	s.db = &reauthRaceDB{database: base, hook: func(ctx context.Context, request rhiza.ExecuteRequest) error {
		if !strings.HasPrefix(request.RequestID, "table-reauth-") {
			return nil
		}
		interposed = true
		_, err := base.Execute(ctx, rhiza.ExecuteRequest{RequestID: "test-email-reauth-method-remove", SQL: `UPDATE login_collection_definitions SET auth_methods_json='["password"]' WHERE id=?`, Args: []any{"members"}})
		return err
	}}

	w = httptest.NewRecorder()
	h.Reauthenticate(w, reauthRequest(session.Token, `{"method":"email_otp","code":"`+code+`"}`))
	if w.Code == http.StatusNoContent || s.hasReauth(ctx, "members", user.ID, digest) {
		t.Fatalf("reauthentication status=%d granted=%t", w.Code, s.hasReauth(ctx, "members", user.ID, digest))
	}
	if !interposed {
		t.Fatal("reauthentication grant was not interposed")
	}
}
