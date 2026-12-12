package logincollection

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mrchypark/goauthy/internal/recovery"
)

func TestEmailVerificationRequiresCurrentSession(t *testing.T) {
	store, ctx := testStore(t)
	handler, err := NewHandler(store, "https://id.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/v1/user-tables/{collection}/login", handler.LoginAPI)
	service, err := recovery.NewOTPService(store.db)
	if err != nil {
		t.Fatal(err)
	}
	otp := &capturingOTP{OTPService: service}
	store.ConfigureEmailOTP(otp)
	definition := DefinitionInput{ID: "members", Name: "Members", Identifier: "email", RegistrationEnabled: true, AuthMethods: []string{"password"}, Fields: []Field{{Name: "display_name", Type: "string", Required: true, MaxLength: 64}}}
	createdDefinition, err := store.CreateDefinition(ctx, definition, allowAll())
	if err != nil {
		t.Fatal(err)
	}
	const email = "ownership@example.test"
	user, err := store.Register(ctx, "members", RegistrationInput{Identifier: email, Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Owner"}})
	if err != nil {
		t.Fatal(err)
	}
	definition.AuthMethods = []string{"password", "email_otp"}
	if _, err := store.UpdateDefinition(ctx, definition.ID, createdDefinition.Revision, definition, allowAll()); err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("POST /auth/v1/user-tables/{collection}/email/verify/request", handler.RequestEmailVerificationAPI)
	mux.HandleFunc("POST /auth/v1/user-tables/{collection}/email/verify", handler.VerifyEmailAPI)
	mux.HandleFunc("POST /auth/v1/user-tables/{collection}/email-otp/request", handler.RequestEmailOTPAPI)

	post := func(path string, body any, token string) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}
	login := func() LoginSession {
		w := post("/auth/v1/user-tables/members/login", map[string]string{"identifier": email, "password": "X7!cobalt-river"}, "")
		var session LoginSession
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &session) != nil {
			t.Fatalf("password login status=%d body=%s", w.Code, w.Body.String())
		}
		return session
	}
	first := login()
	if w := post("/auth/v1/user-tables/members/email-otp/request", map[string]string{"identifier": email}, ""); w.Code != http.StatusAccepted || otp.recipient != "" {
		t.Fatalf("unverified login OTP status=%d recipient=%q", w.Code, otp.recipient)
	}
	if w := post("/auth/v1/user-tables/members/email/verify/request", map[string]any{}, first.Token); w.Code != http.StatusNoContent || otp.recipient != email {
		t.Fatalf("verification request status=%d recipient=%q", w.Code, otp.recipient)
	}
	second := login()
	if w := post("/auth/v1/user-tables/members/email/verify", map[string]string{"code": otp.code}, second.Token); w.Code != http.StatusUnauthorized {
		t.Fatalf("other-session verification status=%d body=%s", w.Code, w.Body.String())
	}
	if w := post("/auth/v1/user-tables/members/email/verify", map[string]string{"code": otp.code}, first.Token); w.Code != http.StatusOK {
		t.Fatalf("verification status=%d body=%s", w.Code, w.Body.String())
	}
	verified, err := store.VerifiedEmailUser(ctx, "members", user.ID)
	if err != nil || verified.ID != user.ID {
		t.Fatalf("verified user=%+v err=%v", verified, err)
	}
	if w := post("/auth/v1/user-tables/members/email-otp/request", map[string]string{"identifier": email}, ""); w.Code != http.StatusAccepted || otp.recipient != email {
		t.Fatalf("verified login OTP status=%d recipient=%q", w.Code, otp.recipient)
	}
}
