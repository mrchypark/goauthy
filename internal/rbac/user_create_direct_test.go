package rbac

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCreateUserHTTPDirectWithoutSMTP(t *testing.T) {
	t.Parallel()
	h, store, sender, _, cookie := userCreateHTTPFixture(t)
	// Simulate SMTP / password recovery disabled.
	h.userCreation = nil

	// Create user with initial password and email_verified=true.
	body, _ := json.Marshal(map[string]any{
		"email":          "direct-admin@example.test",
		"language":       "en",
		"roles":          []string{},
		"password":       "StrongPassw0rd!2026",
		"email_verified": true,
	})
	w := httptest.NewRecorder()
	h.CreateUser(w, userCreateRequest(cookie, string(body)))
	if w.Code != http.StatusOK {
		t.Fatalf("direct create with password status=%d body=%s", w.Code, w.Body.String())
	}
	if len(sender.messages) != 0 {
		t.Fatalf("unexpected recovery emails sent: %d", len(sender.messages))
	}
	var created struct {
		ID            string `json:"id"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.Email != "direct-admin@example.test" || !created.EmailVerified {
		t.Fatalf("unexpected created user: %+v", created)
	}
	if countRows(t, store, `SELECT COUNT(*) FROM identity_password_reset_tokens WHERE subject='`+created.ID+`'`) != 0 {
		t.Fatal("direct user creation should not issue password_new token")
	}
	if _, err := h.identity.Authenticate(context.Background(), "direct-admin@example.test", []byte("StrongPassw0rd!2026")); err != nil {
		t.Fatalf("direct user password login failed: %v", err)
	}

	// Duplicate email returns 406.
	dup := httptest.NewRecorder()
	h.CreateUser(dup, userCreateRequest(cookie, string(body)))
	if dup.Code != http.StatusNotAcceptable {
		t.Fatalf("duplicate status=%d want=406", dup.Code)
	}

	// Create user without SMTP and without initial password succeeds cleanly.
	noPassBody, _ := json.Marshal(map[string]any{
		"email":    "direct-nopass@example.test",
		"language": "ko",
		"roles":    []string{},
	})
	w2 := httptest.NewRecorder()
	h.CreateUser(w2, userCreateRequest(cookie, string(noPassBody)))
	if w2.Code != http.StatusOK {
		t.Fatalf("direct create without password status=%d body=%s", w2.Code, w2.Body.String())
	}

	// Reject empty password, weak password, and passkey+password combination.
	for _, tc := range []struct {
		name    string
		payload map[string]any
	}{
		{"empty password", map[string]any{"email": "bad1@example.test", "language": "en", "roles": []string{}, "password": ""}},
		{"weak password", map[string]any{"email": "bad2@example.test", "language": "en", "roles": []string{}, "password": "123"}},
		{"passkey with password", map[string]any{"email": "bad3@example.test", "language": "en", "roles": []string{}, "mode": "passkey", "password": "StrongPassw0rd!2026"}},
		{"invalid mode", map[string]any{"email": "bad4@example.test", "language": "en", "roles": []string{}, "mode": "unknown"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(tc.payload)
			rw := httptest.NewRecorder()
			h.CreateUser(rw, userCreateRequest(cookie, string(raw)))
			if rw.Code != http.StatusBadRequest {
				t.Fatalf("%s status=%d want=400 body=%s", tc.name, rw.Code, rw.Body.String())
			}
		})
	}
}
