package totp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTPHandlerFullLifecycle(t *testing.T) {
	store, now := openTestStore(t)
	var verifiedCalls int
	h := &HTTPHandler{
		Store: store,
		BasePath: func(sc Scope) string {
			return "/auth/v1/account/totp"
		},
		Resolve: func(r *http.Request) (SessionIdentity, error) {
			return SessionIdentity{
				Scope:        AdminScope,
				UserID:       "admin-1",
				AccountLabel: "admin@example.test",
				Issuer:       "GoAuthy",
				CSRF:         "csrf-ok",
			}, nil
		},
		VerifyCSRF: func(r *http.Request, id SessionIdentity) bool {
			return r.Header.Get("X-CSRF-Token") == id.CSRF || r.PostFormValue("csrf_token") == id.CSRF
		},
		OnVerified: func(ctx context.Context, id SessionIdentity, step int64) error {
			verifiedCalls++
			return nil
		},
	}

	// 1. Initial GET status (JSON)
	req := httptest.NewRequest(http.MethodGet, "/auth/v1/account/totp", nil)
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	h.ServeStatus(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enrolled":false`) {
		t.Fatalf("initial status: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Enroll without CSRF must fail closed (403)
	req = httptest.NewRequest(http.MethodPost, "/auth/v1/account/totp/enroll", nil)
	req.Header.Set("Accept", "application/json")
	rec = httptest.NewRecorder()
	h.ServeEnroll(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", rec.Code)
	}

	// 3. Enroll with CSRF returns secret + URI
	req = httptest.NewRequest(http.MethodPost, "/auth/v1/account/totp/enroll", nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-CSRF-Token", "csrf-ok")
	rec = httptest.NewRecorder()
	h.ServeEnroll(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("enroll failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var enrollResp struct {
		Secret string `json:"secret"`
		URI    string `json:"uri"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &enrollResp); err != nil || enrollResp.Secret == "" || !strings.HasPrefix(enrollResp.URI, "otpauth://totp/") {
		t.Fatalf("bad enroll resp: %s err=%v", rec.Body.String(), err)
	}

	// 4. Confirm enrollment
	secret, err := DecodeSecretBase32(enrollResp.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code0, _, _ := CodeAt(secret, *now)
	body, _ := json.Marshal(map[string]string{"code": code0})
	req = httptest.NewRequest(http.MethodPost, "/auth/v1/account/totp/confirm", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", "csrf-ok")
	rec = httptest.NewRecorder()
	h.ServeConfirm(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 5. Verify on next step triggers OnVerified; replay fails (401)
	*now = now.Add(30 * time.Second)
	code1, _, _ := CodeAt(secret, *now)
	body, _ = json.Marshal(map[string]string{"code": code1})
	req = httptest.NewRequest(http.MethodPost, "/auth/v1/account/totp/verify", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", "csrf-ok")
	rec = httptest.NewRecorder()
	h.ServeVerify(rec, req)
	if rec.Code != http.StatusOK || verifiedCalls != 2 {
		t.Fatalf("verify failed: code=%d verifiedCalls=%d body=%s", rec.Code, verifiedCalls, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, "/auth/v1/account/totp/verify", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", "csrf-ok")
	rec = httptest.NewRecorder()
	h.ServeVerify(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replay, got %d", rec.Code)
	}

	// 6. HTML status page renders cleanly without leaking secret
	req = httptest.NewRequest(http.MethodGet, "/auth/v1/account/totp", nil)
	rec = httptest.NewRecorder()
	h.ServeStatus(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), enrollResp.Secret) {
		t.Fatalf("HTML page failed or leaked secret: code=%d", rec.Code)
	}

	// 7. Disable TOTP without current code must fail closed (403)
	req = httptest.NewRequest(http.MethodDelete, "/auth/v1/account/totp", nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-CSRF-Token", "csrf-ok")
	rec = httptest.NewRecorder()
	h.ServeDisable(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 disabling without code, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 8. Disable TOTP with current valid code succeeds
	*now = now.Add(30 * time.Second)
	code2, _, _ := CodeAt(secret, *now)
	body, _ = json.Marshal(map[string]string{"code": code2})
	req = httptest.NewRequest(http.MethodDelete, "/auth/v1/account/totp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-CSRF-Token", "csrf-ok")
	rec = httptest.NewRecorder()
	h.ServeDisable(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"removed":true`) {
		t.Fatalf("disable failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 9. nil VerifyCSRF must fail closed (403)
	nilCSRF := &HTTPHandler{
		Store:   store,
		Resolve: h.Resolve,
	}
	req = httptest.NewRequest(http.MethodPost, "/auth/v1/account/totp/enroll", nil)
	req.Header.Set("Accept", "application/json")
	rec = httptest.NewRecorder()
	nilCSRF.ServeEnroll(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 with nil VerifyCSRF, got %d", rec.Code)
	}
}
