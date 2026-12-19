package logincollection

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/passkey"
)

func TestPendingMFAAccountOffersEnrollmentWithoutProtectedProfile(t *testing.T) {
	store, _, mux, ctx := testHandler(t)
	if err := store.ConfigureWebAuthn(passkey.Config{RPID: "id.example.test", RPDisplayName: "GoAuthy", Origins: []string{"https://id.example.test"}, CookieKey: make([]byte, 32)}); err != nil {
		t.Fatal(err)
	}
	definition := emailCollection()
	definition.ForceMFA = true
	definition.AuthMethods = []string{"password", "passkey"}
	if _, err := store.UpdateDefinition(ctx, "members", 1, definition, allowAll()); err != nil {
		t.Fatal(err)
	}
	user, err := store.Register(ctx, "members", RegistrationInput{Identifier: "pending-ui@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "private-profile-value"}})
	if err != nil {
		t.Fatal(err)
	}
	login, err := store.Authenticate(ctx, "members", user.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	apiLogin := httptest.NewRequest("POST", "https://id.example.test/auth/v1/user-tables/members/login", strings.NewReader(`{"identifier":"pending-ui@example.test","password":"X7!cobalt-river"}`))
	apiLogin.Header.Set("Content-Type", "application/json")
	apiResponse := httptest.NewRecorder()
	mux.ServeHTTP(apiResponse, apiLogin)
	var payload map[string]any
	if err := json.Unmarshal(apiResponse.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if apiResponse.Code != 200 || payload["pending_mfa"] != true || payload["user"] != nil || strings.Contains(apiResponse.Body.String(), "private-profile-value") {
		t.Fatalf("pending login disclosed profile: status=%d", apiResponse.Code)
	}
	me := httptest.NewRequest("GET", "https://id.example.test/auth/v1/user-tables/members/me", nil)
	me.Header.Set("Authorization", "Bearer "+login.Token)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, me)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("pending me=%d %s", response.Code, response.Body.String())
	}
	request := httptest.NewRequest("GET", "https://id.example.test/auth/user-tables/members/account", nil)
	request.AddCookie(&http.Cookie{Name: "goauthy_lc_session_members", Value: login.Token})
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `id="table-passkey-register"`) || !strings.Contains(body, `data-reauth-method="password"`) {
		t.Fatalf("pending enrollment=%d %s", response.Code, body)
	}
	for _, blocked := range []string{"private-profile-value", "Active sessions", `name="new_password"`, "pending-ui@example.test"} {
		if strings.Contains(body, blocked) {
			t.Fatalf("pending page exposes protected content %q", blocked)
		}
	}
	csrf := cookieValue(response.Result().Cookies(), "goauthy_login_collection_csrf_members")
	form := url.Values{"csrf_token": {csrf}}
	request = httptest.NewRequest("POST", "https://id.example.test/auth/user-tables/members/logout", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "goauthy_lc_session_members", Value: login.Token})
	request.AddCookie(&http.Cookie{Name: "goauthy_login_collection_csrf_members", Value: csrf})
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("pending logout=%d %s", response.Code, response.Body.String())
	}
	if _, _, err := store.PendingDirectSessionUser(ctx, "members", login.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("pending logout retained source session: %v", err)
	}
}
