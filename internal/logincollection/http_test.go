package logincollection

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/branding"
)

func testHandler(t *testing.T) (*Store, *Handler, http.Handler, context.Context) {
	t.Helper()
	s, ctx := testStore(t)
	if _, err := s.CreateDefinition(ctx, emailCollection(), allowAll()); err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(s, "https://id.example.test", func(*http.Request) branding.Brand { return branding.Brand{Name: "GoAuthy"} })
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/v1/user-tables/{collection}/config", h.Config)
	mux.HandleFunc("POST /auth/v1/user-tables/{collection}/register", h.RegisterAPI)
	mux.HandleFunc("POST /auth/v1/user-tables/{collection}/login", h.LoginAPI)
	mux.HandleFunc("GET /auth/v1/user-tables/{collection}/me", h.MeAPI)
	mux.HandleFunc("POST /auth/v1/user-tables/{collection}/logout", h.LogoutAPI)
	mux.HandleFunc("GET /auth/user-tables/{collection}/signup", h.SignupPage)
	mux.HandleFunc("GET /auth/user-tables/{collection}/login", h.LoginPage)
	mux.HandleFunc("GET /auth/user-tables/{collection}/account", h.AccountPage)
	mux.HandleFunc("POST /auth/user-tables/{collection}/{mode}", h.SubmitForm)
	return s, h, mux, ctx
}

func TestWebSignupLoginAndAccountPages(t *testing.T) {
	_, _, handler, _ := testHandler(t)
	get := func(path string) (*http.Response, string) {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		return response.Result(), response.Body.String()
	}
	signup, body := get("https://id.example.test/auth/user-tables/members/signup")
	if signup.StatusCode != http.StatusOK || !strings.Contains(body, "Confirm password") || !strings.Contains(body, "name=\"display_name\"") || !strings.Contains(body, "name=\"plan\"") || strings.Count(body, "name=\"identifier\"") != 1 {
		t.Fatalf("signup status=%d body=%s", signup.StatusCode, body)
	}
	csrf := cookieValue(signup.Cookies(), "goauthy_login_collection_csrf_members")
	if csrf == "" {
		t.Fatal("missing CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf}, "identifier": {"web@example.test"}, "password": {"X7!cobalt-river"}, "password_confirmation": {"X7!cobalt-river"}, "display_name": {"Web User"}, "plan": {"basic"}}
	request := httptest.NewRequest(http.MethodPost, "https://id.example.test/auth/user-tables/members/signup", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "goauthy_login_collection_csrf_members", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/auth/user-tables/members/login" {
		t.Fatalf("signup POST status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	loginPage, body := get("https://id.example.test/auth/user-tables/members/login")
	if loginPage.StatusCode != http.StatusOK || !strings.Contains(body, "Email") || strings.Contains(body, "Confirm password") || strings.Count(body, "name=\"identifier\"") != 1 {
		t.Fatalf("login page status=%d body=%s", loginPage.StatusCode, body)
	}
	csrf = cookieValue(loginPage.Cookies(), "goauthy_login_collection_csrf_members")
	form = url.Values{"csrf_token": {csrf}, "identifier": {"web@example.test"}, "password": {"X7!cobalt-river"}}
	request = httptest.NewRequest(http.MethodPost, "https://id.example.test/auth/user-tables/members/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "goauthy_login_collection_csrf_members", Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	session := cookieValue(response.Result().Cookies(), "goauthy_lc_session_members")
	if response.Code != http.StatusSeeOther || session == "" {
		t.Fatalf("login POST status=%d cookies=%+v body=%s", response.Code, response.Result().Cookies(), response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "https://id.example.test/auth/user-tables/members/account", nil)
	request.AddCookie(&http.Cookie{Name: "goauthy_lc_session_members", Value: session})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "web@example.test") || !strings.Contains(response.Body.String(), "Web User") {
		t.Fatalf("account status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAccountAPIAndPasswordConfirmation(t *testing.T) {
	_, _, handler, _ := testHandler(t)
	post := func(path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "https://id.example.test"+path, bytes.NewBufferString(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	wrong := post("/auth/v1/user-tables/members/register", `{"identifier":"api@example.test","password":"X7!cobalt-river","password_confirmation":"X7!wrong-river","fields":{"display_name":"API"}}`)
	if wrong.Code != http.StatusBadRequest {
		t.Fatalf("confirmation mismatch status=%d body=%s", wrong.Code, wrong.Body.String())
	}
	created := post("/auth/v1/user-tables/members/register", `{"identifier":"api@example.test","password":"X7!cobalt-river","password_confirmation":"X7!cobalt-river","fields":{"display_name":"API"}}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", created.Code, created.Body.String())
	}
	login := post("/auth/v1/user-tables/members/login", `{"identifier":"API@example.test","password":"X7!cobalt-river"}`)
	if login.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", login.Code, login.Body.String())
	}
	var session LoginSession
	if err := json.Unmarshal(login.Body.Bytes(), &session); err != nil || session.Token == "" {
		t.Fatalf("session=%+v err=%v", session, err)
	}
	meRequest := httptest.NewRequest(http.MethodGet, "https://id.example.test/auth/v1/user-tables/members/me", nil)
	meRequest.Header.Set("Authorization", "Bearer "+session.Token)
	me := httptest.NewRecorder()
	handler.ServeHTTP(me, meRequest)
	if me.Code != http.StatusOK || !strings.Contains(me.Body.String(), "api@example.test") {
		t.Fatalf("me status=%d body=%s", me.Code, me.Body.String())
	}
	request := httptest.NewRequest(http.MethodPost, "https://id.example.test/auth/v1/user-tables/members/logout", nil)
	request.Header.Set("Authorization", "Bearer "+session.Token)
	logoutResult := httptest.NewRecorder()
	handler.ServeHTTP(logoutResult, request)
	if logoutResult.Code != http.StatusNoContent {
		t.Fatalf("logout status=%d body=%s", logoutResult.Code, logoutResult.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "https://id.example.test/auth/v1/user-tables/members/me", nil)
	request.Header.Set("Authorization", "Bearer "+session.Token)
	me = httptest.NewRecorder()
	handler.ServeHTTP(me, request)
	if me.Code != http.StatusUnauthorized {
		t.Fatalf("revoked user table token status=%d body=%s", me.Code, me.Body.String())
	}
}

func TestAPIKeyMethodIsPerCollection(t *testing.T) {
	s, _, handler, ctx := testHandler(t)
	def := emailCollection()
	def.ID = "service"
	def.AuthMethods = []string{"password", "api_key"}
	if _, err := s.CreateDefinition(ctx, def, allowAll()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://id.example.test/auth/v1/user-tables/service/register", bytes.NewBufferString(`{"identifier":"service@example.test","password":"X7!cobalt-river","password_confirmation":"X7!cobalt-river","fields":{"display_name":"Service"}}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", response.Code, response.Body.String())
	}
	var created User
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil || created.APIKey == "" {
		t.Fatalf("created=%+v err=%v", created, err)
	}
	request = httptest.NewRequest(http.MethodPost, "https://id.example.test/auth/v1/user-tables/service/login", bytes.NewBufferString(`{"method":"api_key","identifier":"service@example.test","api_key":"`+created.APIKey+`"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"method":"api_key"`) {
		t.Fatalf("API-key login status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "https://id.example.test/auth/v1/user-tables/members/login", bytes.NewBufferString(`{"method":"api_key","identifier":"service@example.test","api_key":"`+created.APIKey+`"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("cross-collection API-key login status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "https://id.example.test/auth/user-tables/service/login", nil)
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, request)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Sign in with password") || !strings.Contains(page.Body.String(), "Sign in with API key") {
		t.Fatalf("login methods status=%d body=%s", page.Code, page.Body.String())
	}
}

func TestAPIKeyOnlySignupOmitsPasswordFields(t *testing.T) {
	s, _, handler, ctx := testHandler(t)
	def := DefinitionInput{ID: "devices", Name: "Devices", Identifier: "email", RegistrationEnabled: true, AuthMethods: []string{"api_key"}, Enabled: true, Fields: []Field{{Name: "display_name", Type: "string", Required: true, MaxLength: 64}}}
	if _, err := s.CreateDefinition(ctx, def, allowAll()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://id.example.test/auth/user-tables/devices/signup", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || strings.Contains(body, `name="password"`) || !strings.Contains(body, "An API key will be issued") {
		t.Fatalf("signup status=%d body=%s", response.Code, body)
	}
	csrf := cookieValue(response.Result().Cookies(), "goauthy_login_collection_csrf_devices")
	form := url.Values{"csrf_token": {csrf}, "identifier": {"device@example.test"}, "display_name": {"Device"}}
	request = httptest.NewRequest(http.MethodPost, "https://id.example.test/auth/user-tables/devices/signup", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "goauthy_login_collection_csrf_devices", Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), "Account created") || !strings.Contains(response.Body.String(), "Save this API key now") {
		t.Fatalf("signup POST status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestUsernamePageChangesIdentifierLabel(t *testing.T) {
	s, h, _, ctx := testHandler(t)
	def := DefinitionInput{ID: "staff", Name: "Staff", Identifier: "username", RegistrationEnabled: true, AuthMethods: []string{"password"}, Enabled: true, Fields: []Field{{Name: "employee_id", Type: "string", Required: true, MaxLength: 32}}}
	if _, err := s.CreateDefinition(ctx, def, allowAll()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://id.example.test/auth/user-tables/staff/signup", nil)
	request.SetPathValue("collection", "staff")
	response := httptest.NewRecorder()
	h.SignupPage(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Username") {
		t.Fatalf("username signup status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestPagesKeepIssuerPath(t *testing.T) {
	s, _, _, _ := testHandler(t)
	h, err := NewHandler(s, "https://id.example.test/tenant", nil)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://id.example.test/tenant/auth/user-tables/members/signup", nil)
	request.SetPathValue("collection", "members")
	response := httptest.NewRecorder()
	h.SignupPage(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `action="/tenant/auth/user-tables/members/signup"`) || !strings.Contains(body, `/tenant/auth/v1/ui/app.css`) || !strings.Contains(body, `/tenant/auth/v1/theme/global.css`) {
		t.Fatalf("issuer path page status=%d body=%s", response.Code, body)
	}
}

func cookieValue(cookies []*http.Cookie, name string) string {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie.Value
		}
	}
	return ""
}
