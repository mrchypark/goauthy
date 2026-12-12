package logincollection

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/upstreamprovider"
)

func TestOIDCSignupContinuesPendingAuthorization(t *testing.T) {
	s, ctx := testStore(t)
	definition := emailCollection()
	definition.ProviderIDs = []string{"google"}
	if _, err := s.CreateDefinition(ctx, definition, allowAll()); err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(s, "https://id.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ConfigureOIDCAuthorization(&oidcAuthorizationServerStub{request: oauth.AuthorizationRequest{ClientID: "client", UserTableID: definition.ID}}, s); err != nil {
		t.Fatal(err)
	}
	h.oidc.source = testOIDCSource{provider: OIDCProviderConfig{Info: ProviderInfo{ID: "google", Name: "Google"}, Config: upstreamprovider.Config{Kind: upstreamprovider.ProviderKindOIDC}}}
	token, binding, bindingDigest := createOIDCSignupAuthorization(t, s, ctx, definition.ID)

	signup := httptest.NewRequest(http.MethodGet, "https://id.example.test/auth/user-tables/members/signup?request="+url.QueryEscape(token), nil)
	signup.SetPathValue("collection", definition.ID)
	signup.AddCookie(&http.Cookie{Name: h.oidcAuthorizationCookieName(definition.ID, token), Value: binding})
	page := httptest.NewRecorder()
	h.SignupPage(page, signup)
	if page.Code != http.StatusOK {
		t.Fatalf("signup page status=%d body=%s", page.Code, page.Body.String())
	}
	body := page.Body.String()
	signupURL := h.oidcSignupURL(definition.ID, token)
	authorizeURL := h.oidcAuthorizationAction(definition.ID, token)
	providerURL := h.basePath(definition.ID) + "/oidc/google/start?request=" + url.QueryEscape(token)
	for _, want := range []string{`action="` + signupURL + `"`, `href="` + authorizeURL + `"`, `href="` + providerURL + `"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("signup continuation missing %q: %s", want, body)
		}
	}
	csrf := cookieValue(page.Result().Cookies(), h.csrfCookieName(definition.ID))
	if csrf == "" {
		t.Fatal("signup page did not issue CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf}, "identifier": {"new@example.test"}, "password": {"X7!cobalt-river"}, "password_confirmation": {"X7!cobalt-river"}, "display_name": {"New Member"}}
	post := httptest.NewRequest(http.MethodPost, "https://id.example.test"+signupURL, strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.SetPathValue("collection", definition.ID)
	post.SetPathValue("mode", "signup")
	post.AddCookie(&http.Cookie{Name: h.oidcAuthorizationCookieName(definition.ID, token), Value: binding})
	post.AddCookie(&http.Cookie{Name: h.csrfCookieName(definition.ID), Value: csrf})
	response := httptest.NewRecorder()
	h.SubmitForm(response, post)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != authorizeURL {
		t.Fatalf("signup status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	authorization, err := s.LoadOIDCAuthorization(ctx, token, definition.ID, bindingDigest)
	if err != nil || authorization.AuthenticatedSessionDigest != "" {
		t.Fatalf("signup authenticated pending request: authorization=%+v err=%v", authorization, err)
	}
}

func TestOIDCSignupRejectsWrongBrowserBeforeRegistration(t *testing.T) {
	s, ctx := testStore(t)
	definition := emailCollection()
	if _, err := s.CreateDefinition(ctx, definition, allowAll()); err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(s, "https://id.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ConfigureOIDCAuthorization(&oidcAuthorizationServerStub{}, s); err != nil {
		t.Fatal(err)
	}
	token, _, bindingDigest := createOIDCSignupAuthorization(t, s, ctx, definition.ID)
	wrongBinding, _, err := newToken()
	if err != nil {
		t.Fatal(err)
	}

	plainSignup := httptest.NewRequest(http.MethodGet, "https://id.example.test/auth/user-tables/members/signup", nil)
	plainSignup.SetPathValue("collection", definition.ID)
	page := httptest.NewRecorder()
	h.SignupPage(page, plainSignup)
	csrf := cookieValue(page.Result().Cookies(), h.csrfCookieName(definition.ID))
	if csrf == "" {
		t.Fatal("plain signup page did not issue CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf}, "identifier": {"blocked@example.test"}, "password": {"X7!cobalt-river"}, "password_confirmation": {"X7!cobalt-river"}, "display_name": {"Blocked"}}
	post := httptest.NewRequest(http.MethodPost, "https://id.example.test"+h.oidcSignupURL(definition.ID, token), strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.SetPathValue("collection", definition.ID)
	post.SetPathValue("mode", "signup")
	post.AddCookie(&http.Cookie{Name: h.oidcAuthorizationCookieName(definition.ID, token), Value: wrongBinding})
	post.AddCookie(&http.Cookie{Name: h.csrfCookieName(definition.ID), Value: csrf})
	response := httptest.NewRecorder()
	h.SubmitForm(response, post)
	if response.Code != http.StatusForbidden {
		t.Fatalf("wrong-browser signup status=%d body=%s", response.Code, response.Body.String())
	}
	users, err := s.ListUsers(ctx, definition.ID, allowAll())
	if err != nil || len(users) != 0 {
		t.Fatalf("wrong-browser signup changed users: users=%+v err=%v", users, err)
	}
	if _, err := s.LoadOIDCAuthorization(ctx, token, definition.ID, bindingDigest); err != nil {
		t.Fatalf("wrong-browser signup changed pending authorization: %v", err)
	}
}

func createOIDCSignupAuthorization(t *testing.T, s *Store, ctx context.Context, tableID string) (string, string, string) {
	t.Helper()
	binding, bindingDigest, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.CreateOIDCAuthorization(ctx, OIDCAuthorization{TableID: tableID, BrowserBinding: bindingDigest, OriginalURL: "/oidc/authorize?client_id=client", ExpiresAt: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	return token, binding, bindingDigest
}
