package logincollection

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/mrchypark/goauthy/internal/oauth"
)

func TestOIDCConcurrentAuthorizationsKeepIndependentBrowserBindings(t *testing.T) {
	s, ctx := testStore(t)
	def := emailCollection()
	enabled := true
	def.OIDCEnabled = &enabled
	if _, err := s.CreateDefinition(ctx, def, allowAll()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register(ctx, def.ID, RegistrationInput{Identifier: "member@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Member"}}); err != nil {
		t.Fatal(err)
	}
	session, err := s.Authenticate(ctx, def.ID, "member@example.test", "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(s, "https://id.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	authorizer := &oidcAuthorizationServerStub{request: oauth.AuthorizationRequest{ClientID: "client", UserTableID: def.ID, RequestedScopes: []string{"openid"}}}
	if err := h.ConfigureOIDCAuthorization(authorizer, s); err != nil {
		t.Fatal(err)
	}
	origin, _ := url.Parse("https://id.example.test")
	jar, _ := cookiejar.New(nil)
	var continuations []string
	for _, clientID := range []string{"first-app", "second-app"} {
		// Both tabs start without an existing browser-binding cookie, as can
		// happen before either response reaches a newly opened browser.
		start := httptest.NewRequest(http.MethodGet, origin.String()+"/oidc/authorize?client_id="+clientID, nil)
		response := httptest.NewRecorder()
		h.StartOIDCAuthorization(response, start, authorizer.request)
		if response.Code != http.StatusSeeOther {
			t.Fatalf("start %s status=%d body=%s", clientID, response.Code, response.Body.String())
		}
		jar.SetCookies(origin, response.Result().Cookies())
		continuations = append(continuations, response.Header().Get("Location"))
	}
	if len(jar.Cookies(origin)) != 2 {
		t.Fatalf("parallel pending requests share a cookie: %#v", jar.Cookies(origin))
	}
	firstTarget, _ := url.Parse(origin.String() + continuations[0])
	missingBinding := httptest.NewRequest(http.MethodGet, firstTarget.String(), nil)
	missingBinding.SetPathValue("collection", def.ID)
	denied := httptest.NewRecorder()
	h.AuthorizeOIDC(denied, missingBinding)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("request without browser binding accepted: %d", denied.Code)
	}
	for index, continuation := range continuations {
		request := httptest.NewRequest(http.MethodGet, origin.String()+continuation, nil)
		request.SetPathValue("collection", def.ID)
		for _, cookie := range jar.Cookies(request.URL) {
			request.AddCookie(cookie)
		}
		request.AddCookie(&http.Cookie{Name: h.sessionCookieName(def.ID), Value: session.Token})
		authorizer.completed = false
		response := httptest.NewRecorder()
		h.AuthorizeOIDC(response, request)
		if !authorizer.completed {
			t.Fatalf("authorization %d lost its binding: status=%d body=%s", index, response.Code, response.Body.String())
		}
		jar.SetCookies(origin, response.Result().Cookies())
		if got, want := len(jar.Cookies(origin)), len(continuations)-index-1; got != want {
			t.Fatalf("completion cleared another request's cookie: got=%d want=%d", got, want)
		}
	}
}
