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
)

type oidcAuthorizationServerStub struct {
	request   oauth.AuthorizationRequest
	completed bool
	granted   bool
	denied    bool
}

func (s *oidcAuthorizationServerStub) ValidateAuthorizationRequest(*http.Request) (oauth.AuthorizationRequest, error) {
	return s.request, nil
}

func (*oidcAuthorizationServerStub) WriteLoginRequired(http.ResponseWriter, *http.Request)   {}
func (*oidcAuthorizationServerStub) WriteConsentRequired(http.ResponseWriter, *http.Request) {}
func (s *oidcAuthorizationServerStub) WriteAuthorizationDenied(http.ResponseWriter, *http.Request) {
	s.denied = true
}
func (*oidcAuthorizationServerStub) ConsentRequired(string) bool { return false }
func (*oidcAuthorizationServerStub) ConsentCovers(context.Context, string, string, []string) (bool, error) {
	return true, nil
}
func (s *oidcAuthorizationServerStub) GrantConsent(context.Context, string, string, []string) error {
	s.granted = true
	return nil
}
func (s *oidcAuthorizationServerStub) CompleteUserTableAuthorization(http.ResponseWriter, *http.Request, string, string, []string, time.Time, string, string) {
	s.completed = true
}

type oidcAuthorizationStoreStub struct {
	authorization OIDCAuthorization
	session       OIDCTableSession
	consumed      bool
}

func (*oidcAuthorizationStoreStub) CreateOIDCAuthorization(context.Context, OIDCAuthorization) (string, error) {
	return "", ErrInvalid
}
func (s *oidcAuthorizationStoreStub) LoadOIDCAuthorization(context.Context, string, string, string) (OIDCAuthorization, error) {
	return s.authorization, nil
}
func (s *oidcAuthorizationStoreStub) ConsumeOIDCAuthorization(context.Context, string, string, string) (OIDCAuthorization, error) {
	s.consumed = true
	return s.authorization, nil
}
func (s *oidcAuthorizationStoreStub) MarkOIDCAuthorizationAuthenticated(_ context.Context, _ string, _ string, _ string, _ string) error {
	s.authorization.AuthenticatedSessionDigest = s.session.ID
	return nil
}
func (s *oidcAuthorizationStoreStub) OIDCTableSession(context.Context, string, string) (OIDCTableSession, error) {
	return s.session, nil
}

type emailOTPSenderStub struct{}

func (emailOTPSenderStub) SendOTPForSubject(context.Context, string, string, string, time.Time) error {
	return nil
}
func (emailOTPSenderStub) VerifyOTPCode(context.Context, string, string) (bool, error) {
	return false, nil
}

func TestOIDCAuthorizationFormActionPreservesRequestForPost(t *testing.T) {
	s, ctx := testStore(t)
	def := emailCollection()
	oidcEnabled := true
	def.OIDCEnabled = &oidcEnabled
	def.AuthMethods = []string{"password"}
	if _, err := s.CreateDefinition(ctx, def, allowAll()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register(ctx, def.ID, RegistrationInput{Identifier: "member@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Member"}}); err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(s, "https://id.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	const token = "request-token"
	server := &oidcAuthorizationServerStub{request: oauth.AuthorizationRequest{UserTableID: def.ID, ClientID: "client", RequestedScopes: []string{"openid"}}}
	requests := &oidcAuthorizationStoreStub{authorization: OIDCAuthorization{TableID: def.ID, BrowserBinding: strings.Repeat("b", 43), OriginalURL: "/oidc/authorize?client_id=client", ExpiresAt: time.Now().Add(time.Minute)}, session: OIDCTableSession{UserID: "member", CreatedAt: time.Now(), ID: strings.Repeat("s", 43), Method: "password"}}
	if err := h.ConfigureOIDCAuthorization(server, requests); err != nil {
		t.Fatal(err)
	}

	get := httptest.NewRequest(http.MethodGet, "https://id.example.test/auth/user-tables/members/authorize?request="+token, nil)
	get.SetPathValue("collection", def.ID)
	binding := strings.Repeat("b", 43)
	get.AddCookie(&http.Cookie{Name: h.oidcAuthorizationCookieName(def.ID, token), Value: binding})
	getResponse := httptest.NewRecorder()
	h.AuthorizeOIDC(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `action="/auth/user-tables/members/authorize?request=`+token+`"`) {
		t.Fatalf("rendered login=%d body=%s", getResponse.Code, getResponse.Body.String())
	}
	if !strings.Contains(getResponse.Body.String(), `href="/auth/user-tables/members/signup?request=`+token+`"`) {
		t.Fatalf("OIDC login omitted signup continuation: %s", getResponse.Body.String())
	}
	consentResponse := httptest.NewRecorder()
	h.renderOIDCConsent(consentResponse, get, defToDefinition(t, s, ctx, def.ID), token, server.request)
	if consentResponse.Code != http.StatusOK || !strings.Contains(consentResponse.Body.String(), `action="/auth/user-tables/members/authorize?request=`+token+`"`) {
		t.Fatalf("rendered consent=%d body=%s", consentResponse.Code, consentResponse.Body.String())
	}
	var csrf string
	for _, cookie := range getResponse.Result().Cookies() {
		if cookie.Name == h.csrfCookieName(def.ID) {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("OIDC login did not issue CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf}, "request": {token}, "method": {"password"}, "identifier": {"member@example.test"}, "password": {"X7!cobalt-river"}}
	post := httptest.NewRequest(http.MethodPost, "https://id.example.test/auth/user-tables/members/authorize?request="+token, strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.SetPathValue("collection", def.ID)
	post.AddCookie(&http.Cookie{Name: h.oidcAuthorizationCookieName(def.ID, token), Value: binding})
	post.AddCookie(&http.Cookie{Name: h.csrfCookieName(def.ID), Value: csrf})
	postResponse := httptest.NewRecorder()
	h.AuthorizeOIDC(postResponse, post)
	if !server.completed {
		t.Fatalf("POST did not complete authorization: status=%d body=%s", postResponse.Code, postResponse.Body.String())
	}
}

func defToDefinition(t *testing.T, s *Store, ctx context.Context, id string) Definition {
	t.Helper()
	d, err := s.PublicDefinition(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestRenderOIDCLoginRetainsEmailForOTP(t *testing.T) {
	s, _ := testStore(t)
	s.ConfigureEmailOTP(emailOTPSenderStub{})
	h, err := NewHandler(s, "https://id.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	h.renderOIDCLogin(response, httptest.NewRequest(http.MethodPost, "https://id.example.test/auth/user-tables/members/authorize", nil), Definition{ID: "members", Identifier: "email", AuthMethods: []string{"email_otp"}}, "request-token", "member@example.test")
	body := response.Body.String()
	if !strings.Contains(body, `value="member@example.test"`) || !strings.Contains(body, "Sign in with email code") {
		t.Fatalf("email OTP continuation missing: %s", body)
	}
}

func TestOIDCReauthenticateAcceptsFreshForcedLogin(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	authorization := OIDCAuthorization{ExpiresAt: now.Add(oidcAuthorizationLifetime), AuthenticatedSessionDigest: strings.Repeat("s", 43)}
	session := OIDCTableSession{CreatedAt: now.Add(time.Second), ID: strings.Repeat("s", 43)}
	zero := int64(0)
	for _, request := range []oauth.AuthorizationRequest{{Prompt: []string{"login"}}, {Prompt: []string{"select_account"}}, {MaxAgeSeconds: &zero}} {
		if oidcReauthenticate(request, authorization, session, now.Add(time.Second)) {
			t.Fatalf("fresh session still requires login: %#v", request)
		}
	}
	stale := OIDCTableSession{CreatedAt: now.Add(time.Second), ID: strings.Repeat("x", 43)}
	if !oidcReauthenticate(oauth.AuthorizationRequest{Prompt: []string{"select_account"}}, authorization, stale, now) {
		t.Fatal("pre-authorization session bypassed prompt=select_account")
	}
	if !oidcReauthenticate(oauth.AuthorizationRequest{Prompt: []string{"login"}}, authorization, stale, now) {
		t.Fatal("pre-authorization session bypassed prompt=login")
	}
}

func TestOIDCConsentDecisionRequiresFreshLoginButDenialDoesNot(t *testing.T) {
	zero := int64(0)
	positive := int64(60)
	for name, authorizationRequest := range map[string]oauth.AuthorizationRequest{
		"prompt login":         {ClientID: "client", Prompt: []string{"login"}, RequestedScopes: []string{"openid"}},
		"max age zero":         {ClientID: "client", MaxAgeSeconds: &zero, RequestedScopes: []string{"openid"}},
		"positive max age":     {ClientID: "client", MaxAgeSeconds: &positive, RequestedScopes: []string{"openid"}},
		"combined constraints": {ClientID: "client", Prompt: []string{"login"}, MaxAgeSeconds: &positive, RequestedScopes: []string{"openid"}},
	} {
		for _, decision := range []string{"allow", "deny"} {
			t.Run(name+" "+decision, func(t *testing.T) {
				s, ctx := testStore(t)
				def := emailCollection()
				oidcEnabled := true
				def.OIDCEnabled = &oidcEnabled
				if _, err := s.CreateDefinition(ctx, def, allowAll()); err != nil {
					t.Fatal(err)
				}
				h, err := NewHandler(s, "https://id.example.test", nil)
				if err != nil {
					t.Fatal(err)
				}
				authorizationRequest.UserTableID = def.ID
				server := &oidcAuthorizationServerStub{request: authorizationRequest}
				requests := &oidcAuthorizationStoreStub{
					authorization: OIDCAuthorization{TableID: def.ID, BrowserBinding: strings.Repeat("b", 43), OriginalURL: "/oidc/authorize?client_id=client", ExpiresAt: time.Now().Add(oidcAuthorizationLifetime)},
					session:       OIDCTableSession{UserID: "member", CreatedAt: time.Time{}, ID: strings.Repeat("s", 43), Method: "password"},
				}
				if err := h.ConfigureOIDCAuthorization(server, requests); err != nil {
					t.Fatal(err)
				}
				const token = "request-token"
				binding := strings.Repeat("b", 43)
				csrf := strings.Repeat("c", 43)
				form := url.Values{"csrf_token": {csrf}, "request": {token}, "decision": {decision}}
				request := httptest.NewRequest(http.MethodPost, "https://id.example.test/auth/user-tables/members/authorize?request="+token, strings.NewReader(form.Encode()))
				request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				request.SetPathValue("collection", def.ID)
				request.AddCookie(&http.Cookie{Name: h.oidcAuthorizationCookieName(def.ID, token), Value: binding})
				request.AddCookie(&http.Cookie{Name: h.csrfCookieName(def.ID), Value: csrf})
				request.AddCookie(&http.Cookie{Name: h.sessionCookieName(def.ID), Value: "live-session-token"})
				response := httptest.NewRecorder()
				h.AuthorizeOIDC(response, request)
				if decision == "allow" {
					if server.completed || server.granted || requests.consumed || !strings.Contains(response.Body.String(), "Sign in") {
						t.Fatalf("stale allow bypassed fresh login: completed=%t granted=%t consumed=%t body=%s", server.completed, server.granted, requests.consumed, response.Body.String())
					}
					requests.authorization.AuthenticatedSessionDigest = requests.session.ID
					requests.session.CreatedAt = time.Now()
					freshRequest := httptest.NewRequest(http.MethodPost, request.URL.String(), strings.NewReader(form.Encode()))
					freshRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					freshRequest.SetPathValue("collection", def.ID)
					for _, cookie := range request.Cookies() {
						freshRequest.AddCookie(cookie)
					}
					freshResponse := httptest.NewRecorder()
					h.AuthorizeOIDC(freshResponse, freshRequest)
					if !server.completed || !server.granted || !requests.consumed {
						t.Fatalf("fresh allow rejected: completed=%t granted=%t consumed=%t status=%d body=%s", server.completed, server.granted, requests.consumed, freshResponse.Code, freshResponse.Body.String())
					}
					return
				}
				if !server.denied || !requests.consumed || server.completed || server.granted {
					t.Fatalf("deny result: denied=%t consumed=%t completed=%t granted=%t", server.denied, requests.consumed, server.completed, server.granted)
				}
			})
		}
	}
}

func TestOIDCForcedLoginStillHonorsPositiveMaxAge(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	maxAge := int64(60)
	session := OIDCTableSession{CreatedAt: now, ID: strings.Repeat("s", 43)}
	authorization := OIDCAuthorization{AuthenticatedSessionDigest: session.ID}
	request := oauth.AuthorizationRequest{Prompt: []string{"login"}, MaxAgeSeconds: &maxAge}
	if oidcReauthenticate(request, authorization, session, now.Add(59*time.Second)) {
		t.Fatal("fresh forced authentication rejected")
	}
	if !oidcReauthenticate(request, authorization, session, now.Add(60*time.Second)) {
		t.Fatal("forced authentication proof bypassed positive max_age after delayed consent")
	}
}

func TestOIDCCompletionRechecksAuthenticationFreshness(t *testing.T) {
	maxAge := int64(60)
	for _, test := range []struct {
		name    string
		request oauth.AuthorizationRequest
		marked  bool
	}{
		{name: "unproven forced login", request: oauth.AuthorizationRequest{Prompt: []string{"login"}}},
		{name: "expired positive max age", request: oauth.AuthorizationRequest{MaxAgeSeconds: &maxAge}, marked: true},
		{name: "expired combined constraint", request: oauth.AuthorizationRequest{Prompt: []string{"login"}, MaxAgeSeconds: &maxAge}, marked: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := &oidcAuthorizationServerStub{request: test.request}
			session := OIDCTableSession{CreatedAt: time.Now().Add(-2 * time.Minute), ID: strings.Repeat("s", 43), UserID: "member", Method: "password"}
			authorization := OIDCAuthorization{TableID: "members"}
			if test.marked {
				authorization.AuthenticatedSessionDigest = session.ID
			}
			requests := &oidcAuthorizationStoreStub{authorization: authorization}
			handler := &Handler{oidcAuthorization: server, oidcRequests: requests}
			original := httptest.NewRequest(http.MethodGet, "https://id.example.test/oidc/authorize", nil)
			if handler.completeOIDCAuthorization(httptest.NewRecorder(), original, "members", "request-token", "binding", session) || server.completed {
				t.Fatal("completion accepted insufficiently fresh authentication")
			}
		})
	}
}

func TestDCRTableRequiresConsentAndStableRoute(t *testing.T) {
	request := oauth.AuthorizationRequest{UserTableID: "members", UntrustedClient: true}
	h := &Handler{oidcAuthorization: &oidcAuthorizationServerStub{request: request}}
	if needed, err := h.oidcConsentNeeded(t.Context(), request, "members", "user1"); err != nil || !needed {
		t.Fatal("untrusted client must require consent")
	}
	if _, _, err := h.oidcOriginalRequest(httptest.NewRequest(http.MethodGet, "/authorize", nil), OIDCAuthorization{TableID: "other", OriginalURL: "/oidc/authorize?client_id=dcr"}); err == nil {
		t.Fatal("changed route accepted")
	}
}
