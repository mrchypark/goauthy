package logincollection

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/upstreamprovider"
)

func TestOIDCProviderProvesFreshAuthenticationForPendingRequest(t *testing.T) {
	zero, positive := int64(0), int64(60)
	for _, constraint := range []struct {
		name   string
		prompt []string
		maxAge *int64
	}{
		{"prompt", []string{"login"}, nil}, {"zero", nil, &zero}, {"positive", nil, &positive},
	} {
		for _, fresh := range []bool{false, true} {
			name := constraint.name + "/stale"
			if fresh {
				name = constraint.name + "/fresh"
			}
			t.Run(name, func(t *testing.T) {
				s, h, _, txs, _ := oidcTestHandler(t, true)
				ctx := context.Background()
				now := time.Now().UTC()
				s.now = func() time.Time { return now }
				h.oidc.now = s.now
				definition, err := s.GetDefinition(ctx, "members", allowAll())
				if err != nil {
					t.Fatal(err)
				}
				enabled := true
				input := emailCollection()
				input.ProviderIDs = []string{"google"}
				input.OIDCEnabled = &enabled
				if _, err := s.UpdateDefinition(ctx, "members", definition.Revision, input, allowAll()); err != nil {
					t.Fatal(err)
				}
				authorizer := &oidcAuthorizationServerStub{request: oauth.AuthorizationRequest{ClientID: "client", UserTableID: "members", RequestedScopes: []string{"openid"}, Prompt: constraint.prompt, MaxAgeSeconds: constraint.maxAge}}
				if err := h.ConfigureOIDCAuthorization(authorizer, s); err != nil {
					t.Fatal(err)
				}
				binding, bindingDigest, err := newToken()
				if err != nil {
					t.Fatal(err)
				}
				token, err := s.CreateOIDCAuthorization(ctx, OIDCAuthorization{TableID: "members", BrowserBinding: bindingDigest, OriginalURL: "/oidc/authorize?client_id=client", ExpiresAt: now.Add(oidcAuthorizationLifetime)})
				if err != nil {
					t.Fatal(err)
				}
				origin, _ := url.Parse("https://id.example.test")
				jar, _ := cookiejar.New(nil)
				cookieResponse := httptest.NewRecorder()
				h.setOIDCAuthorizationCookie(cookieResponse, "members", token, binding)
				jar.SetCookies(origin, cookieResponse.Result().Cookies())
				start := httptest.NewRequest(http.MethodGet, origin.String()+"/auth/user-tables/members/oidc/google/start?request="+url.QueryEscape(token), nil)
				start.SetPathValue("collection", "members")
				start.SetPathValue("provider", "google")
				for _, cookie := range jar.Cookies(start.URL) {
					start.AddCookie(cookie)
				}
				response := httptest.NewRecorder()
				h.OIDCStart(response, start)
				if response.Code != http.StatusFound {
					t.Fatalf("start=%d %s", response.Code, response.Body.String())
				}
				target, err := url.Parse(response.Header().Get("Location"))
				if err != nil {
					t.Fatal(err)
				}
				if target.Query().Get("prompt") != "login" || target.Query().Get("max_age") != "0" {
					t.Fatalf("upstream freshness missing: %s", target.RawQuery)
				}
				tx := txs.txs[upstreamprovider.DigestSHA256(target.Query().Get("state"))]
				h.oidc.exchange = func(upstreamprovider.Config, string) (upstreamprovider.TokenExchanger, error) {
					return testExchanger{token: tx.Nonce}, nil
				}
				h.oidc.verify = func(upstreamprovider.Config) (upstreamprovider.TokenVerifier, error) {
					if fresh {
						return testVerifier{now: now}, nil
					}
					return staleAuthTimeVerifier{now: now}, nil
				}
				jar.SetCookies(origin, response.Result().Cookies())
				callback := httptest.NewRequest(http.MethodGet, origin.String()+"/upstream/google/callback?state="+url.QueryEscape(target.Query().Get("state"))+"&code=code", nil)
				callback.SetPathValue("providerID", "google")
				for _, cookie := range jar.Cookies(callback.URL) {
					callback.AddCookie(cookie)
				}
				if _, err := callback.Cookie(h.oidcAuthorizationCookieName("members", token)); err != nil {
					t.Fatal("pending binding cookie does not reach provider callback")
				}
				completed := httptest.NewRecorder()
				h.oidc.Callback(completed, callback)
				if !fresh {
					if completed.Code != http.StatusUnauthorized {
						t.Fatalf("stale callback=%d", completed.Code)
					}
					return
				}
				if completed.Code != http.StatusSeeOther {
					t.Fatalf("fresh callback=%d %s", completed.Code, completed.Body.String())
				}
				jar.SetCookies(origin, completed.Result().Cookies())
				resume := httptest.NewRequest(http.MethodGet, origin.String()+completed.Header().Get("Location"), nil)
				resume.SetPathValue("collection", "members")
				for _, cookie := range jar.Cookies(resume.URL) {
					resume.AddCookie(cookie)
				}
				h.AuthorizeOIDC(httptest.NewRecorder(), resume)
				if !authorizer.completed {
					t.Fatal("fresh provider login returned to login instead of completing")
				}
			})
		}
	}
}
