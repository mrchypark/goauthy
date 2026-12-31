package login

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/cimd"
	"github.com/mrchypark/goauthy/internal/dcr"
	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/rbac"
)

func TestDCRAdminReturnsToApplicationWithResource(t *testing.T) {
	t.Run("DCR only", func(t *testing.T) { testDCRAdminCallback(t, false) })
	t.Run("DCR with independent CIMD policy", func(t *testing.T) { testDCRAdminCallback(t, true) })
}

func testDCRAdminCallback(t *testing.T, enableCIMD bool) {
	const root = "https://api.example.test"
	const resource = root + "/mcp"
	const redirect = "https://client.example.test/callback"
	h, db := testHandlerWithDB(t, false)
	ctx := t.Context()
	if _, err := rbac.NewStore(db).EnsureBootstrapPrincipal(ctx, "user-1", []string{rbac.AdminRole}, nil); err != nil {
		t.Fatal(err)
	}
	policy, err := dcr.NewScopePolicy([]string{"goauthy.read"}, []string{"goauthy.read"})
	if err != nil {
		t.Fatal(err)
	}
	keys := testOIDCKeyring(t)
	key, err := oidc.EnsureSigningKey(ctx, db, keys, h.issuer, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := []string{root, resource}
	if enableCIMD {
		bootstrap = []string{root}
	}
	resources := []string{root, resource}
	cfg := oauth.OIDCConfig{
		Issuer: h.issuer, DCRAllowedResources: resources, DynamicClientScopePolicy: policy,
		LoadSigningKey: func(context.Context) (oidc.SigningKey, error) { return key, nil },
	}
	if enableCIMD {
		cfg.CIMD, err = cimd.NewResolver(db, cimd.NewFetcher())
		if err != nil {
			t.Fatal(err)
		}
		cfg.CIMDPolicy, err = oauth.ParseCIMDPolicy("[]", "openid", resources)
		if err != nil {
			t.Fatal(err)
		}
	}
	h.oauth, err = oauth.NewServerWithOIDC(ctx, db, []byte(strings.Repeat("x", 32)), "browser-client", "0123456789abcdef", "http://localhost/callback", bootstrap, cfg)
	if err != nil {
		t.Fatal(err)
	}
	store := dcr.NewStore(db, dcr.Config{Keyring: keys, ScopePolicy: policy})
	handler, err := dcr.NewHandler(store, h.issuer, "", dcr.HandlerConfig{Anonymous: true, AnonymousRateLimitWindow: time.Minute, AllowedResources: resources})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/oidc/register", strings.NewReader(`{"redirect_uris":["`+redirect+`"],"token_endpoint_auth_method":"none"}`))
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req.WithContext(browser.ContextWithPeerIP(ctx, "192.0.2.1")))
	var reg struct {
		ClientID string `json:"client_id"`
	}
	if response.Code != 201 || json.Unmarshal(response.Body.Bytes(), &reg) != nil || reg.ClientID == "" {
		t.Fatalf("DCR status %d", response.Code)
	}

	q := authorizeValues()
	q.Set("resource", resource)
	q.Set("client_id", reg.ClientID)
	q.Set("redirect_uri", redirect)
	q.Set("scope", "goauthy.read")
	page := httptest.NewRecorder()
	h.Authorize(page, httptest.NewRequest(http.MethodGet, authorizePath+"?"+q.Encode(), nil))
	match := interactionPattern.FindStringSubmatch(page.Body.String())
	if page.Code != 200 || len(match) != 2 || len(page.Result().Cookies()) != 1 {
		t.Fatalf("authorize status %d", page.Code)
	}
	login := httptest.NewRecorder()
	h.Login(login, postLogin(page.Result().Cookies()[0], match[1], "alice", "correct password"))
	loc, err := url.Parse(login.Header().Get("Location"))
	if err != nil || login.Code != 303 || loc.Scheme+"://"+loc.Host+loc.Path != redirect || loc.Query().Get("code") == "" || loc.Query().Get("state") != q.Get("state") || loc.Query().Get("iss") != h.issuer {
		t.Fatalf("expected app callback with code and state, status %d", login.Code)
	}

	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {reg.ClientID}, "resource": {resource}, "code": {loc.Query().Get("code")}, "redirect_uri": {redirect}, "code_verifier": {strings.Repeat("v", 43)}}
	exchange := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(form.Encode()))
	exchange.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	token := httptest.NewRecorder()
	h.oauth.TokenHandler().ServeHTTP(token, exchange)
	var result struct {
		Access string `json:"access_token"`
	}
	if token.Code != 200 || json.Unmarshal(token.Body.Bytes(), &result) != nil || result.Access == "" {
		t.Fatalf("exchange status %d", token.Code)
	}
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.PublicJWK}}
	claims, err := oidc.VerifyAccessToken(result.Access, jwks, h.issuer, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(claims.Audience) != 2 || claims.Audience[0] != reg.ClientID || claims.Audience[1] != resource {
		t.Fatal("expected client ID and only the requested resource in aud")
	}
}
