package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/cimd"
	"github.com/mrchypark/goauthy/internal/dcr"
	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/ory/fosite"
)

func TestCIMDClaudeCodeNativeLoopbackFlow(t *testing.T) {
	const (
		clientID = "https://claude.ai/oauth/claude-code-client-metadata"
		resource = "https://mcp.example.test/v1"
	)
	claudeMeta := cimd.Metadata{
		ID:              clientID,
		Name:            "Claude Code",
		ApplicationType: "native",
		RedirectURIs:    []string{"http://localhost/callback", "http://127.0.0.1/callback"},
		GrantTypes:      []string{"authorization_code", "refresh_token"},
	}

	bootstrap := []string{resource}
	cimdPolicy, err := ParseCIMDPolicy(`["`+resource+`"]`, "openid offline_access", bootstrap)
	if err != nil {
		t.Fatalf("ParseCIMDPolicy: %v", err)
	}
	newServer := func(loopback bool) (*Server, string) {
		t.Helper()
		db := oauthTestDB(t)
		seedOAuthUser(t, db, "user-1")
		key := oidcTestKey(t)
		srv, err := NewServerWithOIDC(t.Context(), db, randomSecret(t), testClientID, testClientSecret, testRedirectURI, bootstrap, OIDCConfig{
			Issuer:                   oidcTestIssuer,
			LoadSigningKey:           func(context.Context) (oidc.SigningKey, error) { return key, nil },
			RFC8252LoopbackRedirects: loopback,
			CIMD:                     &fakeCIMDResolver{metadata: claudeMeta},
			CIMDPolicy:               cimdPolicy,
		})
		if err != nil {
			t.Fatalf("NewServerWithOIDC: %v", err)
		}
		sid := oidcTestSessionID(7)
		ensureOIDCTestBrowserSession(t, srv, sid)
		return srv, sid
	}

	server, sid := newServer(true)

	// 1. Omitting redirect_uri must fail closed for portless loopback templates.
	{
		verifier := "claude-code-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
		sum := sha256.Sum256([]byte(verifier))
		challenge := base64.RawURLEncoding.EncodeToString(sum[:])
		q := url.Values{
			"response_type":         {"code"},
			"client_id":             {clientID},
			"scope":                 {"openid offline_access"},
			"resource":              {resource},
			"state":                 {"state-missing-redirect"},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
		}
		req := httptest.NewRequest(http.MethodGet, "/oidc/authorize?"+q.Encode(), nil)
		if _, err := server.parseAuthorizationRequest(req); err == nil {
			t.Fatal("expected omitted redirect_uri to be rejected for portless loopback template")
		}
	}

	// 2. Non-loopback or subdomain redirects must be rejected.
	for _, badRedirect := range []string{
		"http://evil.example/callback",
		"http://sub.localhost:54321/callback",
		"http://localhost:54321/wrong",
	} {
		verifier := "claude-code-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
		sum := sha256.Sum256([]byte(verifier))
		challenge := base64.RawURLEncoding.EncodeToString(sum[:])
		q := url.Values{
			"response_type":         {"code"},
			"client_id":             {clientID},
			"redirect_uri":          {badRedirect},
			"scope":                 {"openid offline_access"},
			"resource":              {resource},
			"state":                 {"state-bad-redirect"},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
		}
		req := httptest.NewRequest(http.MethodGet, "/oidc/authorize?"+q.Encode(), nil)
		if _, err := server.parseAuthorizationRequest(req); err == nil {
			t.Fatalf("expected redirect_uri %q to be rejected", badRedirect)
		}
	}

	// 3. Full authorize -> token -> refresh_token flow for both http://localhost:<port>/callback and http://127.0.0.1:<port>/callback.
	for _, redirectURI := range []string{
		"http://localhost:54321/callback",
		"http://127.0.0.1:54322/callback",
	} {
		t.Run(redirectURI, func(t *testing.T) {
			verifier := "claude-code-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
			sum := sha256.Sum256([]byte(verifier))
			challenge := base64.RawURLEncoding.EncodeToString(sum[:])
			q := url.Values{
				"response_type":         {"code"},
				"client_id":             {clientID},
				"redirect_uri":          {redirectURI},
				"scope":                 {"openid offline_access"},
				"resource":              {resource},
				"state":                 {"state-ok-0123456789abcdef"},
				"nonce":                 {"nonce-ok-0123456789abcdef"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"S256"},
			}
			authReq := httptest.NewRequest(http.MethodGet, "/oidc/authorize?"+q.Encode(), nil)
			w := httptest.NewRecorder()
			server.CompleteAuthorizationWithSession(w, authReq, "user-1", []string{"openid", "offline_access"}, time.Now(), sid, oidcAuthMethodPwd)
			loc, err := url.Parse(w.Header().Get("Location"))
			if err != nil {
				t.Fatalf("parse Location: %v (status=%d body=%s)", err, w.Code, w.Body.String())
			}
			if !strings.HasPrefix(w.Header().Get("Location"), redirectURI+"?") {
				t.Fatalf("unexpected Location: %s (status=%d)", w.Header().Get("Location"), w.Code)
			}
			code := loc.Query().Get("code")
			if code == "" {
				t.Fatalf("missing authorization code in Location: %s", w.Header().Get("Location"))
			}

			// Redeeming the code with a mismatched localhost port or omitted redirect_uri must fail.
			for _, wrongRedirect := range []string{"http://localhost:54329/callback", ""} {
				badForm := url.Values{
					"grant_type":    {"authorization_code"},
					"client_id":     {clientID},
					"code":          {code},
					"code_verifier": {verifier},
					"resource":      {resource},
				}
				if wrongRedirect != "" {
					badForm.Set("redirect_uri", wrongRedirect)
				}
				badReq := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(badForm.Encode()))
				badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				badW := httptest.NewRecorder()
				server.TokenHandler().ServeHTTP(badW, badReq)
				if badW.Code == http.StatusOK {
					t.Fatalf("expected token redemption with wrong redirect_uri %q to fail", wrongRedirect)
				}
			}

			// Exchange authorization_code for access + refresh tokens.
			tokenForm := url.Values{
				"grant_type":    {"authorization_code"},
				"client_id":     {clientID},
				"code":          {code},
				"redirect_uri":  {redirectURI},
				"code_verifier": {verifier},
				"resource":      {resource},
			}
			tokenReq := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(tokenForm.Encode()))
			tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			tokenW := httptest.NewRecorder()
			server.TokenHandler().ServeHTTP(tokenW, tokenReq)
			if tokenW.Code != http.StatusOK {
				t.Fatalf("token exchange status=%d body=%s", tokenW.Code, tokenW.Body.String())
			}
			var tokenResp struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
			}
			if err := json.Unmarshal(tokenW.Body.Bytes(), &tokenResp); err != nil {
				t.Fatalf("decode token response: %v", err)
			}
			if tokenResp.AccessToken == "" || tokenResp.RefreshToken == "" {
				t.Fatalf("expected access and refresh tokens, got %+v", tokenResp)
			}

			// Refresh token exchange.
			refreshForm := url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {clientID},
				"refresh_token": {tokenResp.RefreshToken},
				"resource":      {resource},
			}
			refreshReq := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(refreshForm.Encode()))
			refreshReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			refreshW := httptest.NewRecorder()
			server.TokenHandler().ServeHTTP(refreshW, refreshReq)
			if refreshW.Code != http.StatusOK {
				t.Fatalf("refresh status=%d body=%s", refreshW.Code, refreshW.Body.String())
			}
		})
	}

	// 4. When RFC8252LoopbackRedirects is disabled, ephemeral port matching must fail closed.
	disabledServer, _ := newServer(false)
	{
		verifier := "claude-code-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
		sum := sha256.Sum256([]byte(verifier))
		challenge := base64.RawURLEncoding.EncodeToString(sum[:])
		q := url.Values{
			"response_type":         {"code"},
			"client_id":             {clientID},
			"redirect_uri":          {"http://localhost:54321/callback"},
			"scope":                 {"openid"},
			"resource":              {resource},
			"state":                 {"state-disabled"},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
		}
		req := httptest.NewRequest(http.MethodGet, "/oidc/authorize?"+q.Encode(), nil)
		if _, err := disabledServer.parseAuthorizationRequest(req); err == nil {
			t.Fatal("expected http://localhost:54321/callback to be rejected when RFC8252LoopbackRedirects is false")
		}
	}
}

func TestNewEphemeralClientRecordLoopbackGuards(t *testing.T) {
	const clientID = "https://claude.ai/oauth/claude-code-client-metadata"
	if _, err := newEphemeralClientRecord(ephemeralClientRecord{
		ID:              clientID,
		ApplicationType: "native",
		RedirectURIs:    []string{"http://localhost/callback", "http://127.0.0.1/callback"},
		Scopes:          []string{"openid"},
	}); err != nil {
		t.Fatalf("expected native public ephemeral client with loopback redirects to succeed, got %v", err)
	}
	for _, tc := range []struct {
		name   string
		record ephemeralClientRecord
	}{
		{"web with loopback", ephemeralClientRecord{ID: clientID, ApplicationType: "web", RedirectURIs: []string{"http://localhost/callback"}, Scopes: []string{"openid"}}},
		{"omitted app type with loopback", ephemeralClientRecord{ID: clientID, RedirectURIs: []string{"http://localhost/callback"}, Scopes: []string{"openid"}}},
		{"invalid app type", ephemeralClientRecord{ID: clientID, ApplicationType: "cli", RedirectURIs: []string{"https://claude.ai/callback"}, Scopes: []string{"openid"}}},
		{"private_key_jwt with loopback", ephemeralClientRecord{ID: clientID, ApplicationType: "native", RedirectURIs: []string{"http://localhost/callback"}, Scopes: []string{"openid"}, TokenEndpointAuthMethod: "private_key_jwt", TokenEndpointAuthSigningAlg: "ES256"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := newEphemeralClientRecord(tc.record); err == nil {
				t.Fatalf("expected %s to fail", tc.name)
			}
		})
	}
	// Verify applyLocalhostRedirectOverride does not mutate the original client slice.
	orig := &fosite.DefaultClient{ID: "dyn-1", Public: true, RedirectURIs: []string{"http://localhost/callback"}}
	ctx := t.Context()
	if got := applyLocalhostRedirectOverride(ctx, orig); got != orig {
		t.Fatal("expected unmodified client when no override is in context")
	}
}

func TestDCRLocalhostLoopbackAuthorizationAndToken(t *testing.T) {
	db := oauthTestDB(t)
	seedOAuthUser(t, db, "user-1")
	key := oidcTestKey(t)
	server, err := NewServerWithOIDC(t.Context(), db, randomSecret(t), testClientID, testClientSecret, testRedirectURI, nil, OIDCConfig{
		Issuer:                   oidcTestIssuer,
		LoadSigningKey:           func(context.Context) (oidc.SigningKey, error) { return key, nil },
		RFC8252LoopbackRedirects: true,
	})
	if err != nil {
		t.Fatalf("NewServerWithOIDC: %v", err)
	}
	sid := oidcTestSessionID(8)
	ensureOIDCTestBrowserSession(t, server, sid)

	reg, err := server.store.dynamicClients.Create(t.Context(), dcr.CreateRequest{
		ClientID:                "dcr-localhost-native",
		Name:                    "DCR Localhost Native",
		RedirectURIs:            []string{"http://localhost/callback"},
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		Scopes:                  []string{"openid"},
		TokenEndpointAuthMethod: dcr.TokenEndpointAuthNone,
	})
	if err != nil {
		t.Fatalf("dcr Create: %v", err)
	}

	const redirectURI = "http://localhost:54399/callback"
	verifier := "dcr-localhost-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {reg.ClientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"openid"},
		"state":                 {"dcr-state-0123456789abcdef"},
		"nonce":                 {"dcr-nonce-0123456789abcdef"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	w := httptest.NewRecorder()
	server.CompleteAuthorizationWithSession(w, httptest.NewRequest(http.MethodGet, "/oidc/authorize?"+q.Encode(), nil), "user-1", []string{"openid"}, time.Now(), sid, oidcAuthMethodPwd)
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || !strings.HasPrefix(w.Header().Get("Location"), redirectURI+"?") || loc.Query().Get("code") == "" {
		t.Fatalf("authorize status=%d location=%q err=%v", w.Code, w.Header().Get("Location"), err)
	}

	tokenForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {reg.ClientID},
		"code":          {loc.Query().Get("code")},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	tokenReq := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(tokenForm.Encode()))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenW := httptest.NewRecorder()
	server.TokenHandler().ServeHTTP(tokenW, tokenReq)
	if tokenW.Code != http.StatusOK {
		t.Fatalf("DCR localhost token exchange status=%d body=%s", tokenW.Code, tokenW.Body.String())
	}
}
