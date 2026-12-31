package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/mrchypark/goauthy/internal/cimd"
	"github.com/mrchypark/goauthy/internal/oidc"
)

func postCIMDToken(server *Server, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	server.TokenHandler().ServeHTTP(rec, req)
	return rec
}

func signCIMDAssertion(t *testing.T, key *rsa.PrivateKey, kid, clientID, audience, jti string, exp time.Time) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid),
	)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := json.Marshal(map[string]any{
		"iss": clientID,
		"sub": clientID,
		"aud": audience,
		"jti": jti,
		"iat": time.Now().UTC().Unix(),
		"exp": exp.UTC().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCIMDPrivateKeyJWTEndToEndAndReplayProtection(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rawJWKS, err := json.Marshal(jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: string(jose.RS256), Use: "sig"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, canonicalJWKS, err := cimd.ParsePublicJWKS(rawJWKS, "RS256")
	if err != nil {
		t.Fatal(err)
	}

	const (
		clientID    = "https://chatgpt.example.test/oauth/client.json"
		redirectURI = "https://chatgpt.example.test/connector_platform_oauth_redirect"
		resource    = "https://mcp.example.test"
		scopes      = "openid offline_access goauthy.read"
	)
	bootstrap := []string{resource}
	policy, err := ParseCIMDPolicy(`["`+resource+`"]`, scopes, bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	resolver := &fakeCIMDResolver{
		metadata: cimd.Metadata{
			ID:                          clientID,
			Name:                        "ChatGPT",
			RedirectURIs:                []string{redirectURI},
			GrantTypes:                  []string{"authorization_code", "refresh_token"},
			TokenEndpointAuthMethod:     "private_key_jwt",
			TokenEndpointAuthSigningAlg: "RS256",
			JWKSJSON:                    canonicalJWKS,
		},
	}

	db := oauthTestDB(t)
	signingKey := oidcTestKey(t)
	server, err := NewServerWithOIDC(t.Context(), db, randomSecret(t), testClientID, testClientSecret, testRedirectURI, bootstrap, OIDCConfig{
		Issuer:         oidcTestIssuer,
		LoadSigningKey: func(context.Context) (oidc.SigningKey, error) { return signingKey, nil },
		CIMD:           resolver,
		CIMDPolicy:     policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	seedOAuthUser(t, db, "user-1")
	sid := oidcTestSessionID(9)
	ensureOIDCTestBrowserSession(t, server, sid)
	tokenURL := oidcTestIssuer + "/oidc/token"

	verifier := strings.Repeat("v", 43)
	q := oidcAuthorizationValues(verifier, strings.Repeat("n", 32))
	q.Set("resource", resource)
	q.Set("redirect_uri", redirectURI)
	q.Set("client_id", clientID)
	q.Set("scope", scopes)
	authRec := httptest.NewRecorder()
	server.CompleteAuthorizationWithSession(authRec, httptest.NewRequest(http.MethodGet, "/oidc/authorize?"+q.Encode(), nil), "user-1", strings.Fields(scopes), time.Now(), sid, oidcAuthMethodPwd)
	loc, err := url.Parse(authRec.Header().Get("Location"))
	code := ""
	if err == nil {
		code = loc.Query().Get("code")
	}
	if code == "" {
		t.Fatalf("authorize status=%d location=%q err=%v", authRec.Code, authRec.Header().Get("Location"), err)
	}

	// 1. Missing client_assertion must be rejected (cannot authenticate as public client).
	res := postCIMDToken(server, url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
		"resource":      {resource},
	})
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("missing assertion status=%d body=%s", res.Code, res.Body.String())
	}

	// 2. Wrong signing key must be rejected.
	badSig := signCIMDAssertion(t, wrongKey, "k1", clientID, tokenURL, "jti-wrong-key", time.Now().Add(2*time.Minute))
	res = postCIMDToken(server, url.Values{
		"grant_type":            {"authorization_code"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {badSig},
		"code":                  {code},
		"redirect_uri":          {redirectURI},
		"code_verifier":         {verifier},
		"resource":              {resource},
	})
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("wrong key status=%d body=%s", res.Code, res.Body.String())
	}

	// 3. Excessive assertion lifetime (>15m) must be rejected.
	longExp := signCIMDAssertion(t, key, "k1", clientID, tokenURL, "jti-too-long", time.Now().Add(2*time.Hour))
	res = postCIMDToken(server, url.Values{
		"grant_type":            {"authorization_code"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {longExp},
		"code":                  {code},
		"redirect_uri":          {redirectURI},
		"code_verifier":         {verifier},
		"resource":              {resource},
	})
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("excessive exp status=%d body=%s", res.Code, res.Body.String())
	}

	// 4. Valid private_key_jwt (with client_id omitted per RFC 7523) succeeds and issues access + refresh tokens.
	assertion1 := signCIMDAssertion(t, key, "k1", clientID, tokenURL, "jti-redeem-1", time.Now().Add(2*time.Minute))
	res = postCIMDToken(server, url.Values{
		"grant_type":            {"authorization_code"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion1},
		"code":                  {code},
		"redirect_uri":          {redirectURI},
		"code_verifier":         {verifier},
		"resource":              {resource},
	})
	if res.Code != http.StatusOK {
		t.Fatalf("valid private_key_jwt redeem status=%d body=%s", res.Code, res.Body.String())
	}
	issued := decodeToken(t, res)
	if issued.AccessToken == "" || issued.RefreshToken == "" {
		t.Fatalf("expected access and refresh token, got %+v", issued)
	}

	// 5. Replaying the same JTI on refresh_token must be rejected.
	res = postCIMDToken(server, url.Values{
		"grant_type":            {"refresh_token"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion1},
		"refresh_token":         {issued.RefreshToken},
		"resource":              {resource},
	})
	if res.Code != http.StatusUnauthorized && res.Code != http.StatusBadRequest {
		t.Fatalf("replayed jti status=%d body=%s", res.Code, res.Body.String())
	}

	// 6. Evict CIMD cache and refresh with a fresh JTI — succeeds using the immutable grant snapshot.
	resolver.mu.Lock()
	resolver.cached = false
	resolver.mu.Unlock()
	assertion2 := signCIMDAssertion(t, key, "k1", clientID, tokenURL, "jti-refresh-2", time.Now().Add(2*time.Minute))
	res = postCIMDToken(server, url.Values{
		"grant_type":            {"refresh_token"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion2},
		"refresh_token":         {issued.RefreshToken},
		"resource":              {resource},
	})
	if res.Code != http.StatusOK {
		t.Fatalf("refresh after cache expiry status=%d body=%s", res.Code, res.Body.String())
	}
	refreshed := decodeToken(t, res)
	if refreshed.AccessToken == "" || refreshed.AccessToken == issued.AccessToken {
		t.Fatalf("expected fresh access token, got %+v", refreshed)
	}

	// 7. Unauthenticated client_credentials with a CIMD assertion must be rejected
	// before inserting into oauth_client_assertion_jtis (no JTI table flooding).
	floodAssertion := signCIMDAssertion(t, key, "k1", clientID, tokenURL, "jti-flood-check", time.Now().Add(2*time.Minute))
	res = postCIMDToken(server, url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {floodAssertion},
	})
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated client_credentials status=%d body=%s", res.Code, res.Body.String())
	}

	// 8. Key rotation: caching a rotated JWKS allows refresh with the new key and rejects the old key.
	rotatedKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rawRotatedJWKS, err := json.Marshal(jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{{Key: &rotatedKey.PublicKey, KeyID: "k2", Algorithm: string(jose.RS256), Use: "sig"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, canonicalRotatedJWKS, err := cimd.ParsePublicJWKS(rawRotatedJWKS, "RS256")
	if err != nil {
		t.Fatal(err)
	}
	resolver.mu.Lock()
	resolver.metadata.JWKSJSON = canonicalRotatedJWKS
	resolver.cached = true
	resolver.mu.Unlock()

	oldKeyAssertion := signCIMDAssertion(t, key, "k1", clientID, tokenURL, "jti-old-key-after-rotation", time.Now().Add(2*time.Minute))
	res = postCIMDToken(server, url.Values{
		"grant_type":            {"refresh_token"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {oldKeyAssertion},
		"refresh_token":         {refreshed.RefreshToken},
		"resource":              {resource},
	})
	if res.Code != http.StatusUnauthorized && res.Code != http.StatusBadRequest {
		t.Fatalf("old key after rotation status=%d body=%s", res.Code, res.Body.String())
	}
	rotatedAssertion := signCIMDAssertion(t, rotatedKey, "k2", clientID, tokenURL, "jti-rotated-key-ok", time.Now().Add(2*time.Minute))
	res = postCIMDToken(server, url.Values{
		"grant_type":            {"refresh_token"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {rotatedAssertion},
		"refresh_token":         {refreshed.RefreshToken},
		"resource":              {resource},
	})
	if res.Code != http.StatusOK {
		t.Fatalf("rotated key refresh status=%d body=%s", res.Code, res.Body.String())
	}
}
