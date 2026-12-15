package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/oidc"
)

func TestManagedServiceAccountClientCredentialsLifecycle(t *testing.T) {
	t.Parallel()
	const (
		clientID = "service-account"
		audience = "https://service.example.test"
	)
	db := oauthTestDB(t)
	server, err := NewServerWithOIDC(t.Context(), db, randomSecret(t), testClientID, testClientSecret, testRedirectURI, []string{audience}, OIDCConfig{
		Issuer: oidcTestIssuer,
		LoadSigningKey: func(context.Context) (oidc.SigningKey, error) {
			return oidcTestKey(t), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "master"), []byte(base64.RawURLEncoding.EncodeToString(randomSecret(t))), 0o600); err != nil {
		t.Fatal(err)
	}
	keyring, err := oidc.LoadKeyring(dir, "master")
	if err != nil {
		t.Fatal(err)
	}
	managed := clients.NewStore(db, keyring)
	server.store.managedClients = managed
	guard := func() (string, []any) { return "1", nil }
	created, err := managed.CreateWithGuard(t.Context(), clients.NewRequest{
		ID:               clientID,
		ServiceAccount:   true,
		Confidential:     true,
		Scopes:           []string{"goauthy.read"},
		DefaultScopes:    []string{"goauthy.read"},
		GrantTypes:       []string{"client_credentials"},
		Audiences:        []string{audience},
		DefaultAudiences: []string{audience},
	}, guard)
	if err != nil {
		t.Fatal(err)
	}
	if !created.ServiceAccount || !created.Confidential || len(created.RedirectURIs) != 0 || created.UserTableID != "" || !sameAccessStrings(created.GrantTypes, []string{"client_credentials"}) || !sameAccessStrings(created.Audiences, []string{audience}) || !sameAccessStrings(created.DefaultAudiences, []string{audience}) {
		t.Fatal("invalid service account metadata")
	}

	secret, err := managed.ReadSecretWithGuard(t.Context(), clientID, guard)
	if err != nil {
		t.Fatal(err)
	}
	issued := decodeToken(t, postTokenAs(server, clientID, secret, url.Values{"grant_type": {"client_credentials"}, "scope": {"goauthy.read"}}))
	if issued.AccessToken == "" || issued.RefreshToken != "" {
		t.Fatal("expected only an access token")
	}
	assertCrossExchangeClaims(t, issued.AccessToken, clientID, []string{audience})
	introspection := postOAuthForm(server.IntrospectionHandler(), url.Values{"token": {issued.AccessToken}}, testClientID, testClientSecret)
	var body map[string]json.RawMessage
	if introspection.Code != http.StatusOK || json.Unmarshal(introspection.Body.Bytes(), &body) != nil {
		t.Fatalf("introspection status=%d body=%s", introspection.Code, introspection.Body.String())
	}
	if string(body["active"]) != "true" || string(body["client_id"]) != `"`+clientID+`"` || len(body["exp"]) == 0 {
		t.Fatalf("service account introspection=%s", introspection.Body.String())
	}
	var exp int64
	var audiences []string
	if json.Unmarshal(body["exp"], &exp) != nil || exp <= time.Now().Unix() || json.Unmarshal(body["aud"], &audiences) != nil || !sameAccessStrings(audiences, []string{audience}) {
		t.Fatalf("service account introspection=%s", introspection.Body.String())
	}
	if _, present := body["grant_type"]; present {
		t.Fatalf("introspection exposed grant_type: %s", introspection.Body.String())
	}

	if postTokenAs(server, clientID, secret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"not-a-refresh-token"}}).Code == http.StatusOK {
		t.Fatal("service account accepted refresh grant")
	}
	if postTokenAs(server, clientID, secret, url.Values{"grant_type": {TokenExchangeGrantType}, "subject_token": {issued.AccessToken}, "subject_token_type": {accessTokenType}}).Code == http.StatusOK {
		t.Fatal("service account accepted token exchange")
	}

	if _, err := managed.UpdateWithGuard(t.Context(), clientID, created.Revision, clients.UpdateRequest{
		Confidential: true, Enabled: false, Scopes: created.Scopes, DefaultScopes: created.DefaultScopes,
		GrantTypes: created.GrantTypes, Audiences: created.Audiences, DefaultAudiences: created.DefaultAudiences,
	}, guard); err != nil {
		t.Fatal(err)
	}
	assertInactive(t, postOAuthForm(server.IntrospectionHandler(), url.Values{"token": {issued.AccessToken}}, testClientID, testClientSecret))
}
