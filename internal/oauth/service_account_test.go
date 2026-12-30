package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/claims"
	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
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

func TestWorkloadConsentAuthority(t *testing.T) {
	t.Parallel()
	const (
		clientID = "service-account"
		audience = "https://service.example.test"
	)
	db := oauthTestDB(t)
	if _, err := storage.Execute(t.Context(), db, rhiza.ExecuteRequest{RequestID: "workload-scope-catalog", SQL: `INSERT INTO custom_scopes(name,attr_include_id_json,attr_include_access_json,revision) VALUES('goauthy.connections.use','[]','[]',1),('goauthy.connections.read','[]','[]',1),('goauthy.connections.write','[]','[]',1),('goauthy.providers.read','[]','[]',1)`}); err != nil {
		t.Fatal(err)
	}
	server, err := NewServerWithOIDC(t.Context(), db, randomSecret(t), testClientID, testClientSecret, testRedirectURI, []string{audience}, OIDCConfig{
		Issuer:            oidcTestIssuer,
		CustomScopeExists: claims.NewStore(db).ScopeExists,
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
		Scopes:           []string{connectionUseScope, "goauthy.connections.read", "goauthy.connections.write", "goauthy.providers.read"},
		DefaultScopes:    []string{"goauthy.connections.use"},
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
	issue := func(id, secret, scope string) *httptest.ResponseRecorder {
		return postTokenAs(server, id, secret, url.Values{"grant_type": {"client_credentials"}, "scope": {scope}, "resource": {audience}})
	}
	for _, scope := range []string{"goauthy.connections.read", "goauthy.connections.write", "goauthy.providers.read", connectionUseScope + " goauthy.providers.read"} {
		result := issue(clientID, secret, scope)
		var failure struct {
			Error string `json:"error"`
		}
		if result.Code != http.StatusBadRequest || json.Unmarshal(result.Body.Bytes(), &failure) != nil || failure.Error != "invalid_scope" {
			t.Fatalf("scope %q: status=%d error=%s", scope, result.Code, failure.Error)
		}
	}
	ordinary, err := managed.CreateWithGuard(t.Context(), clients.NewRequest{
		ID: "ordinary-machine", Confidential: true, Scopes: []string{connectionUseScope}, DefaultScopes: []string{connectionUseScope},
		GrantTypes: []string{"client_credentials"}, Audiences: []string{audience}, DefaultAudiences: []string{audience},
	}, guard)
	if err != nil {
		t.Fatal(err)
	}
	ordinarySecret, err := managed.ReadSecretWithGuard(t.Context(), ordinary.ID, guard)
	if err != nil {
		t.Fatal(err)
	}
	if result := issue(ordinary.ID, ordinarySecret, connectionUseScope); result.Code != http.StatusBadRequest {
		t.Fatalf("ordinary client status=%d", result.Code)
	}
	issued := decodeToken(t, issue(clientID, secret, connectionUseScope))
	if issued.AccessToken == "" || issued.RefreshToken != "" {
		t.Fatal("expected only an access token")
	}

	r := httptest.NewRequest("POST", oidcTestIssuer+"/auth/v1/connection-grants/consent/credential", nil)
	r.Header.Set("Authorization", "Bearer "+issued.AccessToken)
	r.Pattern = "POST /auth/v1/connection-grants/{grant_id}/credential"
	r.SetPathValue("grant_id", "consent")
	check := func() bool {
		owner, client, authority, err := server.AuthorizeConnectionUse(r, audience)
		if err != nil {
			return false
		}
		return owner == "owner" && client == clientID && authority != nil
	}
	if _, err := storage.Execute(t.Context(), db, rhiza.ExecuteRequest{RequestID: "test-workload-seed", SQL: `INSERT INTO saas_use_grants(id,owner_subject,collection_id,connection_id,consumer_client_id,mode,purpose,resource,generation,consumer_generation,provider_id,connector_digest,provider_revision,expires_at_unix_ms) VALUES('consent','owner','collection','connection',?,'credential_delivery','sync',?,'generation',?,'provider','',1,?)`, Args: []any{clientID, audience, created.Generation, time.Now().Add(time.Hour).UnixMilli()}}); err != nil {
		t.Fatal(err)
	}
	if check() {
		t.Fatal("implicit workload consent")
	}
	if _, err := storage.Execute(t.Context(), db, rhiza.ExecuteRequest{RequestID: "test-workload-opt-in", SQL: `UPDATE saas_use_grants SET allow_workload=1 WHERE id='consent'`}); err != nil {
		t.Fatal(err)
	}
	if !check() {
		t.Fatal("explicit service account consent rejected")
	}
	_, _, authority, err := server.AuthorizeConnectionUse(r, audience)
	if err != nil {
		t.Fatal(err)
	}
	r.Pattern = "POST /auth/v1/connection-grants/{grant_id}/refresh"
	if check() {
		t.Fatal("service account manual refresh")
	}
	if _, _, err := server.AuthorizeConnectionManagement(r, "goauthy.connections.read", audience, clientID); err == nil {
		t.Fatal("service account management")
	}
	if _, err := storage.Execute(t.Context(), db, rhiza.ExecuteRequest{RequestID: "test-workload-revoke", SQL: `UPDATE saas_use_grants SET revoked=1 WHERE id='consent'`}); err != nil {
		t.Fatal(err)
	}
	sql, args := authority()
	q, err := db.Query(t.Context(), rhiza.QueryRequest{SQL: "SELECT 1 WHERE " + sql, Args: args, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(q.Rows) != 0 {
		t.Fatal("guard after revoke", err)
	}
}
