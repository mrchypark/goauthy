package upstreamprovider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestProviderDiscoveryTrustBoundary(t *testing.T) {
	var issuer string
	var redirectTargetHits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect/.well-known/openid-configuration" {
			http.Redirect(w, r, issuer+"/target", http.StatusFound)
			return
		}
		if r.URL.Path == "/target" {
			redirectTargetHits.Add(1)
			return
		}
		if r.URL.Path == "/duplicate/.well-known/openid-configuration" {
			_, _ = w.Write([]byte(`{"issuer":"a","issuer":"b"}`))
			return
		}
		metadata := providerMetadata{Issuer: issuer, AuthorizationEndpoint: issuer + "/authorize",
			TokenEndpoint: issuer + "/token", UserinfoEndpoint: issuer + "/userinfo", JWKS: issuer + "/jwks"}
		if r.URL.Path == "/wrong/.well-known/openid-configuration" {
			metadata.Issuer = "https://different.example"
		}
		if r.URL.Path == "/private-key/.well-known/openid-configuration" {
			metadata.Issuer = issuer + "/private-key"
			metadata.AuthMethods = []string{"private_key_jwt"}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(metadata)
	}))
	defer server.Close()
	issuer = server.URL
	if _, err := discoverProvider(context.Background(), issuer, server.Client()); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"/wrong", "/redirect", "/duplicate", "/private-key"} {
		if _, err := discoverProvider(context.Background(), issuer+suffix, server.Client()); err == nil {
			t.Errorf("accepted metadata %s", suffix)
		}
	}
	if redirectTargetHits.Load() != 0 {
		t.Fatal("discovery followed a redirect")
	}
	for _, invalid := range []string{"http://id.example", "https://id.example?x=1", "https://user:pass@id.example", "https://id.example/#fragment"} {
		if _, err := discoverProvider(context.Background(), invalid, server.Client()); err == nil {
			t.Errorf("accepted invalid issuer %s", invalid)
		}
	}
	// The production transport must reject local/private destinations even though
	// the test-only trusted TLS client above can reach the disposable fixture.
	if _, err := discoverProvider(context.Background(), issuer, defaultTokenExchangeClient()); err == nil {
		t.Fatal("production discovery transport reached a private endpoint")
	}
}
