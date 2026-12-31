package cimd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestFetchPrivateKeyJWTChatGPTMetadataAndStoreRoundTrip(t *testing.T) {
	t.Parallel()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwksDoc, err := json.Marshal(jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{Key: &rsaKey.PublicKey, KeyID: "chatgpt-rsa-1", Algorithm: string(jose.RS256), Use: "sig"},
			{Key: &ecKey.PublicKey, KeyID: "other-ec-1", Algorithm: string(jose.ES256), Use: "sig"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	metadataDoc := `{
		"client_id": "https://metadata.example/oauth/client.json",
		"client_uri": "https://metadata.example/",
		"client_ip_ranges_uri": "https://openai.example/chatgpt-connectors-oauth.json",
		"redirect_uris": ["https://metadata.example/connector_platform_oauth_redirect"],
		"client_name": "ChatGPT",
		"logo_uri": "https://persistent.example/logo.png",
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
		"grant_types": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"],
		"response_types": ["code"],
		"token_endpoint_auth_signing_alg": "RS256",
		"jwks_uri": "https://metadata.example/oauth/jwks.json"
	}`

	srv, roots := testTLSServer(t, "metadata.example", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth/client.json":
			w.Header().Set("Cache-Control", "public, max-age=3600")
			_, _ = w.Write([]byte(metadataDoc))
		case "/oauth/jwks.json":
			w.Header().Set("Cache-Control", "public, max-age=900")
			_, _ = w.Write(jwksDoc)
		default:
			http.NotFound(w, r)
		}
	}, nil)
	defer srv.Close()

	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	fetcher := newTestFetcher(roots, srv.Listener.Addr().String())
	fetcher.now = func() time.Time { return now }
	fetcher.policy = Policy{IgnoreUnknownAuthFlows: true}

	meta, expires, err := fetcher.Fetch(context.Background(), "https://metadata.example/oauth/client.json")
	if err != nil {
		t.Fatalf("Fetch private_key_jwt metadata: %v", err)
	}
	if meta.TokenEndpointAuthMethod != "private_key_jwt" || meta.TokenEndpointAuthSigningAlg != "RS256" || meta.JWKSURI != "" {
		t.Fatalf("unexpected auth metadata: %+v", meta)
	}
	if !expires.Equal(now.Add(900 * time.Second)) {
		t.Fatalf("expires=%v want %v (shorter JWKS TTL)", expires, now.Add(900*time.Second))
	}
	keySet, _, err := ParsePublicJWKS([]byte(meta.JWKSJSON), "RS256")
	if err != nil || len(keySet.Keys) != 1 || keySet.Keys[0].KeyID != "chatgpt-rsa-1" {
		t.Fatalf("expected only RS256 key retained, got %+v err=%v", keySet, err)
	}

	// Verify Store round-trip preserves canonical JWKS and auth metadata.
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "cimd-large-jwks-test", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	policy := policyDigestFor(fetcher.policy)
	saved, err := store.PutFirstWinner(ctx, meta.ID, policy, meta, now, expires.Sub(now))
	if err != nil {
		t.Fatalf("PutFirstWinner: %v", err)
	}
	loaded, found, err := store.Lookup(ctx, meta.ID, policy, now.Add(time.Minute))
	if err != nil || !found {
		t.Fatalf("Lookup found=%v err=%v", found, err)
	}
	if loaded.TokenEndpointAuthMethod != "private_key_jwt" || loaded.TokenEndpointAuthSigningAlg != "RS256" || loaded.JWKSJSON != saved.JWKSJSON {
		t.Fatalf("round-trip mismatch: loaded=%+v saved=%+v", loaded, saved)
	}
}

func TestPrivateKeyJWTMetadataAndJWKSRejectInvalidInputs(t *testing.T) {
	t.Parallel()
	target := mustTarget(t, testClientID)
	for _, tc := range []struct {
		name string
		doc  string
	}{
		{
			name: "cross-origin jwks_uri",
			doc:  `{"client_id":"https://metadata.example/client.json","redirect_uris":["https://metadata.example/callback"],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_signing_alg":"RS256","jwks_uri":"https://evil.example/jwks.json"}`,
		},
		{
			name: "missing signing alg",
			doc:  `{"client_id":"https://metadata.example/client.json","redirect_uris":["https://metadata.example/callback"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://metadata.example/jwks.json"}`,
		},
		{
			name: "symmetric signing alg HS256",
			doc:  `{"client_id":"https://metadata.example/client.json","redirect_uris":["https://metadata.example/callback"],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_signing_alg":"HS256","jwks_uri":"https://metadata.example/jwks.json"}`,
		},
		{
			name: "signing alg on public client",
			doc:  `{"client_id":"https://metadata.example/client.json","redirect_uris":["https://metadata.example/callback"],"token_endpoint_auth_method":"none","token_endpoint_auth_signing_alg":"RS256"}`,
		},
		{
			name: "http client_ip_ranges_uri",
			doc:  `{"client_id":"https://metadata.example/client.json","redirect_uris":["https://metadata.example/callback"],"client_ip_ranges_uri":"http://openai.example/ips.json"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeMetadata([]byte(tc.doc), target); err == nil {
				t.Fatalf("expected rejection for %s", tc.name)
			}
		})
	}

	// Reject private key parameters and weak RSA keys in ParsePublicJWKS.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	privateJWKS, err := json.Marshal(jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{{Key: rsaKey, KeyID: "priv", Algorithm: "RS256", Use: "sig"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParsePublicJWKS(privateJWKS, "RS256"); err == nil {
		t.Fatal("accepted JWK containing private key parameters")
	}
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakJWKS, err := json.Marshal(jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{{Key: &weakRSA.PublicKey, KeyID: "weak", Algorithm: "RS256", Use: "sig"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParsePublicJWKS(weakJWKS, "RS256"); err == nil {
		t.Fatal("accepted weak 1024-bit RSA key")
	}
	encryptOnlyJWKS := []byte(`{"keys":[{"kty":"RSA","kid":"enc","alg":"RS256","key_ops":["encrypt"],"n":"` + "AQAB" + `","e":"AQAB"}]}`)
	if _, _, err := ParsePublicJWKS(encryptOnlyJWKS, "RS256"); err == nil {
		t.Fatal("accepted encrypt-only key_ops JWK")
	}
}

func TestStorePersistsLargeMultiKeyJWKSAbove8KiB(t *testing.T) {
	t.Parallel()
	k, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]jose.JSONWebKey, 0, 12)
	for i := range 12 {
		keys = append(keys, jose.JSONWebKey{
			Key:       &k.PublicKey,
			KeyID:     "multi-key-" + string(rune('a'+i)),
			Algorithm: string(jose.RS256),
			Use:       "sig",
		})
	}
	rawJWKS, err := json.Marshal(jose.JSONWebKeySet{Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	_, canonicalJWKS, err := ParsePublicJWKS(rawJWKS, "RS256")
	if err != nil {
		t.Fatal(err)
	}
	if len(canonicalJWKS) <= 8192 {
		t.Fatalf("expected >8192 byte JWKS to exercise v141 CHECK widening, got %d bytes", len(canonicalJWKS))
	}
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "cimd-large-jwks-test", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	meta := Metadata{
		ID:                          "https://metadata.example/large-jwks.json",
		Name:                        "Large JWKS Client",
		RedirectURIs:                []string{"https://metadata.example/callback"},
		TokenEndpointAuthMethod:     "private_key_jwt",
		TokenEndpointAuthSigningAlg: "RS256",
		JWKSJSON:                    canonicalJWKS,
	}
	policy := policyDigestFor(Policy{})
	if _, err := store.PutFirstWinner(ctx, meta.ID, policy, meta, now, 15*time.Minute); err != nil {
		t.Fatalf("PutFirstWinner >8KiB JWKS: %v", err)
	}
	loaded, found, err := store.Lookup(ctx, meta.ID, policy, now.Add(time.Minute))
	if err != nil || !found || loaded.JWKSJSON != canonicalJWKS {
		t.Fatalf("Lookup >8KiB JWKS found=%v err=%v", found, err)
	}
}
