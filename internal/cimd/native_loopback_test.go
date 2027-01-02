package cimd

import (
	"testing"
	"time"
)

func TestDecodeMetadataClaudeCodeNativeLoopback(t *testing.T) {
	t.Parallel()
	const clientID = "https://claude.ai/oauth/claude-code-client-metadata"
	client, err := parseTarget(clientID)
	if err != nil {
		t.Fatalf("parseTarget: %v", err)
	}
	claudeDoc := []byte(`{
		"client_id": "https://claude.ai/oauth/claude-code-client-metadata",
		"client_name": "Claude Code",
		"application_type": "native",
		"redirect_uris": [
			"http://localhost/callback",
			"http://127.0.0.1/callback"
		],
		"grant_types": ["authorization_code", "refresh_token"],
		"response_types": ["code"],
		"token_endpoint_auth_method": "none"
	}`)

	// Default policy must reject loopback redirects.
	if _, err := decodeMetadataWithPolicy(claudeDoc, client, Policy{}); err == nil {
		t.Fatal("expected loopback redirects to be rejected when AllowLoopbackRedirects is false")
	}

	// Enabled loopback policy must accept public native CIMD with loopback templates.
	meta, err := decodeMetadataWithPolicy(claudeDoc, client, Policy{AllowLoopbackRedirects: true})
	if err != nil {
		t.Fatalf("expected Claude Code native CIMD to be accepted, got %v", err)
	}
	if meta.ID != clientID || meta.Name != "Claude Code" || meta.ApplicationType != "native" {
		t.Fatalf("unexpected metadata: %+v", meta)
	}
	if len(meta.RedirectURIs) != 2 || meta.RedirectURIs[0] != "http://localhost/callback" || meta.RedirectURIs[1] != "http://127.0.0.1/callback" {
		t.Fatalf("unexpected redirect_uris: %v", meta.RedirectURIs)
	}
	if meta.TokenEndpointAuthMethod != "" {
		t.Fatalf("expected normalized empty auth method for public client, got %q", meta.TokenEndpointAuthMethod)
	}

	// Security rejections even when AllowLoopbackRedirects is true.
	rejected := map[string]string{
		"web application_type with loopback": `{
			"client_id": "https://claude.ai/oauth/claude-code-client-metadata",
			"application_type": "web",
			"redirect_uris": ["http://localhost/callback"],
			"token_endpoint_auth_method": "none"
		}`,
		"omitted application_type with loopback": `{
			"client_id": "https://claude.ai/oauth/claude-code-client-metadata",
			"redirect_uris": ["http://localhost/callback"],
			"token_endpoint_auth_method": "none"
		}`,
		"invalid application_type": `{
			"client_id": "https://claude.ai/oauth/claude-code-client-metadata",
			"application_type": "desktop",
			"redirect_uris": ["https://claude.ai/callback"]
		}`,
		"empty application_type": `{
			"client_id": "https://claude.ai/oauth/claude-code-client-metadata",
			"application_type": "",
			"redirect_uris": ["https://claude.ai/callback"]
		}`,
		"null application_type": `{
			"client_id": "https://claude.ai/oauth/claude-code-client-metadata",
			"application_type": null,
			"redirect_uris": ["https://claude.ai/callback"]
		}`,
		"private_key_jwt native with loopback": `{
			"client_id": "https://claude.ai/oauth/claude-code-client-metadata",
			"application_type": "native",
			"redirect_uris": ["http://localhost/callback"],
			"token_endpoint_auth_method": "private_key_jwt",
			"token_endpoint_auth_signing_alg": "ES256",
			"jwks_uri": "https://claude.ai/oauth/jwks.json"
		}`,
		"non-loopback http redirect": `{
			"client_id": "https://claude.ai/oauth/claude-code-client-metadata",
			"application_type": "native",
			"redirect_uris": ["http://evil.example/callback"],
			"token_endpoint_auth_method": "none"
		}`,
		"loopback with query": `{
			"client_id": "https://claude.ai/oauth/claude-code-client-metadata",
			"application_type": "native",
			"redirect_uris": ["http://localhost/callback?next=1"],
			"token_endpoint_auth_method": "none"
		}`,
		"loopback with subdomain": `{
			"client_id": "https://claude.ai/oauth/claude-code-client-metadata",
			"application_type": "native",
			"redirect_uris": ["http://sub.localhost/callback"],
			"token_endpoint_auth_method": "none"
		}`,
		"loopback uppercase host": `{
			"client_id": "https://claude.ai/oauth/claude-code-client-metadata",
			"application_type": "native",
			"redirect_uris": ["http://LOCALHOST/callback"],
			"token_endpoint_auth_method": "none"
		}`,
	}
	for name, body := range rejected {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeMetadataWithPolicy([]byte(body), client, Policy{AllowLoopbackRedirects: true}); err == nil {
				t.Fatalf("expected %s to be rejected", name)
			}
		})
	}
}

func TestNativeLoopbackPolicyDigestAndStoreRoundTrip(t *testing.T) {
	strictDigest := policyDigestFor(Policy{})
	loopbackDigest := policyDigestFor(Policy{AllowLoopbackRedirects: true})
	if strictDigest == loopbackDigest {
		t.Fatal("expected AllowLoopbackRedirects to change policy digest")
	}

	ctx, store, _ := testStore(t)
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	const clientID = "https://claude.ai/oauth/claude-code-client-metadata"
	meta := Metadata{
		ID:              clientID,
		Name:            "Claude Code",
		ApplicationType: "native",
		RedirectURIs:    []string{"http://localhost/callback", "http://127.0.0.1/callback", "http://[::1]/callback"},
		GrantTypes:      []string{"authorization_code", "refresh_token"},
	}

	stored, err := store.PutFirstWinner(ctx, clientID, loopbackDigest, meta, now, 30*time.Minute)
	if err != nil {
		t.Fatalf("PutFirstWinner: %v", err)
	}
	if stored.ApplicationType != "native" || len(stored.RedirectURIs) != 3 {
		t.Fatalf("unexpected stored metadata: %+v", stored)
	}

	// Lookup under strict policy digest must miss even though loopback digest is cached.
	if _, found, err := store.Lookup(ctx, clientID, strictDigest, now); err != nil || found {
		t.Fatalf("expected miss under strict digest, found=%v err=%v", found, err)
	}
	loaded, found, err := store.Lookup(ctx, clientID, loopbackDigest, now)
	if err != nil || !found || loaded.ApplicationType != "native" {
		t.Fatalf("expected hit under loopback digest, found=%v err=%v loaded=%+v", found, err, loaded)
	}
}
