package oauth

import (
	"context"
	"testing"
)

func TestLDAPClientAuthenticationAndPrefix(t *testing.T) {
	t.Parallel()
	server := oauthTestServer(t, oauthTestDB(t), randomSecret(t))
	ctx := context.Background()
	if err := server.AuthenticateClientSecret(ctx, testClientID, testClientSecret); err != nil {
		t.Fatalf("bootstrap client secret: %v", err)
	}
	if err := server.AuthenticateClientSecret(ctx, testClientID, "wrong-secret"); err == nil {
		t.Fatal("wrong client secret accepted")
	}
	if err := server.AuthenticateClientSecret(ctx, "missing-client", testClientSecret); err == nil {
		t.Fatal("unknown client accepted")
	}
	prefix, found, err := server.ClientGroupPrefix(ctx, testClientID)
	if err != nil || !found || prefix != "" {
		t.Fatalf("bootstrap prefix=%q found=%v err=%v", prefix, found, err)
	}
	if _, found, err := server.ClientGroupPrefix(ctx, "missing-client"); err != nil || found {
		t.Fatalf("missing client found=%v err=%v", found, err)
	}
}
