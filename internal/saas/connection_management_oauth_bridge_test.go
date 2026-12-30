package saas

import (
	"errors"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func connectionManagementOAuthBridgeFixture(t *testing.T) (*CredentialStore, *ProviderStore, string) {
	t.Helper()
	ctx, credentials, db, _ := credentialStoreFixture(t)
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	providers, err := NewProviderStore(db, credentials.keys)
	if err != nil {
		t.Fatal(err)
	}
	callback := "https://issuer.example.test/auth/v1/saas/callback/provider"
	if _, err := providers.Create(ctx, ProviderInput{ID: "provider", Name: "Provider", Kind: "oauth2", Enabled: true, ClientID: "client", ClientSecret: "secret", CallbackURI: callback, AuthorizationURL: "https://provider.example/authorize", TokenURL: "https://provider.example/token", IdentityEndpoint: "https://provider.example/identity", SubjectField: "sub", Scopes: []string{"openid"}, AuthStyle: "header"}, credentialAuthority()); err != nil {
		t.Fatal(err)
	}
	return credentials, providers, callback
}

func TestConnectionManagementOAuthBridgeConsumesOneOwnerBoundTicket(t *testing.T) {
	t.Parallel()
	credentials, providers, callback := connectionManagementOAuthBridgeFixture(t)
	ctx := t.Context()
	ticket, err := credentials.CreateConnectionManagementOAuthBridge(ctx, providers, "owner", "collection", "connection", "provider", callback, "https://console.example.test/settings/connections/oauth2/callback", strings.Repeat("s", 32), credentialAuthority())
	if err != nil {
		t.Fatal(err)
	}
	if len(ticket) != 43 {
		t.Fatalf("ticket length=%d", len(ticket))
	}
	if ValidConnectionManagementReturnURI("https://attacker.example/callback?state=caller") || ValidConnectionManagementReturnURI("http://console.example.test/callback") {
		t.Fatal("bridge accepted a caller-controlled or non-HTTPS return URI")
	}
	if _, err := credentials.ConsumeConnectionManagementOAuthBridge(ctx, ticket, "other", authorizationTestDigest("session"), credentialAuthority()); !errors.Is(err, ErrAuthorizationNotFound) {
		t.Fatalf("wrong owner error=%v", err)
	}
	bridge, err := credentials.ConsumeConnectionManagementOAuthBridge(ctx, ticket, "owner", authorizationTestDigest("session"), credentialAuthority())
	if err != nil || bridge.ReturnURI != "https://console.example.test/settings/connections/oauth2/callback" || bridge.ReturnState != strings.Repeat("s", 32) {
		t.Fatalf("bridge=%+v err=%v", bridge, err)
	}
	if _, err := credentials.ConsumeConnectionManagementOAuthBridge(ctx, ticket, "owner", authorizationTestDigest("session"), credentialAuthority()); !errors.Is(err, ErrAuthorizationNotFound) {
		t.Fatalf("replay error=%v", err)
	}
}

func TestConnectionManagementOAuthBridgeRejectsExpiryAndStaleGeneration(t *testing.T) {
	t.Parallel()
	credentials, providers, callback := connectionManagementOAuthBridgeFixture(t)
	ctx := t.Context()
	ticket, err := credentials.CreateConnectionManagementOAuthBridge(ctx, providers, "owner", "collection", "connection", "provider", callback, "https://console.example.test/settings/connections/oauth2/callback", strings.Repeat("e", 32), credentialAuthority())
	if err != nil {
		t.Fatal(err)
	}
	credentials.now = func() int64 { return 1_800_000_000_000 + connectionManagementOAuthTTLMS + 1 }
	if _, err := credentials.ConsumeConnectionManagementOAuthBridge(ctx, ticket, "owner", authorizationTestDigest("session"), credentialAuthority()); !errors.Is(err, ErrAuthorizationNotFound) {
		t.Fatalf("expired error=%v", err)
	}
	credentials.now = func() int64 { return 1_800_000_000_000 }
	ticket, err = credentials.CreateConnectionManagementOAuthBridge(ctx, providers, "owner", "collection", "connection", "provider", callback, "https://console.example.test/settings/connections/oauth2/callback", strings.Repeat("g", 32), credentialAuthority())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, credentials.db, rhiza.ExecuteRequest{RequestID: "bridge-stale-generation", SQL: `UPDATE auth_collection_connections SET generation='new-generation' WHERE id='connection'`}); err != nil {
		t.Fatal(err)
	}
	if _, err := credentials.ConsumeConnectionManagementOAuthBridge(ctx, ticket, "owner", authorizationTestDigest("session"), credentialAuthority()); !errors.Is(err, ErrAuthorizationNotFound) {
		t.Fatalf("stale generation error=%v", err)
	}
}
