package oauth

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/oidc"
)

func TestBootstrapConnectionsRuntimePinAndInactive(t *testing.T) {
	if err := (*Server)(nil).PinBootstrapConnections(t.Context(), ""); err != nil {
		t.Fatalf("inactive feature gated startup: %v", err)
	}
	db := oauthTestDB(t)
	const resource = "https://resource.example.test/connections"
	cs := clients.NewStore(db, nil)
	if err := cs.EnsureBootstrap(t.Context(), testClientID); err != nil {
		t.Fatal(err)
	}
	newServer := func(secret string) *Server {
		s, err := NewServerWithOIDC(t.Context(), db, randomSecret(t), testClientID, secret, testRedirectURI, []string{resource}, OIDCConfig{Issuer: oidcTestIssuer, LoadSigningKey: func(context.Context) (oidc.SigningKey, error) { return oidcTestKey(t), nil }})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := newServer(testClientSecret)
	if err := s.PinBootstrapConnections(t.Context(), ""); err != nil {
		t.Fatalf("inactive never-pinned runtime: %v", err)
	}
	if err := s.PinBootstrapConnections(t.Context(), resource); err != nil {
		t.Fatal(err)
	}
	if err := s.PinBootstrapConnections(t.Context(), ""); !errors.Is(err, clients.ErrConflict) {
		t.Fatalf("unset resource on pinned cluster: %v", err)
	}
	// Secret rotation is not a public policy change and is never fingerprinted.
	restarted := newServer("synthetic-rotated-client-secret")
	if err := restarted.PinBootstrapConnections(t.Context(), resource); err != nil {
		t.Fatalf("secret entered fingerprint: %v", err)
	}
	restarted.oidc.Issuer = "https://different-issuer.example"
	if err := restarted.PinBootstrapConnections(t.Context(), resource); !errors.Is(err, clients.ErrConflict) {
		t.Fatalf("different node config: %v", err)
	}
}

func TestDynamicResourcesPreserveConnectionsPin(t *testing.T) {
	ctx := t.Context()
	db := oauthTestDB(t)
	store := clients.NewStore(db, nil)
	if err := store.EnsureBootstrap(ctx, testClientID); err != nil {
		t.Fatal(err)
	}
	const connections = "https://gw.example/connections"
	const root = "https://gw.example"
	const mcp = root + "/mcp"
	const extra = `["https://gw.example/mcp"]`
	bootstrap := []string{root, connections}
	secret := randomSecret(t)
	key := oidcTestKey(t)
	config := OIDCConfig{Issuer: oidcTestIssuer, LoadSigningKey: func(context.Context) (oidc.SigningKey, error) { return key, nil }, DefaultAudiences: map[string]string{testClientID: root}}
	start := func(resources []string, cfg OIDCConfig) *Server {
		t.Helper()
		s, err := NewServerWithOIDC(ctx, db, secret, testClientID, testClientSecret, testRedirectURI, resources, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	original := start(bootstrap, config)
	if err := original.PinBootstrapConnections(ctx, connections); err != nil {
		t.Fatal(err)
	}
	readPolicy := func() clients.ConnectionPolicy {
		t.Helper()
		policy, err := store.GetConnectionPolicyWithGuard(ctx, testClientID, func() (string, []any) { return "1", nil })
		if err != nil {
			t.Fatal(err)
		}
		return policy
	}
	pinned := readPolicy()
	catalog, err := ParseDynamicClientResources(extra, bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	// Reproduce the old failure without weakening the stored policy.
	if err := start(catalog, config).PinBootstrapConnections(ctx, connections); !errors.Is(err, clients.ErrConflict) {
		t.Fatalf("bootstrap drift: %v", err)
	}
	updated := config
	updated.DCRAllowedResources, err = ParseDCRAllowedResources(extra, catalog)
	if err != nil {
		t.Fatal(err)
	}
	updated.CIMDPolicy, err = ParseCIMDPolicy(extra, "openid goauthy.read", catalog)
	if err != nil {
		t.Fatal(err)
	}
	updated.DCRTables, err = ParseDCRTablePolicy("", `{"https://gw.example/mcp":"members"}`, catalog)
	if err != nil || updated.DCRTables.resolve([]string{mcp}) != "members" {
		t.Fatalf("routing: %v", err)
	}
	for _, cfg := range []OIDCConfig{updated, config} {
		restarted := start(bootstrap, cfg)
		if err := restarted.PinBootstrapConnections(ctx, connections); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(readPolicy(), pinned) {
			t.Fatal("stored Connections policy or generation changed")
		}
		if restarted.store.client.GetAudience().Has(mcp) || restarted.defaultAudiences[testClientID] != root {
			t.Fatal("bootstrap policy changed")
		}
		if err := restarted.validateDeviceResource(ctx, restarted.store.client, mcp); err == nil {
			t.Fatal("bootstrap acquired dynamic audience")
		}
		if err := restarted.validateDeviceResource(ctx, restarted.store.client, connections); err != nil {
			t.Fatal(err)
		}
		if err := restarted.PinBootstrapConnections(ctx, root); !errors.Is(err, clients.ErrConflict) {
			t.Fatalf("connections drift: %v", err)
		}
	}
}
