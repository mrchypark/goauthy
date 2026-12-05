package upstreamprovider

import (
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func (f *mutationFixture) seedLink(id string) {
	f.t.Helper()
	if _, err := storage.Execute(f.ctx, f.db, rhiza.ExecuteRequest{RequestID: f.newRequestID("seed-link"),
		SQL:  "INSERT INTO identity_external_links(provider_id,external_key,local_subject,linked_at_unix_ms) VALUES(?,?,?,0)",
		Args: []any{id, DigestSHA256("external-user"), "linked-user"},
	}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *mutationFixture) seedRuntimeVersion(id, version string) {
	f.t.Helper()
	if _, err := storage.Execute(f.ctx, f.db, rhiza.ExecuteRequest{RequestID: f.newRequestID("seed-version"),
		SQL: "INSERT INTO auth_provider_runtime_versions(provider_id,version) VALUES(?,?)", Args: []any{id, version},
	}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *mutationFixture) readRuntimeVersion(id string) string {
	f.t.Helper()
	rows, err := f.db.Query(f.ctx, rhiza.QueryRequest{SQL: "SELECT version FROM auth_provider_runtime_versions WHERE provider_id=?", Args: []any{id}})
	if err != nil || len(rows.Rows) != 1 {
		f.t.Fatalf("read runtime version: %v", err)
	}
	return rows.Rows[0][0].(string)
}

func TestCatalogProfileContractSurvivesUpgrade(t *testing.T) {
	f := newMutationFixture(t)
	p := catalogPreset(t, "discord")
	secret := "test-secret"
	req := ProviderRequest{Name: "Discord", Typ: p.Typ, Enabled: true, Issuer: p.Issuer,
		AuthorizationEndpoint: p.AuthorizationEndpoint, TokenEndpoint: p.TokenEndpoint, UserinfoEndpoint: p.UserinfoEndpoint,
		ClientID: "test-client", ClientSecret: &secret, Scope: p.Scope, UsePKCE: p.UsePKCE,
		ClientSecretBasic: p.ClientSecretBasic, ClientSecretPost: p.ClientSecretPost}
	const id = "DbCdEfGhIjKlMnOpQrStUvWx"
	if _, err := f.store.CreateAuthorized(f.ctx, id, f.newRequestID("create"), req, f.keys, f.principal); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := f.store.RuntimeConfig(f.ctx, id)
	if err != nil || catalogProfile(cfg) == nil {
		t.Fatalf("new catalog connection lacks its subject contract: %v", err)
	}
	f.seedLink(id)
	if _, err := f.store.UpdateAuthorized(f.ctx, id, f.newRequestID("update"), req, f.keys, f.principal); err != nil {
		t.Fatal(err)
	}
	if version := f.readRuntimeVersion(id); !strings.HasPrefix(version, "profile-v1/discord/") {
		t.Fatalf("catalog connection lost contract: %s", version)
	}
	// Simulate a pre-catalog connection whose identity came from generic sub.
	if _, err := storage.Execute(f.ctx, f.db, rhiza.ExecuteRequest{RequestID: f.newRequestID("old-version"),
		SQL: "UPDATE auth_provider_runtime_versions SET version='old-generic-version' WHERE provider_id=?", Args: []any{id},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.UpdateAuthorized(f.ctx, id, f.newRequestID("old-edit"), req, f.keys, f.principal); err != nil {
		t.Fatal(err)
	}
	cfg, _, err = f.store.RuntimeConfig(f.ctx, id)
	if err != nil || catalogProfile(cfg) != nil {
		t.Fatalf("old generic connection silently acquired id mapping: %v", err)
	}
	sub, _, err := parseOAuthUserInfo([]byte(`{"sub":"old-identity","id":"different-user"}`), catalogProfile(cfg))
	if err != nil || sub != "old-identity" {
		t.Fatal("upgrade changed existing subject meaning")
	}
}
