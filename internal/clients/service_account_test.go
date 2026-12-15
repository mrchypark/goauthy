package clients

import (
	"errors"
	"testing"
)

func TestDedicatedServiceAccountPolicy(t *testing.T) {
	s, ctx := testStore(t)
	aud := []string{"https://api.example.org"}
	in := NewRequest{ID: "worker", ServiceAccount: true, Confidential: true, GrantTypes: []string{"client_credentials"}, Scopes: []string{"goauthy.read"}, DefaultScopes: []string{"goauthy.read"}, Audiences: aud, DefaultAudiences: aud}
	for name, change := range map[string]func(*NewRequest){
		"mixed": func(v *NewRequest) {
			v.GrantTypes = []string{"client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"}
		},
		"user":              func(v *NewRequest) { v.UserTableID = "_admin" },
		"public":            func(v *NewRequest) { v.Confidential = false },
		"missing_default":   func(v *NewRequest) { v.DefaultAudiences = nil },
		"different_default": func(v *NewRequest) { v.DefaultAudiences = []string{"https://other.example.org"} },
		"multiple": func(v *NewRequest) {
			v.Audiences = []string{aud[0], "https://other.example.org"}
			v.DefaultAudiences = v.Audiences
		},
		"redirect": func(v *NewRequest) { v.RedirectURIs = []string{"https://example.org/callback"} },
		"mfa":      func(v *NewRequest) { v.ForceMFA = true },
	} {
		t.Run(name, func(t *testing.T) {
			bad := in
			change(&bad)
			if _, err := s.CreateWithGuard(ctx, bad, auth()); !errors.Is(err, ErrInvalid) {
				t.Fatalf("create: %v", err)
			}
		})
	}
	c, err := s.CreateWithGuard(ctx, in, auth())
	if err != nil {
		t.Fatal(err)
	}
	c, err = s.RotateSecretWithGuard(ctx, c.ID, c.Revision, auth())
	if err != nil || !c.ServiceAccount {
		t.Fatalf("rotation lost service binding: %v", err)
	}
	u := updateOf(c, true, true)
	for _, flow := range []string{"password", "refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange"} {
		u.GrantTypes = []string{"client_credentials", flow}
		if _, err = s.UpdateWithGuard(ctx, c.ID, c.Revision, u, auth()); !errors.Is(err, ErrInvalid) {
			t.Fatalf("added %s: %v", flow, err)
		}
	}
	if err = s.DeleteWithGuard(ctx, c.ID, c.Revision, auth()); err != nil {
		t.Fatal(err)
	}
	in.ServiceAccount = false
	if _, err = s.CreateWithGuard(ctx, in, auth()); err == nil {
		t.Fatal("deleted ID reused")
	}
}
