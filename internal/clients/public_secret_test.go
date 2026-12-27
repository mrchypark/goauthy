package clients

import (
	"testing"

	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/rhiza"
)

func TestPublicClientSecretsAreSQLNullAndManagedSecretsRewrap(t *testing.T) {
	s, ctx := testStore(t)
	assertSecretsNull := func(id string) {
		t.Helper()
		rows, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT secret_hash IS NULL AND secret_envelope IS NULL FROM managed_oauth_clients WHERE id=?`, Args: []any{id}, Consistency: rhiza.ConsistencyLinearizable})
		if err != nil || len(rows.Rows) != 1 || len(rows.Rows[0]) != 1 {
			t.Fatalf("query public secret null state: %v", err)
		}
		if rows.Rows[0][0] != int64(1) {
			t.Fatal("public client secret fields are not SQL NULL")
		}
	}

	public, err := s.CreateWithGuard(ctx, NewRequest{ID: "public-create", RedirectURIs: []string{"https://example.test/callback"}}, auth())
	if err != nil {
		t.Fatal(err)
	}
	assertSecretsNull(public.ID)

	name := "renamed public client"
	public, err = s.UpdateWithGuard(ctx, public.ID, public.Revision, UpdateRequest{Name: &name, Confidential: false, RedirectURIs: public.RedirectURIs, Enabled: true, Scopes: public.Scopes, DefaultScopes: public.DefaultScopes, GrantTypes: public.GrantTypes}, auth())
	if err != nil {
		t.Fatal(err)
	}
	assertSecretsNull(public.ID)

	confidential, err := s.CreateWithGuard(ctx, NewRequest{ID: "public-transition", Confidential: true, RedirectURIs: []string{"https://example.test/callback"}}, auth())
	if err != nil {
		t.Fatal(err)
	}
	public, err = s.UpdateWithGuard(ctx, confidential.ID, confidential.Revision, updateOf(confidential, false, true), auth())
	if err != nil {
		t.Fatal(err)
	}
	assertSecretsNull(public.ID)

	confidential, err = s.CreateWithGuard(ctx, NewRequest{ID: "rewrap-client", Confidential: true, RedirectURIs: []string{"https://example.test/callback"}}, auth())
	if err != nil {
		t.Fatal(err)
	}
	result, err := oidc.RewrapManagedClientSecretBatch(ctx, s.db, s.keyring, "")
	if err != nil || result.Cursor != confidential.ID || result.Rewrapped != 0 || !result.Done {
		t.Fatalf("rewrap result=%+v err=%v", result, err)
	}
}
