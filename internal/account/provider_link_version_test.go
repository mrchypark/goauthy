package account

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/goauthy/internal/upstreamprovider"
	"github.com/mrchypark/rhiza"
)

func TestManagedLinkRejectsProviderEditBeforeMutation(t *testing.T) {
	h, db, _, cookie, _, _ := testPasskeyAccountHandler(t)
	const providerID = "AbCdEfGhIjKlMnOpQrStUvWx"
	if _, err := storage.Execute(t.Context(), db, rhiza.ExecuteRequest{RequestID: "provider-version-link-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO auth_providers(id,enabled,name,typ,issuer,authorization_endpoint,token_endpoint,userinfo_endpoint,client_id,scope,use_pkce) VALUES(?,1,'Upstream','oidc','https://upstream.example','https://upstream.example/auth','https://upstream.example/token','https://upstream.example/userinfo','client','openid',1)`, Args: []any{providerID}},
		{SQL: `INSERT INTO auth_provider_runtime_versions(provider_id,version) VALUES(?,'after-edit')`, Args: []any{providerID}},
	}}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/upstream/"+providerID+"/callback", nil)
	r.AddCookie(cookie)
	proof, err := h.CurrentExternalLinkSession(r)
	if err != nil {
		t.Fatal(err)
	}
	external := upstreamprovider.SubjectResult{ProviderID: providerID, Subject: "upstream-user", IdentityNamespace: upstreamprovider.ComputeNamespace("https://upstream.example", "client")}
	proof.ProviderVersion = "before-edit"
	if decision, err := h.LinkExternalWithSession(t.Context(), proof, external, time.Now()); err == nil || decision == upstreamprovider.LinkDecisionLinked {
		t.Fatal("stale callback acquired a link after provider edit")
	}
	proof.ProviderVersion = "after-edit"
	if decision, err := h.LinkExternalWithSession(t.Context(), proof, external, time.Now()); err != nil || decision != upstreamprovider.LinkDecisionLinked {
		t.Fatalf("current callback failed: decision=%v err=%v", decision, err)
	}
}
