package oauth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/mrchypark/rhiza"
	"github.com/ory/fosite"
)

func TestAuthorizeUserResourceClientSecretWrite(t *testing.T) {
	t.Parallel()
	db := oauthTestDB(t)
	server := resourceAuthorizationServer(t, db, randomSecret(t))

	token := issueResourceTokenForAudience(t, server, "goauthy.connections.secret.write", resourceAuthorizationAudience)
	r := httptest.NewRequest(http.MethodPut, "/auth/v1/connections/col/conn/api-key", nil)
	r.Header.Set("Authorization", "Bearer "+token.AccessToken)
	subject, clientID, authority, err := server.AuthorizeUserResourceClient(r, "goauthy.connections.secret.write", resourceAuthorizationAudience)
	if err != nil || subject != "resource-user" || clientID == "" || authority == nil {
		t.Fatalf("authorize subject=%q clientID=%q authority=%v err=%v", subject, clientID, authority != nil, err)
	}
	guard, args := authority()
	rows, err := db.Query(t.Context(), rhiza.QueryRequest{SQL: "SELECT 1 WHERE " + guard, Args: args, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(rows.Rows) != 1 {
		t.Fatalf("secret.write guard rows=%#v err=%v", rows.Rows, err)
	}

	// Ordinary goauthy.connections.write, wrong audience, and machine tokens must be rejected.
	ordinaryWrite := issueResourceTokenForAudience(t, server, "goauthy.connections.write", resourceAuthorizationAudience)
	wrongAudience := issueResourceTokenForAudience(t, server, "goauthy.connections.secret.write", wrongResourceAuthorizationAudience)
	server.store.client.(*fosite.DefaultClient).Scopes = append(server.store.client.(*fosite.DefaultClient).Scopes, "goauthy.connections.secret.write")
	machine := decodeToken(t, postToken(server, url.Values{"grant_type": {"client_credentials"}, "scope": {"goauthy.connections.secret.write"}, "resource": {resourceAuthorizationAudience}}))
	for name, tok := range map[string]string{
		"ordinary write scope": ordinaryWrite.AccessToken,
		"wrong audience":       wrongAudience.AccessToken,
		"machine token":        machine.AccessToken,
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "/auth/v1/connections/col/conn/api-key", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			if _, _, _, err := server.AuthorizeUserResourceClient(req, "goauthy.connections.secret.write", resourceAuthorizationAudience); err == nil {
				t.Fatalf("%s unexpectedly authorized for goauthy.connections.secret.write", name)
			}
		})
	}
}
