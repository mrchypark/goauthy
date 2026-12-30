package oauth

import (
	"net/http/httptest"
	"testing"
)

func TestConnectionManagementPinsVerifiedFirstPartyClient(t *testing.T) {
	t.Parallel()
	db := oauthTestDB(t)
	server := resourceAuthorizationServer(t, db, randomSecret(t))
	token := issueResourceToken(t, server, "goauthy.connections.write")
	request := httptest.NewRequest("POST", "/auth/v1/connection-management/connections/test", nil)
	request.Header.Set("Authorization", "Bearer "+token.AccessToken)
	owner, guard, err := server.AuthorizeConnectionManagement(request, "goauthy.connections.write", resourceAuthorizationAudience, testClientID)
	if err != nil || owner != "resource-user" || guard == nil {
		t.Fatalf("owner=%q err=%v", owner, err)
	}
	for _, client := range []string{"", "different-client"} {
		if _, _, err := server.AuthorizeConnectionManagement(request, "goauthy.connections.write", resourceAuthorizationAudience, client); err == nil {
			t.Fatalf("accepted client %q", client)
		}
	}
	if _, _, err := server.AuthorizeConnectionManagement(request, "goauthy.connections.read", resourceAuthorizationAudience, testClientID); err == nil {
		t.Fatal("writer-only token accepted as reader")
	}
}
