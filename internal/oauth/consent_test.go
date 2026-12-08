package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestRefreshRequiresCurrentConsentGrant(t *testing.T) {
	t.Parallel()
	server := oauthTestServer(t, oauthTestDB(t), randomSecret(t))
	if err := server.SetConsentClients([]string{testClientID}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	verifier := strings.Repeat("a", 43)
	code := issueCode(t, server, verifier)
	issued := decodeToken(t, postToken(server, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {testRedirectURI}, "code_verifier": {verifier},
	}))
	if issued.RefreshToken == "" {
		t.Fatalf("code exchange failed: %#v", issued)
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {issued.RefreshToken}}
	withoutGrant := postToken(server, refresh)
	if withoutGrant.Code == http.StatusOK {
		t.Fatal("refresh without a consent grant was accepted")
	}
	if err := server.GrantConsent(ctx, "user-1", testClientID, []string{"goauthy.read", "offline_access"}); err != nil {
		t.Fatal(err)
	}
	rotated := decodeToken(t, postToken(server, refresh))
	if rotated.RefreshToken == "" || rotated.RefreshToken == issued.RefreshToken {
		t.Fatalf("refresh with a grant did not rotate: %#v", rotated)
	}
	if err := server.RevokeConsent(ctx, "user-1", testClientID); err != nil {
		t.Fatal(err)
	}
	if response := postToken(server, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rotated.RefreshToken}}); response.Code == http.StatusOK {
		t.Fatal("refresh after consent revocation was accepted")
	}
}

func TestConsentGrantPersistsUnionAndRevocation(t *testing.T) {
	t.Parallel()
	server := oauthTestServer(t, oauthTestDB(t), randomSecret(t))
	const clientID = "third-party-app"
	if err := server.SetConsentClients([]string{clientID, " " + clientID + " "}); err != nil {
		t.Fatal(err)
	}
	if !server.ConsentRequired(clientID) {
		t.Fatal("configured client must require consent")
	}
	if server.ConsentRequired(testClientID) {
		t.Fatal("unconfigured client must not require consent")
	}
	ctx := context.Background()
	covered, err := server.ConsentCovers(ctx, "user-1", clientID, []string{"openid"})
	if err != nil || covered {
		t.Fatalf("empty grant covered=%v err=%v", covered, err)
	}
	if err := server.GrantConsent(ctx, "user-1", clientID, []string{"openid", "profile", "profile"}); err != nil {
		t.Fatal(err)
	}
	covered, err = server.ConsentCovers(ctx, "user-1", clientID, []string{"openid"})
	if err != nil || !covered {
		t.Fatalf("granted scope covered=%v err=%v", covered, err)
	}
	covered, err = server.ConsentCovers(ctx, "user-1", clientID, []string{"openid", "email"})
	if err != nil || covered {
		t.Fatalf("ungranted scope covered=%v err=%v", covered, err)
	}
	if err := server.GrantConsent(ctx, "user-1", clientID, []string{"email"}); err != nil {
		t.Fatal(err)
	}
	covered, err = server.ConsentCovers(ctx, "user-1", clientID, []string{"openid", "profile", "email"})
	if err != nil || !covered {
		t.Fatalf("accumulated grant covered=%v err=%v", covered, err)
	}
	grants, err := server.ListConsentGrants(ctx, "user-1")
	if err != nil || len(grants) != 1 || grants[0].ClientID != clientID || len(grants[0].Scopes) != 3 || grants[0].Scopes[0] != "email" || grants[0].Scopes[1] != "openid" || grants[0].Scopes[2] != "profile" {
		t.Fatalf("grants=%#v err=%v", grants, err)
	}
	if err := server.RevokeConsent(ctx, "user-1", clientID); err != nil {
		t.Fatal(err)
	}
	covered, err = server.ConsentCovers(ctx, "user-1", clientID, []string{"openid"})
	if err != nil || covered {
		t.Fatalf("revoked grant covered=%v err=%v", covered, err)
	}
	grants, err = server.ListConsentGrants(ctx, "user-1")
	if err != nil || len(grants) != 0 {
		t.Fatalf("grants after revoke=%#v err=%v", grants, err)
	}
	if err := server.RevokeConsent(ctx, "user-1", clientID); err != nil {
		t.Fatalf("revocation must be idempotent: %v", err)
	}
}

func TestConsentScopesAreIsolatedBySubject(t *testing.T) {
	t.Parallel()
	server := oauthTestServer(t, oauthTestDB(t), randomSecret(t))
	const clientID = "third-party-app"
	ctx := context.Background()
	if err := server.GrantConsent(ctx, "user-1", clientID, []string{"openid"}); err != nil {
		t.Fatal(err)
	}
	covered, err := server.ConsentCovers(ctx, "user-2", clientID, []string{"openid"})
	if err != nil || covered {
		t.Fatalf("other subject covered=%v err=%v", covered, err)
	}
}

func TestConsentRejectsInvalidGrants(t *testing.T) {
	t.Parallel()
	server := oauthTestServer(t, oauthTestDB(t), randomSecret(t))
	ctx := context.Background()
	if err := server.SetConsentClients([]string{"bad client!"}); !errors.Is(err, ErrConsentInvalid) {
		t.Fatalf("invalid client error=%v", err)
	}
	tooMany := make([]string, maxConsentScopes+1)
	for i := range tooMany {
		tooMany[i] = "scope" + strings.Repeat("x", i%3)
		tooMany[i] += string(rune('a' + i%26))
	}
	for name, grant := range map[string]struct {
		subject, client string
		scopes          []string
	}{
		"empty subject":   {subject: "", client: "client", scopes: []string{"openid"}},
		"invalid client":  {subject: "user", client: "bad client!", scopes: []string{"openid"}},
		"oversized scope": {subject: "user", client: "client", scopes: []string{strings.Repeat("s", maxConsentScopeSize+1)}},
		"too many scopes": {subject: "user", client: "client", scopes: tooMany},
	} {
		t.Run(name, func(t *testing.T) {
			if err := server.GrantConsent(ctx, grant.subject, grant.client, grant.scopes); !errors.Is(err, ErrConsentInvalid) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestConsentCoversEmptyRequest(t *testing.T) {
	t.Parallel()
	if !consentCovers(nil, nil) || consentCovers(nil, []string{"openid"}) || !consentCovers([]string{"openid"}, nil) {
		t.Fatal("empty scope coverage matrix is wrong")
	}
}
