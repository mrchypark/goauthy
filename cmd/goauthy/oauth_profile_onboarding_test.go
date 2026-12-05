package main

import (
	"testing"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/goauthy/internal/upstreamprovider"
	"github.com/mrchypark/rhiza"
)

func TestOAuthProfileOnboardingRemainsUnverified(t *testing.T) {
	store, db := testSetup(t)
	const profilePID = "QbCdEfGhIjKlMnOpQrStUvWx"
	if _, err := storage.Execute(t.Context(), db, rhiza.ExecuteRequest{
		RequestID: "oauth-profile-provider", Statements: []rhiza.SQLStatement{
			{SQL: `INSERT INTO auth_providers(id,enabled,name,typ,issuer,authorization_endpoint,token_endpoint,userinfo_endpoint,client_id,scope,use_pkce,auto_onboarding,auto_link) SELECT ?,1,'OAuth Profile','oauth_userinfo',issuer,authorization_endpoint,token_endpoint,userinfo_endpoint,client_id,scope,1,1,1 FROM auth_providers WHERE id=?`, Args: []any{profilePID, testPID}},
			{SQL: `INSERT INTO auth_provider_runtime_versions(provider_id,version) VALUES(?,'v1')`, Args: []any{profilePID}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	vi := upstreamprovider.VerifiedIdentity{
		Subject: upstreamprovider.SubjectResult{ProviderID: profilePID, Subject: "external-user", IdentityNamespace: testNS},
		Config: upstreamprovider.Config{Kind: upstreamprovider.ProviderKindOAuthUserInfo, ProviderSource: "registry", RuntimeVersion: "v1",
			Issuer: testIss, ClientID: testCID, AutoOnboarding: true, AutoLink: true},
		OAuthProfile: &upstreamprovider.OAuthProfile{Email: "oauth@example.test"},
	}
	resolver := &FederatedIdentityResolver{IdentityStore: store}
	subject, err := resolver.resolveVerified(t.Context(), vi)
	if err != nil || subject == "" {
		t.Fatalf("onboarding subject=%q err=%v", subject, err)
	}
	rows, err := db.Query(t.Context(), rhiza.QueryRequest{SQL: "SELECT email_verified FROM identity_user_profiles WHERE subject=?", Args: []any{subject}})
	if err != nil || len(rows.Rows) != 1 || rows.Rows[0][0] != int64(0) {
		t.Fatalf("OAuth email became verified: rows=%v err=%v", rows.Rows, err)
	}
	// A different external user cannot auto-link by matching the unverified email.
	vi.Subject.Subject = "second-external-user"
	if got, err := resolver.resolveVerified(t.Context(), vi); err == nil || got != "" {
		t.Fatalf("OAuth email auto-linked: subject=%q err=%v", got, err)
	}
	// Raw OAuth profile data cannot satisfy a signed administrator-claim mapping.
	path := "roles"
	vi.Config.AdminClaimPath = &path
	vi.OAuthProfile.Email = "another@example.test"
	if got, err := resolver.resolveVerified(t.Context(), vi); err == nil || got != "" {
		t.Fatalf("OAuth profile satisfied signed admin mapping: subject=%q err=%v", got, err)
	}
}
