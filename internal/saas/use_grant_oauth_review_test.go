package saas

import (
	"errors"
	"testing"

	"github.com/mrchypark/goauthy/internal/clients"
)

func TestUseGrantReviewedCredentialVersionOAuth2(t *testing.T) {
	t.Parallel()
	ctx, s, b, consumer, _ := oauth2DeliveryFixture(t)
	version := int64(1)
	input := UseGrantInput{ConsumerClientID: consumer.ID, Mode: "credential_delivery", Purpose: "review", ExpiresAt: s.now() + 60000, ReviewedCredentialVersion: &version}
	if _, err := s.CreateUseGrant(ctx, b.Owner, b.CollectionID, b.ConnectionID, "https://consumer.example/resource", input, credentialAuthority()); err != nil {
		t.Fatalf("current version: %v", err)
	}
	claim, err := s.ClaimRefresh(ctx, b, credentialAuthority())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteRefresh(ctx, b, claim, credential{AccountID: "account-1", AccessToken: "access-2", RefreshToken: "refresh-2", ExpiresAtUnixMS: s.now() + 60000}, credentialAuthority()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUseGrant(ctx, b.Owner, b.CollectionID, b.ConnectionID, "https://consumer.example/resource", input, credentialAuthority()); !errors.Is(err, ErrUseGrantConflict) {
		t.Fatalf("stale version: %v", err)
	}
	version = 2
	if _, err := s.CreateUseGrant(ctx, b.Owner, b.CollectionID, b.ConnectionID, "https://consumer.example/resource", input, credentialAuthority()); err != nil {
		t.Fatalf("refreshed version: %v", err)
	}
}

func TestUseGrantReviewedCredentialVersionValidation(t *testing.T) {
	t.Parallel()
	ctx, s, b, consumer, _ := oauth2DeliveryFixture(t)
	for name, version := range map[string]int64{"zero": 0, "negative": -1} {
		t.Run(name, func(t *testing.T) {
			if _, err := s.CreateUseGrant(ctx, b.Owner, b.CollectionID, b.ConnectionID, "https://consumer.example/resource", UseGrantInput{ConsumerClientID: consumer.ID, Mode: "credential_delivery", Purpose: "review", ExpiresAt: s.now() + 60000, ReviewedCredentialVersion: &version}, credentialAuthority()); !errors.Is(err, ErrUseGrantInvalid) {
				t.Fatalf("version=%d err=%v", version, err)
			}
		})
	}
	if _, err := s.CreateUseGrant(ctx, b.Owner, b.CollectionID, b.ConnectionID, "https://consumer.example/resource", UseGrantInput{ConsumerClientID: consumer.ID, Mode: "credential_delivery", Purpose: "review", ExpiresAt: s.now() + 60000}, credentialAuthority()); err != nil {
		t.Fatalf("omitted version: %v", err)
	}

	ctx, s, db, b, connector := registeredAPIKeyFixture(t, "review-version-api-key")
	if _, err := s.PutBoundAPIKey(ctx, b.Owner, b.CollectionID, b.ConnectionID, 0, "bound", connector, connector.Digest(), credentialAuthority()); err != nil {
		t.Fatal(err)
	}
	apiConsumer, err := clients.NewStore(db, s.keys).CreateWithGuard(ctx, clients.NewRequest{ID: "review-version-api-key-consumer", RedirectURIs: []string{"https://consumer.example/callback"}, Scopes: []string{"goauthy.connections.use"}, DefaultScopes: []string{"goauthy.connections.use"}, GrantTypes: []string{"authorization_code"}, Audiences: []string{"https://consumer.example/resource"}}, credentialAuthority())
	if err != nil {
		t.Fatal(err)
	}
	version := int64(1)
	if _, err := s.CreateUseGrant(ctx, b.Owner, b.CollectionID, b.ConnectionID, "https://consumer.example/resource", UseGrantInput{ConsumerClientID: apiConsumer.ID, Mode: "proxy", Purpose: "review", ExpiresAt: s.now() + 60000, ReviewedCredentialVersion: &version}, credentialAuthority()); !errors.Is(err, ErrUseGrantInvalid) {
		t.Fatalf("api key version misuse: %v", err)
	}
}

func TestUpdateUseGrantFencesRevisionAndCredentialVersion(t *testing.T) {
	t.Parallel()
	ctx, s, binding, consumer, _ := oauth2DeliveryFixture(t)
	version := int64(1)
	grant, err := s.CreateUseGrant(ctx, binding.Owner, binding.CollectionID, binding.ConnectionID, "https://consumer.example/resource", UseGrantInput{ConsumerClientID: consumer.ID, Mode: "credential_delivery", Purpose: "original", ExpiresAt: s.now() + 60_000, ReviewedCredentialVersion: &version}, credentialAuthority())
	if err != nil {
		t.Fatal(err)
	}
	for name, expiresAt := range map[string]int64{"expired": s.now(), "too far": s.now() + int64((31 * 24 * 60 * 60 * 1000))} {
		t.Run(name, func(t *testing.T) {
			if _, err := s.UpdateUseGrant(ctx, binding.Owner, binding.CollectionID, binding.ConnectionID, grant.ID, grant.Revision, UseGrantUpdateInput{Purpose: "invalid", ExpiresAt: expiresAt, ReviewedCredentialVersion: &version}, credentialAuthority()); !errors.Is(err, ErrUseGrantInvalid) {
				t.Fatalf("expires=%d err=%v", expiresAt, err)
			}
		})
	}
	updated, err := s.UpdateUseGrant(ctx, binding.Owner, binding.CollectionID, binding.ConnectionID, grant.ID, grant.Revision, UseGrantUpdateInput{Purpose: "updated", ExpiresAt: s.now() + 120_000, AllowRefresh: true, ReviewedCredentialVersion: &version}, credentialAuthority())
	if err != nil || updated.Revision != 2 || updated.Purpose != "updated" || !updated.AllowRefresh || updated.ConsumerClientID != grant.ConsumerClientID || updated.Resource != grant.Resource || updated.Mode != grant.Mode {
		t.Fatalf("update=%+v err=%v", updated, err)
	}
	if _, err := s.UpdateUseGrant(ctx, binding.Owner, binding.CollectionID, binding.ConnectionID, grant.ID, grant.Revision, UseGrantUpdateInput{Purpose: "stale", ExpiresAt: s.now() + 120_000, ReviewedCredentialVersion: &version}, credentialAuthority()); !errors.Is(err, ErrUseGrantConflict) {
		t.Fatalf("stale revision err=%v", err)
	}
	claim, err := s.ClaimRefresh(ctx, binding, credentialAuthority())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteRefresh(ctx, binding, claim, credential{AccountID: "account-1", AccessToken: "access-2", RefreshToken: "refresh-2", ExpiresAtUnixMS: s.now() + 60_000}, credentialAuthority()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateUseGrant(ctx, binding.Owner, binding.CollectionID, binding.ConnectionID, grant.ID, updated.Revision, UseGrantUpdateInput{Purpose: "stale credential", ExpiresAt: s.now() + 120_000, ReviewedCredentialVersion: &version}, credentialAuthority()); !errors.Is(err, ErrUseGrantConflict) {
		t.Fatalf("stale credential err=%v", err)
	}
	version = 2
	refreshed, err := s.UpdateUseGrant(ctx, binding.Owner, binding.CollectionID, binding.ConnectionID, grant.ID, updated.Revision, UseGrantUpdateInput{Purpose: "current credential", ExpiresAt: s.now() + 120_000, ReviewedCredentialVersion: &version}, credentialAuthority())
	if err != nil {
		t.Fatalf("current credential update err=%v", err)
	}
	if err := s.RevokeUseGrant(ctx, binding.Owner, binding.CollectionID, binding.ConnectionID, grant.ID, refreshed.Revision, credentialAuthority()); err != nil {
		t.Fatalf("revoke after credential rotation err=%v", err)
	}
	if _, err := s.UpdateUseGrant(ctx, binding.Owner, binding.CollectionID, binding.ConnectionID, grant.ID, refreshed.Revision, UseGrantUpdateInput{Purpose: "revoked", ExpiresAt: s.now() + 120_000, ReviewedCredentialVersion: &version}, credentialAuthority()); !errors.Is(err, ErrUseGrantConflict) {
		t.Fatalf("revoked update err=%v", err)
	}
}
