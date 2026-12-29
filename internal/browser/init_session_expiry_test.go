package browser

import (
	"context"
	"testing"
	"time"
)

func TestCreateAuthorizationInteractionForInitSessionExtendsInitSessionExpiry(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	now := time.Date(2030, time.January, 2, 3, 4, 5, 0, time.UTC)
	store.now = func() time.Time { return now }

	const peerIP = "198.51.100.10"
	initSess, _, err := store.CreateInitSessionWithAuthorizationInteraction(
		ctx, peerIP, "req-1", []byte("/oidc/authorize?first=1"), now.Add(5*time.Minute),
	)
	if err != nil {
		t.Fatalf("create initial init session: %v", err)
	}

	// Reusing the init session 4 minutes later for a fresh interaction must
	// extend the init session expiry so it cannot expire before the new interaction.
	now = now.Add(4 * time.Minute)
	newExpiry := now.Add(15 * time.Minute)
	interaction, err := store.CreateAuthorizationInteractionForInitSession(
		ctx, initSess.Token, peerIP, "req-2", []byte("/oidc/authorize?second=1"), newExpiry,
	)
	if err != nil {
		t.Fatalf("create reused interaction: %v", err)
	}

	// Advance past the original 5m init session expiry (now = T0 + 6m).
	now = now.Add(2 * time.Minute)
	loadedSession, err := store.LoadSessionReadOnlyForPeer(ctx, initSess.Token, peerIP)
	if err != nil {
		t.Fatalf("init session expired prematurely after reuse: %v", err)
	}
	if !loadedSession.ExpiresAt.Equal(newExpiry) {
		t.Fatalf("init session ExpiresAt = %v, want %v", loadedSession.ExpiresAt, newExpiry)
	}
	if _, err := store.LoadAuthorizationInteractionReadOnly(ctx, initSess.Token, interaction.Token); err != nil {
		t.Fatalf("load reused interaction failed: %v", err)
	}
}
