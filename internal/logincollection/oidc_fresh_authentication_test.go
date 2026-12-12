package logincollection

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/oauth"
)

func TestOIDCAuthorizationMarkerBindsBrowserAndActiveSession(t *testing.T) {
	s, ctx := testStore(t)
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	def := emailCollection()
	if _, err := s.CreateDefinition(ctx, def, allowAll()); err != nil {
		t.Fatal(err)
	}
	user, err := s.Register(ctx, def.ID, RegistrationInput{Identifier: "member@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Member"}})
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.Authenticate(ctx, def.ID, user.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	_, binding, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	request, err := s.CreateOIDCAuthorization(ctx, OIDCAuthorization{TableID: def.ID, BrowserBinding: binding, OriginalURL: "/oidc/authorize?client_id=client", ExpiresAt: now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkOIDCAuthorizationAuthenticated(ctx, request, def.ID, strings.Repeat("x", 43), session.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong binding=%v", err)
	}
	if err := s.MarkOIDCAuthorizationAuthenticated(ctx, request, def.ID, binding, session.Token); err != nil {
		t.Fatal(err)
	}
	loaded, err := s.LoadOIDCAuthorization(ctx, request, def.ID, binding)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := tokenDigest(session.Token)
	if loaded.AuthenticatedSessionDigest != digest {
		t.Fatalf("marker=%q want=%q", loaded.AuthenticatedSessionDigest, digest)
	}
	if oidcReauthenticate(oauth.AuthorizationRequest{Prompt: []string{"login"}}, loaded, OIDCTableSession{ID: digest}, now) {
		t.Fatal("marked session rejected")
	}
	if !oidcReauthenticate(oauth.AuthorizationRequest{Prompt: []string{"login"}}, OIDCAuthorization{}, OIDCTableSession{ID: digest, CreatedAt: now}, now) {
		t.Fatal("same-tick unmarked session accepted")
	}
	if err := s.RevokeUserSession(ctx, def.ID, user.ID, digest, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkOIDCAuthorizationAuthenticated(ctx, request, def.ID, binding, session.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked session=%v", err)
	}
	now = now.Add(2 * time.Minute)
	if err := s.MarkOIDCAuthorizationAuthenticated(ctx, request, def.ID, binding, session.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expired request=%v", err)
	}
}
