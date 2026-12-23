package browser

import (
	"testing"
	"time"
)

func TestCompletePasswordLoginAtomic(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	const ip = "203.0.113.8"
	expiry := time.Now().Add(time.Minute)
	init, action, err := s.CreateInitSessionWithAuthorizationInteraction(ctx, ip, "authorize", []byte("/oidc/authorize"), expiry)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := CanonicalTokenDigest(action.Token)
	if err != nil {
		t.Fatal(err)
	}
	valid := PasswordInteraction{Digest: digest, RequestID: action.RequestID, Payload: action.Payload}
	attempt := func(p PasswordInteraction, peer string, pwd, mode int64) error {
		_, err := s.CompletePasswordLogin(ctx, "user-1", pwd, mode, expiry, peer, init.Token, p)
		return err
	}
	for _, tc := range []struct {
		name      string
		proof     PasswordInteraction
		peer      string
		pwd, mode int64
	}{
		{"changed payload", PasswordInteraction{Digest: digest, RequestID: action.RequestID, Payload: []byte("different")}, ip, 1, 1},
		{"changed request", PasswordInteraction{Digest: digest, RequestID: "other", Payload: action.Payload}, ip, 1, 1},
		{"wrong peer", valid, "203.0.113.9", 1, 1},
		{"stale password", valid, ip, 2, 1},
		{"stale mode", valid, ip, 1, 2},
	} {
		if err := attempt(tc.proof, tc.peer, tc.pwd, tc.mode); err == nil {
			t.Fatal(tc.name)
		}
		if _, err := s.LoadAuthorizationInteractionReadOnly(ctx, init.Token, action.Token); err != nil {
			t.Fatalf("%s left a partial write: %v", tc.name, err)
		}
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- attempt(valid, ip, 1, 1) }()
	}
	first, second := <-results, <-results
	if (first == nil) == (second == nil) {
		t.Fatalf("want exactly one winner: %v / %v", first, second)
	}
	if _, err := s.LoadSessionReadOnly(ctx, init.Token); err == nil {
		t.Fatal("initial session still live")
	}
}
