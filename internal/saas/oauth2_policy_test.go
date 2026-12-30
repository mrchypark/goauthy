package saas

import (
	"net/url"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

func TestManagedOAuth2Policy(t *testing.T) {
	t.Parallel()
	in := providerInputForTest("fixture-test-only")
	for _, key := range []string{"client_id", "state", "redirect_uri", "code_challenge", "scope", "response_type", "client_secret", "access_type", "prompt"} {
		in.OAuth2 = &OAuth2Policy{AuthorizationParams: map[string]string{key: "bogus"}}
		if _, err := validateProviderInput(in, true); err == nil {
			t.Fatalf("accepted %s", key)
		}
	}
	in.OAuth2 = &OAuth2Policy{AuthorizationParams: map[string]string{"access_type": "offline", "prompt": "consent"}, Refresh: &RefreshPolicy{Enabled: true, Strategy: "on_demand", RefreshBefore: "5m"}}
	ctx, c, db, _ := credentialStoreFixture(t)
	store, err := NewProviderStore(db, c.keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Create(ctx, in, credentialAuthority()); err != nil {
		t.Fatal(err)
	}
	client, err := store.LoadOAuth2(ctx, in.ID, credentialAuthority())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := client.AuthorizationURL("fixed-state", strings.Repeat("v", 43))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	q := u.Query()
	if q.Get("access_type") != "offline" || q.Get("prompt") != "consent" || q.Get("state") != "fixed-state" || q.Get("code_challenge_method") != "S256" {
		t.Fatal("authorization policy or PKCE missing")
	}
}

func TestManagedRefreshPolicyLimits(t *testing.T) {
	for _, r := range []RefreshPolicy{
		{Enabled: true, Strategy: "invalid"},
		{Enabled: true, Strategy: "manual", RefreshBefore: "5m"},
		{Enabled: true, Strategy: "on_demand", RefreshBefore: "-1s"},
		{Enabled: true, Strategy: "on_demand", RefreshBefore: "61m"},
		{Enabled: true, Strategy: "proactive", RefreshBefore: "61m"},
		{Enabled: true, Strategy: "proactive", TokenRotation: "unknown"},
		{Enabled: false, TokenRotation: "reusable"},
	} {
		if (&OAuth2Policy{Refresh: &r}).valid() {
			t.Fatalf("accepted %+v", r)
		}
	}
	for _, r := range []RefreshPolicy{
		{Enabled: true, Strategy: "proactive"},
		{Enabled: true, Strategy: "proactive", RefreshBefore: "10m", TokenRotation: "reusable"},
		{Enabled: true, Strategy: "on_demand", RefreshBefore: "5m", TokenRotation: "rotating"},
	} {
		p := &OAuth2Policy{Refresh: &r}
		if !p.valid() {
			t.Fatalf("rejected valid %+v", r)
		}
		if _, ok := p.onDemand(); !ok {
			t.Fatalf("expected onDemand for %+v", r)
		}
		_, isProactive := p.proactive()
		if isProactive != (r.Strategy == "proactive") {
			t.Fatalf("proactive()=%v for %+v", isProactive, r)
		}
		if p.reusableRefreshToken() != (r.TokenRotation == "reusable") {
			t.Fatalf("reusableRefreshToken()=%v for %+v", p.reusableRefreshToken(), r)
		}
	}
	for _, p := range []*OAuth2Policy{nil, {}, {Refresh: &RefreshPolicy{Enabled: false}}, {Refresh: &RefreshPolicy{Enabled: true, Strategy: "manual"}}} {
		if _, ok := p.onDemand(); ok {
			t.Fatal("implicit refresh enabled")
		}
		if _, ok := p.proactive(); ok {
			t.Fatal("implicit proactive enabled")
		}
		if p.reusableRefreshToken() {
			t.Fatal("implicit reusable enabled")
		}
	}
	for _, tc := range []struct {
		value   any
		want    int64
		invalid bool
	}{{nil, 2000, false}, {float64(60), 61000, false}, {"300", 301000, false}, {-1., 0, true}, {"bad", 0, true}, {"9223372036854775807", 0, true}} {
		token := (&oauth2.Token{}).WithExtra(map[string]any{"refresh_token_expires_in": tc.value})
		deadline, err := refreshDeadline(token, 1000, 2000)
		if (err != nil) != tc.invalid || deadline != tc.want {
			t.Fatalf("deadline %v returned %d, %v", tc.value, deadline, err)
		}
	}
}
