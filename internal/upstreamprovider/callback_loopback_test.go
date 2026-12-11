package upstreamprovider

import (
	"context"
	"testing"
	"time"
)

func TestGenerateAuthorizationURLLoopbackCallbackPolicy(t *testing.T) {
	cfg := Config{Issuer: "https://idp.example.test", AuthorizationEndpoint: "https://idp.example.test/authorize", TokenEndpoint: "https://idp.example.test/token", ClientID: "client", Scopes: []string{"openid"}}
	for _, tc := range []struct {
		callback string
		ok       bool
	}{
		{"https://rp.example.test/callback", true},
		{"http://127.0.0.1:18190/callback", true},
		{"http://[::1]:18190/callback", true},
		{"http://localhost:18190/callback", true},
		{"http://rp.example.test:18190/callback", false},
		{"http://127.0.0.1/callback", false},
	} {
		t.Run(tc.callback, func(t *testing.T) {
			_, err := GenerateAuthorizationURL(context.Background(), DefaultCryptoProvider(), cfg, newTestStore(), AuthorizationParams{CallbackURI: tc.callback, Scopes: cfg.Scopes}, DigestSHA256("binding"), "provider", time.Now())
			if (err == nil) != tc.ok {
				t.Fatalf("callback=%s ok=%v err=%v", tc.callback, tc.ok, err)
			}
		})
	}
}
