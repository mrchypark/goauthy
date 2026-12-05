package upstreamprovider

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestMailcowInstanceAuthority(t *testing.T) {
	cfg := presetConfig(catalogPreset(t, "mailcow"))
	if cfg.Validate() != nil || catalogProfile(cfg) == nil {
		t.Fatal("canonical instance did not select mailcow")
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Issuer += "/" },
		func(c *Config) { c.Issuer += "?" },
		func(c *Config) { c.Issuer = "http://mail.example.test" },
		func(c *Config) { c.Issuer = "https://user@mail.example.test" },
		func(c *Config) { c.AuthorizationEndpoint += "?changed=1" },
		func(c *Config) { c.TokenEndpoint = "https://other.example.test/oauth/token" },
		func(c *Config) { c.UserInfoEndpoint += "/" },
		func(c *Config) { c.RuntimeVersion = "old-generic-version" },
	} {
		changed := cfg
		mutate(&changed)
		if catalogProfile(changed) != nil {
			t.Fatalf("changed authority or legacy version selected mailcow: %+v", changed)
		}
	}
	req := ProviderRequest{Typ: AuthProviderTypeOAuthUserInfo, Issuer: cfg.Issuer,
		AuthorizationEndpoint: cfg.AuthorizationEndpoint, TokenEndpoint: cfg.TokenEndpoint, UserinfoEndpoint: cfg.UserInfoEndpoint}
	version, err := providerRuntimeVersion(req)
	if err != nil || !strings.HasPrefix(version, "profile-v1/mailcow/") {
		t.Fatalf("new instance contract: %q %v", version, err)
	}
	req.Enabled = true
	if validateCatalogProviderRequest(req) == nil {
		t.Fatal("instance allowed confidential client without secret")
	}
}

func TestMailcowExchangeAndAccountStatus(t *testing.T) {
	cfg := presetConfig(catalogPreset(t, "mailcow"))
	for _, tc := range []struct {
		body string
		ok   bool
	}{
		{`{"success":true,"id":"user@example.test","email":"user@example.test","active":"1"}`, true},
		{`{"success":true,"id":"user@example.test","email":"user@example.test","active":1}`, true},
		{`{"success":false}`, false},
		{`{"success":false,"id":"user@example.test","active":1}`, false},
		{`{"id":"user@example.test","active":1}`, false},
		{`{"success":true,"id":"user@example.test","active":0}`, false},
		{`{"success":true,"id":"user@example.test","active":"0"}`, false},
		{`{"success":true,"id":"user@example.test","active":true}`, false},
		{`{"success":true,"id":"user@example.test","active":2}`, false},
		{`{"success":true,"id":"user@example.test","active":1,"active":0}`, false},
		{`{"success":true,"id":"user@example.test"}`, false},
	} {
		t.Run(tc.body, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: catalogTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				body := tc.body
				switch r.URL.String() {
				case cfg.TokenEndpoint:
					if r.Method != "POST" || r.ParseForm() != nil || r.PostForm.Get("client_secret") != "secret" || r.PostForm.Get("client_id") != cfg.ClientID || r.PostForm.Get("code") != "code" || r.PostForm.Get("redirect_uri") != "https://local.example/callback" || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("code_verifier") != "" {
						t.Fatal("incorrect mailcow token request")
					}
					body = `{"access_token":"access","token_type":"Bearer"}`
				case cfg.UserInfoEndpoint:
					if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer access" {
						t.Fatal("incorrect mailcow profile request")
					}
				default:
					t.Fatalf("unexpected URL %s", r.URL)
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			exchanger, err := NewOAuth2TokenExchanger(map[string]Config{testPID: cfg}, map[string]string{testPID: "secret"}, client)
			if err != nil {
				t.Fatal(err)
			}
			result, err := exchanger.ExchangeCode(t.Context(), testPID, "https://local.example/callback", "code", "")
			if (err == nil) != tc.ok || calls != 2 {
				t.Fatalf("result=%+v err=%v calls=%d", result, err, calls)
			}
			if tc.ok && (result.Subject.Subject != "user@example.test" || result.OAuthProfile.Email != "user@example.test" || result.IDToken != "") {
				t.Fatalf("incorrect identity: %+v", result)
			}
		})
	}
}
