package upstreamprovider

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestVKOptionalTokenEmail(t *testing.T) {
	for _, tc := range []struct {
		id, token, email string
		ok               bool
	}{
		{"vk", `{"access_token":"access","email":"vk@example.test"}`, "vk@example.test", true},
		{"vk", `{"access_token":"access"}`, "", true},
		{"vk", `{"access_token":"access","email":null}`, "", true},
		{"vk", `{"access_token":"access","email":123}`, "", false},
		{"vk", `{"access_token":"access","email":"first@example.test","email":"second@example.test"}`, "", false},
		{"discord", `{"access_token":"access","email":"unrelated@example.test"}`, "", true},
	} {
		t.Run(tc.id+tc.token, func(t *testing.T) {
			cfg := presetConfig(catalogPreset(t, tc.id))
			client := &http.Client{Transport: catalogTransport(func(r *http.Request) (*http.Response, error) {
				body := tc.token
				if r.URL.String() == cfg.UserInfoEndpoint {
					body = `{"response":[{"id":42}]}`
					if tc.id == "discord" {
						body = `{"id":"discord-user"}`
					}
				} else if r.URL.String() != cfg.TokenEndpoint {
					t.Fatalf("unexpected URL %s", r.URL)
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			e, err := NewOAuth2TokenExchanger(map[string]Config{testPID: cfg}, map[string]string{testPID: "secret"}, client)
			if err != nil {
				t.Fatal(err)
			}
			result, err := e.ExchangeCode(t.Context(), testPID, "https://local.example/callback", "code", "verifier")
			if (err == nil) != tc.ok {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			if !tc.ok {
				return
			}
			if result.IDToken != "" || result.Subject == nil {
				t.Fatal("token email changed identity source")
			}
			if tc.email != "" {
				if result.OAuthProfile == nil || result.OAuthProfile.Email != tc.email {
					t.Fatal("missing unverified token email")
				}
			} else if result.OAuthProfile != nil && result.OAuthProfile.Email != "" {
				t.Fatal("unrelated token email entered profile")
			}
		})
	}
}
