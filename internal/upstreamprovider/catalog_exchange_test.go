package upstreamprovider

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

type catalogTransport func(*http.Request) (*http.Response, error)

func (f catalogTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNamedOAuthExchanges(t *testing.T) {
	for _, tc := range []struct{ id, body, subject string }{
		{"trakt", `{"user":{"ids":{"uuid":"trakt-user"}}}`, "trakt-user"},
		{"linear", `{"data":{"viewer":{"id":"linear-user","active":true,"email":"linear@example.test"}}}`, "linear-user"},
		{"monday", `{"data":{"me":{"id":"42","enabled":true,"email":"monday@example.test"}}}`, "42"},
		{"vk", `{"response":[{"id":43}]}`, "43"},
		{"naver", `{"resultcode":"00","response":{"id":"naver-id","email":"n@example.test"}}`, "naver-id"},
		{"kakao", `{"id":9007199254740993,"kakao_account":{"email":"k@example.test"}}`, "9007199254740993"},
		{"twitch", `{"data":[{"id":"twitch-id","email":"t@example.test"}]}`, "twitch-id"},
		{"notion", `{"bot":{"owner":{"user":{"id":"owner","person":{"email":"no@example.test"}}}}}`, "owner"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			p := catalogPreset(t, tc.id)
			cfg := presetConfig(p)
			tokenCalls, userCalls := 0, 0
			client := &http.Client{Transport: catalogTransport(func(r *http.Request) (*http.Response, error) {
				body := ""
				switch r.URL.String() {
				case p.TokenEndpoint:
					tokenCalls++
					if err := r.ParseForm(); err != nil {
						t.Fatal(err)
					}
					if r.Method != http.MethodPost || r.PostForm.Get("redirect_uri") != "https://local.example/callback" || r.PostForm.Get("code") != "auth-code" || r.PostForm.Get("grant_type") != "authorization_code" {
						t.Fatal("invalid token form")
					}
					if got := r.PostForm.Get("code_verifier"); (cfg.EffectiveProtocol().UsePKCE && got != "pkce-verifier") || (!cfg.EffectiveProtocol().UsePKCE && got != "") {
						t.Fatal("incorrect PKCE verifier handling")
					}
					if tc.id == "naver" && r.PostForm.Get("state") != "test-state" {
						t.Fatal("Naver token request lost its validated authorization state")
					}
					if p.PublicClient && (r.Header.Get("Authorization") != "" || r.PostForm.Has("client_secret")) {
						t.Fatal("public PKCE exchange leaked client secret")
					}
					if cfg.EffectiveProtocol().ClientSecretPost && r.PostForm.Get("client_secret") != "test-secret" {
						t.Fatal("missing confidential-client secret")
					}
					if cfg.EffectiveProtocol().ClientSecretBasic {
						user, secret, ok := r.BasicAuth()
						if !ok || user != cfg.ClientID || secret != "test-secret" {
							t.Fatal("invalid token Basic authentication")
						}
					}
					body = `{"access_token":"test-access"}` // Some named OAuth APIs omit token_type.
				case p.UserinfoEndpoint:
					userCalls++
					if r.Header.Get("Authorization") != "Bearer test-access" {
						t.Fatal("userinfo lacks token")
					}
					if tc.id == "twitch" && r.Header.Get("Client-Id") != cfg.ClientID {
						t.Fatal("Twitch lacks client identifier")
					}
					if tc.id == "notion" && r.Header.Get("Notion-Version") != "2022-06-28" {
						t.Fatal("Notion lacks version header")
					}
					body = tc.body
				default:
					t.Fatalf("unexpected outbound URL %s", r.URL)
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			if _, err := NewOAuth2TokenExchanger(map[string]Config{testPID: cfg}, nil, client); (err == nil) != p.PublicClient {
				t.Fatal("incorrect public/confidential client secret requirement")
			}
			e, err := NewOAuth2TokenExchanger(map[string]Config{testPID: cfg}, map[string]string{testPID: "test-secret"}, client)
			if err != nil {
				t.Fatal(err)
			}
			result, err := e.ExchangeCode(authorizationCodeContext(t.Context(), "test-state"), testPID, "https://local.example/callback", "auth-code", "pkce-verifier")
			if err != nil || result.Subject == nil || result.Subject.Subject != tc.subject || result.IDToken != "" || (result.OAuthProfile == nil && tc.id != "trakt" && tc.id != "vk") {
				t.Fatalf("exchange result=%+v err=%v", result, err)
			}
			if tokenCalls != 1 || userCalls != 1 {
				t.Fatal("exchange performed duplicate requests")
			}
		})
	}
}
